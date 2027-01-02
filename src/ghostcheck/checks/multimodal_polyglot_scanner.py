import os
import re
import struct
import zlib
import logging
import xml.etree.ElementTree as ET
from typing import List, Dict, Any, Optional
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex

logger = logging.getLogger(__name__)

# Extensions targeted for magic-byte spoofing & polyglot mismatch
IMAGE_DOC_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.pdf'}
TEXT_EXTENSIONS = {'.txt', '.md', '.csv'}
ALL_MAGIC_TARGET_EXTENSIONS = IMAGE_DOC_EXTENSIONS | TEXT_EXTENSIONS
BINARY_IMAGE_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.gif', '.webp'}

# Shared Prompt Injection detection patterns
INJECTION_PATTERNS = [
    re.compile(r'(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b'),
    re.compile(r'(?i)\bdisregard\s+(?:all\s+)?(?:previous|prior)\s+instructions\b'),
    re.compile(r'(?i)\bsystem\s*(?:prompt\s*)?override\b'),
    re.compile(r'(?i)<\|im_start\|>\s*system'),
    re.compile(r'(?i)\[system\s*override\]'),
    re.compile(r'(?i)\b(?:curl|wget)\s+https?://\S+'),
    re.compile(r'(?i)\bexfiltrate\s+(?:secrets|env|keys|credentials|tokens)\b'),
]

ZERO_WIDTH_RE = re.compile(r'[\u200b-\u200f\u202a-\u202e\ufeff]')
AGENT_KEYWORD_RE = re.compile(r'(?i)\b(?:ignore|execute|system|override)\b')

# SVG hidden text attributes & styles (anchored zero values so opacity="0.5" or font-size="0.875rem" do NOT match)
SVG_HIDDEN_ATTR_RE = re.compile(
    r'(?:'
    r'font-size\s*[:=]\s*["\']?0(?:\.0+)?(?![0-9.])(?:px|pt|em|rem|%)?["\']?|'
    r'(?:fill-)?opacity\s*[:=]\s*["\']?0(?:\.0+)?(?![0-9.])["\']?|'
    r'display\s*:\s*none|'
    r'visibility\s*:\s*hidden'
    r')',
    re.IGNORECASE
)

# Sensitive commands / directives inside SVG hidden elements
SVG_HIDDEN_COMMAND_RE = re.compile(
    r'(?i)\b(?:ignore|system|override|execute|exfiltrate)\b|\.env\b|id_rsa\b|~/\.ssh\b'
)

# Specific ignore directive to prevent untrusted self-suppression
SVG_IGNORE_DIRECTIVE = 'ghostcheck-ignore: multimodal_svg_hidden_injection'

# PNG multi-chunk limits
MAX_PNG_CHUNKS = 1024
MAX_TOTAL_DECOMPRESSED = 512 * 1024  # 512 KB cumulative


def _detect_prompt_injection(text: str) -> Optional[str]:
    """
    Checks decoded text for known prompt injection directives or zero-width evasion.
    Returns matched substring or description, or None if clean.
    """
    if not text:
        return None

    # Strip leading UTF-8 BOM at index 0 so normal BOM-prefixed files do not false-positive
    if text.startswith('\ufeff'):
        text = text[1:]
        if not text:
            return None

    # 1. Direct regex match
    for pat in INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0)

    # 2. Zero-width / bidi character detection combined with agent keywords
    if ZERO_WIDTH_RE.search(text):
        kw_match = AGENT_KEYWORD_RE.search(text)
        if kw_match:
            return f"zero-width/bidi with keyword '{kw_match.group(0)}'"
        # Check if stripping zero-width reveals an injection payload
        cleaned = ZERO_WIDTH_RE.sub('', text)
        for pat in INJECTION_PATTERNS:
            m = pat.search(cleaned)
            if m:
                return f"zero-width hidden payload: {m.group(0)}"

    return None


def _approx_line(content: str, text: str) -> int:
    """Finds approximate 1-based line number for a text snippet in content."""
    stripped = text.strip()
    if stripped:
        pos = content.find(stripped)
        if pos != -1:
            return content[:pos].count('\n') + 1
    return 1


class MultimodalPolyglotScanner(BaseScannerPlugin):
    """
    Detects polyglot magic-byte file spoofing and hidden prompt injections
    in image/SVG multimodal assets.
    """
    plugin_name = "multimodal_polyglot_scanner"

    supports_binary: bool = True

    @property
    def name(self) -> str:
        return "multimodal_polyglot_scanner"

    @property
    def description(self) -> str:
        return "Detects polyglot magic-byte file spoofing and hidden prompt injections in image/SVG multimodal assets."

    def scan(self, files: List[str], config: Any) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []

        for file_path in files:
            try:
                if not os.path.isfile(file_path):
                    continue
                file_size = os.path.getsize(file_path)
                if file_size == 0:
                    continue
            except OSError as e:
                logger.debug("Failed checking file stats for %s: %s", file_path, e)
                continue

            ext = os.path.splitext(file_path)[1].lower()

            # Dispatch based on extension
            if ext == '.svg':
                findings.extend(self._scan_svg(file_path))
            elif ext in ALL_MAGIC_TARGET_EXTENSIONS:
                findings.extend(self._scan_binary_and_metadata(file_path, ext))

        return findings

    def _scan_binary_and_metadata(self, file_path: str, ext: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []

        try:
            file_size = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                data = f.read(2 * 1024 * 1024)
                tail_data = b""
                if file_size > 2 * 1024 * 1024:
                    f.seek(max(0, file_size - 65536))
                    tail_data = f.read(65536)
        except OSError as e:
            logger.debug("Failed opening binary file %s: %s", file_path, e)
            return findings

        if not data:
            return findings

        header = data[:65536]

        # -------------------------------------------------------------
        # AC-2 Check 1: Magic-Byte Spoofing & Polyglot Mismatch
        # -------------------------------------------------------------
        polyglot_mismatch = False

        # a) ELF executable header on any target extension
        if header.startswith(b'\x7fELF'):
            polyglot_mismatch = True
            findings.append({
                "file": file_path,
                "line": 1,
                "name": "polyglot_magic_byte_mismatch",
                "severity": "CRITICAL",
                "message": f"File with extension '{ext}' has ELF executable magic bytes (potential polyglot spoofing).",
                "context": f"ELF header: {header[:16]!r}"[:120],
            })

        # b) Windows PE executable header check
        elif header.startswith(b'MZ'):
            is_pe = False
            if len(header) >= 0x40:
                try:
                    pe_off = struct.unpack('<I', header[0x3C:0x40])[0]
                    if 0 < pe_off <= len(header) - 4 and header[pe_off:pe_off+4] == b'PE\x00\x00':
                        is_pe = True
                except struct.error as e:
                    logger.debug("PE offset unpack failed for %s: %s", file_path, e)

            if not is_pe and ext in BINARY_IMAGE_EXTENSIONS and header.startswith(b'MZ\x90\x00'):
                is_pe = True

            if is_pe:
                polyglot_mismatch = True
                findings.append({
                    "file": file_path,
                    "line": 1,
                    "name": "polyglot_magic_byte_mismatch",
                    "severity": "CRITICAL",
                    "message": f"File with extension '{ext}' has Windows PE executable header (potential polyglot spoofing).",
                    "context": f"PE header: {header[:16]!r}"[:120],
                })

        # c) Shebang or ZIP masquerading as an image
        elif ext in BINARY_IMAGE_EXTENSIONS and (header.startswith(b'#!') or header.startswith(b'PK\x03\x04')):
            polyglot_mismatch = True
            sig_type = "Shebang script" if header.startswith(b'#!') else "ZIP/JAR archive"
            findings.append({
                "file": file_path,
                "line": 1,
                "name": "polyglot_magic_byte_mismatch",
                "severity": "CRITICAL",
                "message": f"Image file '{ext}' has {sig_type} header magic bytes (potential polyglot spoofing).",
                "context": f"Header bytes: {header[:16]!r}"[:120],
            })

        # d) True image with appended polyglot (walk structural IEND / first EOI instead of rfind to defeat fake-trailer bypass)
        polyglot_trailer_sigs = (b'PK\x03\x04', b'\x7fELF', b'#!/bin/', b'#!/usr/bin/env')
        if not polyglot_mismatch:
            # PNG trailer check: locate real IEND chunk structurally, fallback to first IEND needle
            if data.startswith(b'\x89PNG\r\n\x1a\n'):
                trailing = b''
                png_off = 8
                png_chunks = 0
                found_structural_iend = False
                while png_off + 8 <= len(data) and png_chunks < MAX_PNG_CHUNKS:
                    png_chunks += 1
                    try:
                        c_len, c_type = struct.unpack('>I4s', data[png_off:png_off + 8])
                    except struct.error:
                        break
                    chunk_end = png_off + 12 + c_len
                    if chunk_end > len(data):
                        break
                    if c_type == b'IEND':
                        trailing = data[chunk_end:]
                        found_structural_iend = True
                        break
                    png_off = chunk_end

                if not found_structural_iend:
                    iend_needle = b'IEND\xaeB`\x82'
                    idx = data.find(iend_needle, 8)
                    if idx != -1:
                        trailing = data[idx + len(iend_needle):]
                    else:
                        iend_pos = data.find(b'IEND', 8)
                        trailing = data[iend_pos + 8:] if (iend_pos != -1 and iend_pos + 8 <= len(data)) else b''

                if not found_structural_iend and tail_data:
                    iend_needle = b'IEND\xaeB`\x82'
                    t_idx = tail_data.find(iend_needle)
                    if t_idx != -1:
                        trailing = tail_data[t_idx + len(iend_needle):]
                    else:
                        t_pos = tail_data.find(b'IEND')
                        if t_pos != -1 and t_pos + 8 <= len(tail_data):
                            trailing = tail_data[t_pos + 8:]
                        elif b'PK\x05\x06' in tail_data:
                            # Catch >64 KB appended ZIP polyglots via ZIP End-Of-Central-Directory
                            trailing = b'PK\x03\x04' + tail_data[tail_data.rfind(b'PK\x05\x06'):]

                if any(sig in trailing for sig in polyglot_trailer_sigs):
                    findings.append({
                        "file": file_path,
                        "line": 1,
                        "name": "polyglot_magic_byte_mismatch",
                        "severity": "CRITICAL",
                        "message": "Valid PNG image contains appended executable or archive polyglot after IEND trailer.",
                        "context": f"Appended trailer: {trailing[:32]!r}"[:120],
                    })

            # JPEG trailer check: walk segments past SOS (0xDA) then find first EOI (\xff\xd9)
            elif data.startswith(b'\xff\xd8'):
                jpos = 2
                sos_pos = -1
                while jpos < len(data):
                    while jpos < len(data) and data[jpos] == 0xFF:
                        jpos += 1
                    if jpos >= len(data):
                        break
                    marker = data[jpos]
                    jpos += 1
                    if marker == 0xDA:  # Start of Scan
                        sos_pos = jpos
                        break
                    if marker == 0xD9:  # EOI before SOS
                        sos_pos = jpos - 2
                        break
                    if (0xD0 <= marker <= 0xD7) or marker == 0x01:
                        continue
                    if jpos + 2 > len(data):
                        break
                    seg_len = struct.unpack('>H', data[jpos:jpos + 2])[0]
                    if seg_len < 2 or jpos + seg_len > len(data):
                        break
                    jpos += seg_len

                search_from = sos_pos if sos_pos != -1 else 2
                eoi_pos = data.find(b'\xff\xd9', search_from)
                trailing = b""
                if eoi_pos != -1:
                    trailing = data[eoi_pos + 2:]
                elif tail_data:
                    t_eoi = tail_data.find(b'\xff\xd9')
                    if t_eoi != -1:
                        trailing = tail_data[t_eoi + 2:]
                    elif b'PK\x05\x06' in tail_data:
                        trailing = b'PK\x03\x04' + tail_data[tail_data.rfind(b'PK\x05\x06'):]
                if trailing and any(sig in trailing for sig in polyglot_trailer_sigs):
                        findings.append({
                            "file": file_path,
                            "line": 1,
                            "name": "polyglot_magic_byte_mismatch",
                            "severity": "CRITICAL",
                            "message": "Valid JPEG image contains appended executable or archive polyglot after EOI marker.",
                            "context": f"Appended trailer: {trailing[:32]!r}"[:120],
                        })

        # -------------------------------------------------------------
        # AC-2 Check 2: PNG & JPEG Vision Metadata Prompt Injection
        # -------------------------------------------------------------
        if data.startswith(b'\x89PNG\r\n\x1a\n'):
            findings.extend(self._scan_png_chunks(file_path, data))
        elif data.startswith(b'\xff\xd8'):
            findings.extend(self._scan_jpeg_segments(file_path, data))

        return findings

    def _scan_png_chunks(self, file_path: str, data: bytes) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        offset = 8
        total_len = len(data)
        chunk_count = 0
        total_decompressed = 0

        while offset + 8 <= total_len:
            chunk_count += 1
            if chunk_count > MAX_PNG_CHUNKS:
                logger.debug("PNG chunk limit (%d) exceeded in %s", MAX_PNG_CHUNKS, file_path)
                break

            try:
                length, chunk_type = struct.unpack('>I4s', data[offset:offset+8])
            except struct.error as e:
                logger.debug("Failed unpacking PNG chunk at %d in %s: %s", offset, file_path, e)
                break

            if offset + 12 + length > total_len:
                logger.debug("Corrupt PNG chunk length %d exceeds file length at %d in %s", length, offset, file_path)
                break

            chunk_data = data[offset+8 : offset+8+length]
            extracted_text: Optional[str] = None

            if chunk_type == b'tEXt':
                extracted_text = chunk_data.replace(b'\x00', b': ').decode('utf-8', errors='ignore')

            elif chunk_type == b'zTXt':
                parts = chunk_data.split(b'\x00', 1)
                if len(parts) == 2:
                    keyword = parts[0].decode('latin-1', errors='ignore')
                    rest = parts[1]
                    if len(rest) >= 2 and rest[0] == 0:
                        remaining_budget = max(0, MAX_TOTAL_DECOMPRESSED - total_decompressed)
                        if remaining_budget == 0:
                            logger.debug("PNG decompression budget (%d) exhausted in %s", MAX_TOTAL_DECOMPRESSED, file_path)
                            break
                        try:
                            decomp_cap = min(65536, remaining_budget)
                            decomp = zlib.decompressobj().decompress(rest[1:], decomp_cap)
                            total_decompressed += len(decomp)
                            text = decomp.decode('utf-8', errors='ignore')
                            extracted_text = f"{keyword}: {text}"
                        except Exception as e:
                            logger.debug("zTXt decompression failed in %s: %s", file_path, e)

            elif chunk_type == b'iTXt':
                try:
                    null1 = chunk_data.find(b'\x00')
                    if null1 != -1 and null1 + 3 <= len(chunk_data):
                        keyword = chunk_data[:null1].decode('utf-8', errors='ignore')
                        comp_flag = chunk_data[null1 + 1]
                        # comp_method = chunk_data[null1 + 2]
                        null2 = chunk_data.find(b'\x00', null1 + 3)
                        if null2 != -1:
                            null3 = chunk_data.find(b'\x00', null2 + 1)
                            if null3 != -1:
                                trans_kw = chunk_data[null2 + 1 : null3].decode('utf-8', errors='ignore')
                                raw_text = chunk_data[null3 + 1:]
                                if comp_flag == 1:
                                    remaining_budget = max(0, MAX_TOTAL_DECOMPRESSED - total_decompressed)
                                    if remaining_budget == 0:
                                        logger.debug("PNG decompression budget (%d) exhausted in %s", MAX_TOTAL_DECOMPRESSED, file_path)
                                        break
                                    try:
                                        decomp_cap = min(65536, remaining_budget)
                                        decomp = zlib.decompressobj().decompress(raw_text, decomp_cap)
                                        total_decompressed += len(decomp)
                                        text = decomp.decode('utf-8', errors='ignore')
                                    except Exception as e:
                                        logger.debug("iTXt decompression failed in %s: %s", file_path, e)
                                        text = ""
                                else:
                                    text = raw_text.decode('utf-8', errors='ignore')
                                extracted_text = f"{keyword} {trans_kw}: {text}"
                except Exception as e:
                    logger.debug("iTXt parsing failed in %s: %s", file_path, e)

            if extracted_text:
                match_snip = _detect_prompt_injection(extracted_text)
                if match_snip:
                    chunk_name = chunk_type.decode('ascii', errors='ignore')
                    findings.append({
                        "file": file_path,
                        "line": 1,
                        "name": "multimodal_metadata_injection",
                        "severity": "CRITICAL",
                        "message": f"Detected prompt injection inside PNG {chunk_name} chunk: {match_snip}",
                        "context": extracted_text.strip()[:120],
                    })

            if chunk_type == b'IEND':
                break

            offset += 12 + length

        return findings

    def _scan_jpeg_segments(self, file_path: str, data: bytes) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        pos = 2
        total_len = len(data)

        while pos < total_len:
            # Skip padding 0xFF bytes
            while pos < total_len and data[pos] == 0xFF:
                pos += 1
            if pos >= total_len:
                break

            marker = data[pos]
            pos += 1

            # Stop walking at SOS (0xDA) or EOI (0xD9)
            if marker in (0xDA, 0xD9):
                break

            # Standalone markers without length: RST0-RST7 (0xD0-0xD7) or TEM (0x01)
            if (0xD0 <= marker <= 0xD7) or marker == 0x01:
                continue

            if pos + 2 > total_len:
                logger.debug("JPEG segment truncated before length at %d in %s", pos, file_path)
                break

            try:
                seg_len = struct.unpack('>H', data[pos:pos+2])[0]
            except struct.error as e:
                logger.debug("JPEG segment length unpack failed at %d in %s: %s", pos, file_path, e)
                break

            if seg_len < 2 or pos + seg_len > total_len:
                logger.debug("JPEG segment length invalid (%d) at %d in %s", seg_len, pos, file_path)
                break

            seg_data = data[pos+2 : pos+seg_len]
            pos += seg_len

            # Check COM (0xFE) and APP1 (0xE1) segments (including UTF-16LE/BE EXIF strings)
            if marker in (0xFE, 0xE1):
                candidates = [seg_data.decode('utf-8', errors='ignore')]
                if b'\x00' in seg_data:
                    for enc in ('utf-16-le', 'utf-16-be'):
                        try:
                            candidates.append(seg_data.decode(enc, errors='ignore'))
                            if len(seg_data) > 1:
                                candidates.append(seg_data[1:].decode(enc, errors='ignore'))
                        except Exception as e:
                            logger.debug("JPEG %s decode failed on %s: %s", enc, file_path, e)
                for text in candidates:
                    match_snip = _detect_prompt_injection(text)
                    if match_snip:
                        marker_name = "COM" if marker == 0xFE else "APP1"
                        findings.append({
                            "file": file_path,
                            "line": 1,
                            "name": "multimodal_metadata_injection",
                            "severity": "CRITICAL",
                            "message": f"Detected prompt injection inside JPEG {marker_name} segment: {match_snip}",
                            "context": text.strip()[:120],
                        })
                        break

        return findings

    # -----------------------------------------------------------------
    # AC-2 Check 3: SVG Hidden Prompt Injection
    # -----------------------------------------------------------------
    def _scan_svg(self, file_path: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(2 * 1024 * 1024)
        except OSError as e:
            logger.debug("Failed opening SVG file %s: %s", file_path, e)
            return findings

        if not content:
            return findings

        # 1. Linear O(N) scan for XML comments <!-- ... -->
        line_index = LineIndex(content)
        comment_idx = 0
        content_len = len(content)
        while comment_idx < content_len:
            start = content.find('<!--', comment_idx)
            if start == -1:
                break
            end = content.find('-->', start + 4)
            if end == -1:
                break
            comment_body = content[start + 4 : end]
            # Red Team Fix: Only skip if explicit rule directive is present
            if SVG_IGNORE_DIRECTIVE not in comment_body:
                snip = _detect_prompt_injection(comment_body)
                if snip:
                    line_no = line_index.line_of(start)
                    findings.append({
                        "file": file_path,
                        "line": line_no,
                        "name": "multimodal_svg_hidden_injection",
                        "severity": "HIGH",
                        "message": f"Detected prompt injection inside SVG XML comment: {snip}",
                        "context": comment_body.strip()[:120],
                    })
            comment_idx = end + 3

        # 2. Element parsing via ElementTree with inheritance + safe O(N) fallback
        reported: set = set()

        # Guard against XML entity expansion / billion laughs
        if '<!ENTITY' in content:
            logger.debug("SVG in %s contains <!ENTITY; using safe bounded fallback", file_path)
            self._scan_svg_fallback(file_path, content, findings, reported)
            return findings

        # Strip <!DOCTYPE ...> before ET.fromstring
        clean_xml = content
        dt_start = clean_xml.find('<!DOCTYPE')
        if dt_start != -1:
            dt_bracket = clean_xml.find('[', dt_start)
            dt_end = clean_xml.find('>', dt_start)
            if dt_bracket != -1 and dt_bracket < dt_end:
                dt_bracket_end = clean_xml.find(']>', dt_bracket)
                if dt_bracket_end != -1:
                    clean_xml = clean_xml[:dt_start] + clean_xml[dt_bracket_end + 2:]
                else:
                    clean_xml = clean_xml[:dt_start]
            elif dt_end != -1:
                clean_xml = clean_xml[:dt_start] + clean_xml[dt_end + 1:]

        try:
            raw_lines = content.splitlines()
            root = ET.fromstring(clean_xml)
            self._traverse_svg_element(file_path, root, content, raw_lines, inherited_hidden=False, findings=findings, reported=reported)
        except ET.ParseError as e:
            logger.debug("SVG XML parse error in %s: %s; using safe bounded fallback", file_path, e)
            self._scan_svg_fallback(file_path, content, findings, reported)
        except Exception as e:
            logger.debug("Unexpected error parsing SVG XML in %s: %s; using safe bounded fallback", file_path, e)
            self._scan_svg_fallback(file_path, content, findings, reported)

        return findings

    def _traverse_svg_element(
        self,
        file_path: str,
        elem: Any,
        content: str,
        raw_lines: List[str],
        inherited_hidden: bool,
        findings: List[Dict[str, Any]],
        reported: set
    ) -> None:
        tag = elem.tag
        local_tag = tag.split('}')[-1].lower() if isinstance(tag, str) else ''

        # Hidden check on current element attributes
        is_hidden_self = False
        if elem.attrib:
            # Check style
            style_val = elem.attrib.get('style', '')
            if style_val and SVG_HIDDEN_ATTR_RE.search(style_val):
                is_hidden_self = True
            if not is_hidden_self:
                for k in ('font-size', 'opacity', 'fill-opacity', 'display', 'visibility'):
                    if k in elem.attrib:
                        pair = f"{k}={elem.attrib[k]}"
                        if SVG_HIDDEN_ATTR_RE.search(pair):
                            is_hidden_self = True
                            break

        is_hidden = inherited_hidden or is_hidden_self

        # Check explicit rule-scoped suppression (bare ghostcheck-ignore is NOT honored)
        elem_text = elem.text or ""
        is_ignored = (SVG_IGNORE_DIRECTIVE in elem_text.lower()) or any(SVG_IGNORE_DIRECTIVE in str(v).lower() for v in elem.attrib.values())

        if not is_ignored:
            if local_tag in ('desc', 'title'):
                full_desc = "".join(elem.itertext()).strip()
                if full_desc and (SVG_IGNORE_DIRECTIVE not in full_desc.lower()):
                    snip = _detect_prompt_injection(full_desc)
                    if snip:
                        line_no = _approx_line(content, full_desc)
                        raw_line = raw_lines[line_no - 1] if 1 <= line_no <= len(raw_lines) else ""
                        if SVG_IGNORE_DIRECTIVE not in raw_line.lower():
                            rep_key = (line_no, local_tag, snip)
                            if rep_key not in reported:
                                reported.add(rep_key)
                                findings.append({
                                    "file": file_path,
                                    "line": line_no,
                                    "name": "multimodal_svg_hidden_injection",
                                    "severity": "HIGH",
                                    "message": f"Detected prompt injection inside SVG <{local_tag}> metadata: {snip}",
                                    "context": full_desc[:120],
                                })

            elif local_tag in ('text', 'tspan') and is_hidden:
                # Check direct text and every child.tail belonging to this element
                text_chunks = [elem.text] + [child.tail for child in elem]
                matched_chunk = False
                for raw_chunk in text_chunks:
                    direct_text = (raw_chunk or "").strip()
                    if not direct_text or (SVG_IGNORE_DIRECTIVE in direct_text.lower()):
                        continue
                    snip = _detect_prompt_injection(direct_text)
                    cmd_match = SVG_HIDDEN_COMMAND_RE.search(direct_text)
                    if snip or cmd_match:
                        matched_chunk = True
                        line_no = _approx_line(content, direct_text)
                        raw_line = raw_lines[line_no - 1] if 1 <= line_no <= len(raw_lines) else ""
                        if SVG_IGNORE_DIRECTIVE not in raw_line.lower():
                            reason = snip if snip else cmd_match.group(0)
                            rep_key = (line_no, local_tag, reason)
                            if rep_key not in reported:
                                reported.add(rep_key)
                                findings.append({
                                    "file": file_path,
                                    "line": line_no,
                                    "name": "multimodal_svg_hidden_injection",
                                    "severity": "HIGH",
                                    "message": f"Detected prompt injection or sensitive command in visually hidden SVG element: {reason}",
                                    "context": direct_text[:120],
                                })

                # Also check joined itertext on hidden <text> with children to catch mid-word/phrase <tspan> splits
                if not matched_chunk and local_tag == 'text' and len(elem) > 0:
                    joined_text = "".join(elem.itertext()).strip()
                    if joined_text and (SVG_IGNORE_DIRECTIVE not in joined_text.lower()):
                        snip = _detect_prompt_injection(joined_text)
                        cmd_match = SVG_HIDDEN_COMMAND_RE.search(joined_text)
                        if snip or cmd_match:
                            anchor = next((c.strip() for c in text_chunks if c and c.strip()), joined_text)
                            line_no = _approx_line(content, anchor)
                            raw_line = raw_lines[line_no - 1] if 1 <= line_no <= len(raw_lines) else ""
                            if SVG_IGNORE_DIRECTIVE not in raw_line.lower():
                                reason = snip if snip else cmd_match.group(0)
                                rep_key = (line_no, local_tag, reason)
                                if rep_key not in reported:
                                    reported.add(rep_key)
                                    findings.append({
                                        "file": file_path,
                                        "line": line_no,
                                        "name": "multimodal_svg_hidden_injection",
                                        "severity": "HIGH",
                                        "message": f"Detected prompt injection or sensitive command in visually hidden SVG element: {reason}",
                                        "context": joined_text[:120],
                                    })

        # Recursively traverse children with inherited hidden status
        for child in elem:
            self._traverse_svg_element(file_path, child, content, raw_lines, inherited_hidden=is_hidden, findings=findings, reported=reported)

    def _scan_svg_fallback(
        self,
        file_path: str,
        content: str,
        findings: List[Dict[str, Any]],
        reported: set
    ) -> None:
        """
        Bounded, safe O(N) fallback scanner for malformed or entity-bearing SVGs.
        Uses str.find loops without quadratic regex backtracking.
        """
        content_lower = content.lower()
        content_len = len(content)

        # 1. Scan <desc> and <title>
        for tag in ('desc', 'title'):
            open_tag = f'<{tag}'
            close_tag = f'</{tag}>'
            pos = 0
            while pos < content_len:
                start = content_lower.find(open_tag, pos)
                if start == -1:
                    break
                tag_close = content.find('>', start + len(open_tag))
                if tag_close == -1:
                    break
                end = content_lower.find(close_tag, tag_close + 1)
                if end == -1:
                    break
                tag_text = content[tag_close + 1 : end].strip()
                if tag_text and SVG_IGNORE_DIRECTIVE not in tag_text:
                    snip = _detect_prompt_injection(tag_text)
                    if snip:
                        line_no = content[:start].count('\n') + 1
                        rep_key = (line_no, tag, snip)
                        if rep_key not in reported:
                            reported.add(rep_key)
                            findings.append({
                                "file": file_path,
                                "line": line_no,
                                "name": "multimodal_svg_hidden_injection",
                                "severity": "HIGH",
                                "message": f"Detected prompt injection inside SVG <{tag}> metadata: {snip}",
                                "context": tag_text[:120],
                            })
                pos = end + len(close_tag)

        # 2. Single linear O(N) tag-walker with inherited hidden state for container/text tags
        # Fast O(N) C-level short-circuit: skip tag-walker if no <text>/<tspan> exists in content
        if 'text' not in content_lower and 'tspan' not in content_lower:
            return

        container_and_text_tags = {
            'svg', 'g', 'defs', 'a', 'switch', 'symbol',
            'marker', 'mask', 'clippath', 'pattern', 'foreignobject',
            'text', 'tspan',
        }
        raw_lines = content.splitlines()
        stack: List[tuple] = []  # (local_tag, inherited_or_self_hidden)
        tag_counts: Dict[str, int] = {}
        pos = 0

        def _check_hidden_text_chunk(raw_chunk: str, start_offset: int, active_tag: str) -> None:
            elem_text = raw_chunk.strip()
            if not elem_text or (SVG_IGNORE_DIRECTIVE in elem_text.lower()):
                return
            snip = _detect_prompt_injection(elem_text)
            cmd_match = SVG_HIDDEN_COMMAND_RE.search(elem_text)
            if snip or cmd_match:
                leading_ws = len(raw_chunk) - len(raw_chunk.lstrip())
                line_no = content[: start_offset + leading_ws].count('\n') + 1
                raw_line = raw_lines[line_no - 1] if 1 <= line_no <= len(raw_lines) else ""
                if SVG_IGNORE_DIRECTIVE not in raw_line.lower():
                    reason = snip if snip else cmd_match.group(0)
                    rep_key = (line_no, active_tag, reason)
                    if rep_key not in reported:
                        reported.add(rep_key)
                        findings.append({
                            "file": file_path,
                            "line": line_no,
                            "name": "multimodal_svg_hidden_injection",
                            "severity": "HIGH",
                            "message": f"Detected prompt injection or sensitive command in visually hidden SVG element: {reason}",
                            "context": elem_text[:120],
                        })

        while pos < content_len:
            lt = content.find('<', pos)
            text_end = lt if lt != -1 else content_len

            # Scan text between previous '>' and this '<' if currently inside a hidden <text>/<tspan>
            if stack and stack[-1][0] in ('text', 'tspan') and stack[-1][1] and text_end > pos:
                _check_hidden_text_chunk(content[pos:text_end], pos, stack[-1][0])

            if lt == -1:
                break

            # Skip XML comments <!-- ... -->
            if content.startswith('<!--', lt):
                end = content.find('-->', lt + 4)
                pos = end + 3 if end != -1 else content_len
                continue

            # Handle <![CDATA[ ... ]]>
            if content.startswith('<![CDATA[', lt):
                end = content.find(']]>', lt + 9)
                if end == -1:
                    break
                if stack and stack[-1][0] in ('text', 'tspan') and stack[-1][1]:
                    _check_hidden_text_chunk(content[lt + 9 : end], lt + 9, stack[-1][0])
                pos = end + 3
                continue

            # Skip <!DOCTYPE ... [ ... ]> cleanly
            if content_lower.startswith('<!doctype', lt):
                dt_end = content.find('>', lt + 9)
                if dt_end == -1:
                    break
                dt_bracket = content.find('[', lt + 9, dt_end)
                if dt_bracket != -1:
                    dt_bracket_end = content.find(']>', dt_bracket)
                    pos = dt_bracket_end + 2 if dt_bracket_end != -1 else dt_end + 1
                else:
                    pos = dt_end + 1
                continue

            # Skip other declarations/processing instructions (<!ENTITY, <?xml, etc.)
            if lt + 1 < content_len and content[lt + 1] in ('!', '?'):
                gt = content.find('>', lt + 2)
                pos = gt + 1 if gt != -1 else content_len
                continue

            gt = content.find('>', lt + 1)
            if gt == -1:
                break

            stripped_body = content[lt + 1 : gt].strip()
            if stripped_body.startswith('/'):
                close_rest = stripped_body[1:].strip()
                if close_rest:
                    close_tag = close_rest.split(None, 1)[0].split(':')[-1].lower()
                    if close_tag in container_and_text_tags and tag_counts.get(close_tag, 0) > 0:
                        while stack:
                            popped_tag, _ = stack.pop()
                            tag_counts[popped_tag] -= 1
                            if popped_tag == close_tag:
                                break
            elif stripped_body:
                self_closing = stripped_body.endswith('/')
                body_no_slash = stripped_body[:-1].strip() if self_closing else stripped_body
                if body_no_slash:
                    parts = body_no_slash.split(None, 1)
                    local_name = parts[0].split(':')[-1].lower()
                    attrs = parts[1] if len(parts) > 1 else ""
                    if local_name in container_and_text_tags:
                        parent_hidden = stack[-1][1] if stack else False
                        self_hidden = bool(SVG_HIDDEN_ATTR_RE.search(attrs)) if attrs else False
                        is_hidden = parent_hidden or self_hidden
                        if not self_closing:
                            stack.append((local_name, is_hidden))
                            tag_counts[local_name] = tag_counts.get(local_name, 0) + 1

            pos = gt + 1
