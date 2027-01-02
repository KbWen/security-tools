import bisect
import contextlib
import os
import re
import threading
from typing import Optional

_NEWLINE_RE = re.compile(r"\n")
_FILE_CONTENT_LOCAL = threading.local()
_MISSING = object()


class LineIndex:
    """O(N) build, O(log L) offset-to-1-based-line-number mapper."""

    __slots__ = ("_newlines",)

    def __init__(self, content: str):
        self._newlines = [m.start() for m in _NEWLINE_RE.finditer(content)]

    def line_of(self, offset: int) -> int:
        """Return 1-based line number for a 0-based character offset."""
        if offset <= 0:
            return 1
        return bisect.bisect_left(self._newlines, offset) + 1


@contextlib.contextmanager
def file_content_context(file_path: str, content: str):
    """
    Bind pre-read (and AC-S8 line-truncated) file content to the current worker
    thread so built-in scanner plugins avoid redundant disk I/O.
    """
    cache = getattr(_FILE_CONTENT_LOCAL, "contents", None)
    if cache is None:
        cache = {}
        _FILE_CONTENT_LOCAL.contents = cache
    norm = os.path.normcase(os.path.normpath(file_path))
    prev = cache.get(norm, _MISSING)
    cache[norm] = content
    try:
        yield
    finally:
        if prev is _MISSING:
            cache.pop(norm, None)
        else:
            cache[norm] = prev


def get_cached_file_content(file_path: str) -> Optional[str]:
    """Return thread-local pre-read file content if available, else None."""
    cache = getattr(_FILE_CONTENT_LOCAL, "contents", None)
    if cache is None:
        return None
    norm = os.path.normcase(os.path.normpath(file_path))
    return cache.get(norm)


def read_file_text(file_path: str, max_bytes: Optional[int] = None) -> str:
    """
    Return pre-read file content when running inside Scanner's thread-local
    context, or fall back to reading from disk for standalone plugin calls.
    """
    cached = get_cached_file_content(file_path)
    if cached is not None:
        return cached[:max_bytes] if max_bytes is not None else cached
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read(max_bytes) if max_bytes is not None else f.read()


_HASH_COMMENT_EXTS = frozenset(
    {".py", ".pyw", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".sh", ".bash", ".rb", ".ps1"}
)
_SLASH_COMMENT_EXTS = frozenset(
    {".js", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".go", ".java", ".kt", ".dart", ".swift", ".php", ".cs", ".cpp", ".c", ".h"}
)
_BACKTICK_STRING_EXTS = frozenset({".js", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".go"})


def strip_comments_preserving_strings(content: str, file_path: str) -> str:
    """
    Linear O(N) comment stripper that preserves character and newline offsets
    while leaving quoted string literals (such as 'https://example.com' or '#tag')
    intact.
    """
    ext = os.path.splitext(file_path)[1].lower()
    use_hash = ext in _HASH_COMMENT_EXTS
    use_slash = ext in _SLASH_COMMENT_EXTS
    use_backtick = ext in _BACKTICK_STRING_EXTS
    is_python = ext in (".py", ".pyw")
    is_ps1 = ext == ".ps1"

    out = []
    n = len(content)
    i = 0

    while i < n:
        ch = content[i]

        # Python triple-quoted strings/docstrings
        if is_python and ch in ('"', "'") and content[i : i + 3] == ch * 3:
            quote = ch * 3
            # Check if this triple-quoted block is a standalone docstring (preceded only by whitespace/newline)
            j = i - 1
            while j >= 0 and content[j] in (" ", "\t"):
                j -= 1
            is_docstring = (j < 0 or content[j] == "\n")
            end_pos = i + 3
            while end_pos < n:
                if content[end_pos] == "\\" and end_pos + 1 < n:
                    end_pos += 2
                    continue
                if content[end_pos : end_pos + 3] == quote:
                    end_pos += 3
                    break
                end_pos += 1
            segment = content[i:end_pos]
            if is_docstring:
                out.append("".join("\n" if c == "\n" else " " for c in segment))
            else:
                out.append(segment)
            i = end_pos
            continue

        # Single / double / backtick string literals (preserved verbatim)
        if ch in ('"', "'") or (use_backtick and ch == "`"):
            quote = ch
            start = i
            i += 1
            while i < n:
                c = content[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                if c == "\n" and quote != "`":
                    break
                i += 1
            out.append(content[start:i])
            continue

        # Block comments: /* ... */
        if use_slash and ch == "/" and i + 1 < n and content[i + 1] == "*":
            end = content.find("*/", i + 2)
            end_pos = end + 2 if end != -1 else n
            out.append("".join("\n" if c == "\n" else " " for c in content[i:end_pos]))
            i = end_pos
            continue

        # HTML/XML comments: <!-- ... -->
        if ch == "<" and content[i : i + 4] == "<!--":
            end = content.find("-->", i + 4)
            end_pos = end + 3 if end != -1 else n
            out.append("".join("\n" if c == "\n" else " " for c in content[i:end_pos]))
            i = end_pos
            continue

        # PowerShell block comments: <# ... #>
        if is_ps1 and ch == "<" and i + 1 < n and content[i + 1] == "#":
            end = content.find("#>", i + 2)
            end_pos = end + 2 if end != -1 else n
            out.append("".join("\n" if c == "\n" else " " for c in content[i:end_pos]))
            i = end_pos
            continue

        # Single-line // comments (outside string literals, so https:// is safe!)
        if use_slash and ch == "/" and i + 1 < n and content[i + 1] == "/":
            nl = content.find("\n", i)
            end_pos = nl if nl != -1 else n
            out.append(" " * (end_pos - i))
            i = end_pos
            continue

        # Single-line # comments
        if ch == "#":
            if use_hash:
                nl = content.find("\n", i)
                end_pos = nl if nl != -1 else n
                out.append(" " * (end_pos - i))
                i = end_pos
                continue
            elif use_slash:
                # Only strip leading `#` lines (shebangs / preprocessor comments) in slash languages
                j = i - 1
                while j >= 0 and content[j] in (" ", "\t"):
                    j -= 1
                if j < 0 or content[j] == "\n":
                    nl = content.find("\n", i)
                    end_pos = nl if nl != -1 else n
                    out.append(" " * (end_pos - i))
                    i = end_pos
                    continue

        out.append(ch)
        i += 1

    return "".join(out)
