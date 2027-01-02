import re
import os
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex, read_file_text

logger = logging.getLogger(__name__)
_XML_COMMENT_RE = re.compile(r'<!--[\s\S]*?-->')

class MobileConfigAuditor(BaseScannerPlugin):
    plugin_name = "mobileconfigauditor"

    @property
    def name(self) -> str:
        return "mobileconfigauditor"

    @property
    def description(self) -> str:
        return "Scanner plugin for MobileConfigAuditor"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        target_patterns = [r'^AndroidManifest\.xml$', r'^Info\.plist$', r'^(?:GoogleService-Info\.plist|google-services\.json)$']
        for file_path in files:
            filename = os.path.basename(file_path)
            if not any(re.match(pat, filename, re.IGNORECASE) for pat in target_patterns):
                continue
            try:
                content = read_file_text(file_path)
                findings.extend(self.scan_file(file_path, content))
            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def __init__(self):
        self.rules = [
            {
                "name": "android_debuggable_enabled",
                "file_pattern": r'^AndroidManifest\.xml$',
                "pattern": r'android:debuggable\s*=\s*["\']true["\']',
                "severity": "CRITICAL",
                "message": "Android application is marked as debuggable.",
                "remediation": "Set android:debuggable to 'false' in production manifests."
            },
            {
                "name": "android_allow_backup_enabled",
                "file_pattern": r'^AndroidManifest\.xml$',
                "pattern": r'android:allowBackup\s*=\s*["\']true["\']',
                "severity": "MEDIUM",
                "message": "Android backup is enabled, which may leak app data via adb backup.",
                "remediation": "Set android:allowBackup to 'false' if app handles sensitive data."
            },
            {
                "name": "ios_app_transport_security_insecure",
                "file_pattern": r'^Info\.plist$',
                "pattern": r'<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>',
                "severity": "HIGH",
                "message": "iOS App Transport Security (ATS) is disabled (NSAllowsArbitraryLoads=true).",
                "remediation": "Enable ATS and whitelist specific domains if needed."
            },
            {
                "name": "mobile_hardcoded_google_api_key",
                "file_pattern": r'^(?:GoogleService-Info\.plist|google-services\.json)$',
                "pattern": r'(AIza[0-9A-Za-z-_]{35})',
                "severity": "HIGH",
                "message": "Potential hardcoded Google API Key found in mobile configuration file.",
                "remediation": "Ensure this key is restricted in Google Cloud Console by package name/signature."
            }
        ]

    def scan_file(self, file_path, content):
        findings = []
        filename = os.path.basename(file_path)
        clean_content = _XML_COMMENT_RE.sub(
            lambda m: "".join("\n" if c == "\n" else " " for c in m.group(0)),
            content,
        ) if filename.lower().endswith(('.xml', '.plist')) else content
        line_index = LineIndex(clean_content)
        
        for rule in self.rules:
            if not re.match(rule['file_pattern'], filename, re.IGNORECASE):
                continue
            
            matches = re.finditer(rule['pattern'], clean_content)
            for match in matches:
                line_num = line_index.line_of(match.start())
                val = match.group(0).strip()
                masked = val
                if rule['name'] == "mobile_hardcoded_google_api_key":
                    masked = val[:4] + "*" * (len(val) - 8) + val[-4:] if len(val) > 8 else "****"
                
                findings.append({
                    "file": file_path,
                    "line": line_num,
                    "name": rule['name'],
                    "severity": rule['severity'],
                    "message": rule['message'],
                    "remediation": rule['remediation'],
                    "value_preview": masked,
                    "context": masked
                })
        return findings
