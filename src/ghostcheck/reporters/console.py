import json
import shutil
import sys
from ..interfaces import BaseReporterPlugin

class ConsoleReporter(BaseReporterPlugin):
    plugin_name = "console"
    @property
    def name(self) -> str:
        return "console"

    def __init__(self, use_color=True, use_unicode=True, compact=False, quiet=False):
        self.use_color = use_color
        self.use_unicode = use_unicode
        self.compact = compact
        self.quiet = quiet
        self.terminal_width = min(shutil.get_terminal_size((80, 20)).columns, 80)
        self._colors = {
            "CRITICAL": "\033[97;41;1m", # White on Red
            "HIGH": "\033[91;1m",        # Bold Red
            "MEDIUM": "\033[93;1m",      # Bold Yellow
            "LOW": "\033[94m",           # Blue
            "INFO": "\033[92m",          # Green
            "DIM": "\033[90m",           # Gray
            "RESET": "\033[0m"
        }

    def _color(self, text, severity):
        if not self.use_color:
            return text
        return f"{self._colors.get(severity, '')}{text}{self._colors['RESET']}"

    def _dim(self, text):
        """Helper to apply DIM color safely, respecting use_color flag."""
        if not self.use_color:
            return text
        return f"{self._colors['DIM']}{text}{self._colors['RESET']}"

    def report(self, findings, stream=None, **kwargs):
        def _print(*args, **kwargs_print):
            if stream:
                print(*args, **kwargs_print, file=stream)
            else:
                print(*args, **kwargs_print)

        is_quiet = kwargs.get('quiet', self.quiet)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

        if is_quiet:
            active_findings = [f for f in findings if (f.get('severity') or 'INFO').upper() not in ('INFO', 'LOW')]
            if not active_findings:
                return
            sorted_findings = sorted(active_findings, key=lambda x: severity_order.get((x.get('severity') or 'INFO').upper(), 5))
            for f in sorted_findings:
                sev = (f.get('severity') or 'INFO').upper()
                title = f.get('name') or f.get('pattern_name') or f.get('rule_name') or f.get('package') or "Issue"
                loc_file = f.get('file', '')
                loc_line = f.get('line', 0)
                msg = f.get('message') or f.get('description') or f.get('remediation') or f.get('suggestion') or f.get('value_preview') or ''
                _print(f"{loc_file}:{loc_line}: [{self._color(sev, sev)}] {title}" + (f": {msg}" if msg else ""))
            return

        is_compact = kwargs.get('compact', self.compact)

        if not findings:
            files_scanned = kwargs.get('files_scanned')
            files_ignored = kwargs.get('files_ignored', 0)
            if files_scanned == 0 and files_ignored > 0:
                return
            _print(f"\n{self._color(' [OK] ', 'INFO')} {self._color('No security issues found. Project is clean.', 'INFO')}\n")
            return

        sorted_findings = sorted(findings, key=lambda x: severity_order.get(str(x.get('severity') or 'INFO').upper(), 5))

        if is_compact:
            for f in sorted_findings:
                sev = str(f.get('severity') or 'INFO').upper()
                title = f.get('name') or f.get('pattern_name') or f.get('rule_name') or f.get('package') or "Issue"
                loc_file = f.get('file', '')
                loc_line = f.get('line', 0)
                msg = f.get('message') or f.get('description') or f.get('remediation') or f.get('suggestion') or f.get('value_preview') or ''
                _print(f"{loc_file}:{loc_line}: [{self._color(sev, sev)}] {title}" + (f": {msg}" if msg else ""))

            summary = {}
            for f in findings:
                sev = str(f.get('severity') or 'INFO').upper()
                summary[sev] = summary.get(sev, 0) + 1
            summary_line = []
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                if sev in summary:
                    summary_line.append(f"{self._color(sev, sev)}: {summary[sev]}")
            _print("Summary: " + " | ".join(summary_line))
            return

        _print(f"\n{self._color(' --- GhostCheck Scan Results --- ', 'CRITICAL')}")
        _print(self._dim('='*self.terminal_width))

        for f in sorted_findings:
            sev = str(f.get('severity') or 'INFO').upper()
            title = f.get('name') or f.get('pattern_name') or f.get('rule_name') or f.get('package') or "Issue"
            loc = f"{f.get('file')}:{f.get('line')}" if f.get('line') else f.get('file', 'N/A')
            owasp = f.get('owasp_llm', 'N/A')
            
            # Header line
            _print(f"{self._color(f' {sev:<10} ', sev)} {title}")
            _print(self._dim(f"Loc: {loc}"))
            if owasp != "N/A":
                _print(f"{self._dim('OWASP AI:')} {self._color(owasp, 'INFO')}")
            
            if 'message' in f:
                _print(f"   {f['message']}")
            
            # Defense-in-depth masking to prevent plain credentials leakage
            context = f.get('context')
            raw_val = f.get('_raw_value')
            if context:
                context_str = str(context)
                if raw_val is not None and str(raw_val) != "":
                    raw_str = str(raw_val)
                    if raw_str in context_str:
                        masked_val = raw_str[:4] + "*" * (len(raw_str) - 8) + raw_str[-4:] if len(raw_str) > 8 else "****"
                        context_str = context_str.replace(raw_str, masked_val)
                _print(f"   {self._dim('Context: ' + context_str)}")
            elif 'value_preview' in f:
                _print(f"   {self._dim('Value: ' + str(f.get('value_preview', '')))}")
            
            if 'remediation' in f:
                _print(f"   {self._color('Fix:', 'INFO')} {f['remediation']}")
            elif 'suggestion' in f:
                _print(f"   {self._color('Suggestion:', 'INFO')} {f['suggestion']}")
            _print(self._dim('-'*self.terminal_width))

        summary = {}
        for f in findings:
            sev = str(f.get('severity') or 'INFO').upper()
            summary[sev] = summary.get(sev, 0) + 1
        
        _print(f"\nSummary")
        summary_line = []
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            if sev in summary:
                summary_line.append(f"{self._color(sev, sev)}: {summary[sev]}")
        _print("   " + " | ".join(summary_line))
        _print(self._dim('='*self.terminal_width) + "\n")
