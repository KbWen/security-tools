import json
import os
from datetime import datetime
from ..interfaces import BaseReporterPlugin
from .. import __version__

class SarifReporter(BaseReporterPlugin):
    plugin_name = "sarif"
    @property
    def name(self) -> str:
        return "sarif"

    def __init__(self, version=None):
        self.version = version or __version__

    def report(self, findings, stream=None, **kwargs):
        sarif_log = {
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "GhostCheck",
                            "version": self.version,
                            "informationUri": "https://github.com/KbWen/security-tools",
                            "rules": self._get_rules(findings)
                        }
                    },
                    "results": self._get_results(findings)
                }
            ]
        }
        output_path = kwargs.get('output_path', 'ghostcheck-report.sarif')
        
        if stream:
            json.dump(sarif_log, stream, indent=2)
        else:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(sarif_log, f, indent=2)
            print(f"SARIF report generated at {output_path}")

    def _get_rule_id(self, f):
        return f.get('name') or f.get('pattern_name') or f.get('rule_name') or f.get('rule_id') or f.get('package') or 'generic-security-finding'

    def _get_rules(self, findings):
        rules = {}
        for f in findings:
            rule_id = self._get_rule_id(f)
            if rule_id not in rules:
                desc = f.get('message') or f.get('suggestion') or f.get('description') or 'Security finding detected by GhostCheck'
                rules[rule_id] = {
                    "id": rule_id,
                    "shortDescription": {
                        "text": str(desc)
                    },
                    "defaultConfiguration": {
                        "level": self._map_severity(f.get('severity', 'MEDIUM'))
                    }
                }
        return list(rules.values())

    def _get_results(self, findings):
        results = []
        for f in findings:
            rule_id = self._get_rule_id(f)
            raw_line = f.get('line', 1)
            try:
                start_line = max(1, int(raw_line))
            except (ValueError, TypeError):
                start_line = 1
            msg = f.get('message') or f.get('suggestion') or f.get('description') or f'Security finding: {rule_id}'
            uri = str(f.get('file') or 'unknown').replace('\\', '/')
            results.append({
                "ruleId": rule_id,
                "message": {
                    "text": str(msg)
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri
                            },
                            "region": {
                                "startLine": start_line
                            }
                        }
                    }
                ],
                "level": self._map_severity(f.get('severity', 'MEDIUM'))
            })
        return results

    def _map_severity(self, severity):
        mapping = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note"
        }
        return mapping.get(str(severity or 'MEDIUM').upper(), "warning")
