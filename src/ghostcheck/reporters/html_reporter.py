import json
import os
import html
from datetime import datetime
from ..interfaces import BaseReporterPlugin

class HTMLReporter(BaseReporterPlugin):
    plugin_name = "html"
    @property
    def name(self) -> str:
        return "html"

    def __init__(self, output_path="ghostcheck-report.html"):
        self.output_path = output_path

    def report(self, findings, stream=None, **kwargs):
        grade = kwargs.get('grade', 'F')
        score_val = kwargs.get('score_val', 0)
        safe_grade_class = str(grade).upper() if str(grade).upper() in {'A', 'B', 'C', 'D', 'F'} else 'F'
        escaped_grade = html.escape(str(grade))
        escaped_score = html.escape(str(score_val))
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        severity_colors = {
            "CRITICAL": "#ff4d4f",
            "HIGH": "#ff7a45",
            "MEDIUM": "#ffc53d",
            "LOW": "#40a9ff",
            "INFO": "#73d13d"
        }
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GhostCheck Security Report</title>
    <style>
        body {{ font-family: 'Inter', -apple-system, sans-serif; background: #f0f2f5; margin: 0; padding: 20px; color: #1f1f1f; }}
        .container {{ max-width: 1000px; margin: 0 auto; }}
        .card {{ background: white; border-radius: 12px; padding: 24px; box-shadow: 0 4px 12px rgba(0,0,0,0.05); margin-bottom: 24px; }}
        .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #f0f0f0; padding-bottom: 16px; }}
        .score-box {{ text-align: center; padding: 16px; border-radius: 12px; min-width: 120px; }}
        .grade-A {{ background: #f6ffed; color: #52c41a; border: 1px solid #b7eb8f; }}
        .grade-B {{ background: #e6f7ff; color: #1890ff; border: 1px solid #91d5ff; }}
        .grade-C {{ background: #fffbe6; color: #faad14; border: 1px solid #ffe58f; }}
        .grade-D {{ background: #fff7e6; color: #ff7a45; border: 1px solid #ffd591; }}
        .grade-F {{ background: #fff1f0; color: #f5222d; border: 1px solid #ffa39e; }}
        .grade-text {{ font-size: 48px; font-weight: bold; margin: 0; }}
        .finding {{ border-left: 4px solid #ddd; padding: 12px 16px; margin-bottom: 12px; background: #fafafa; }}
        .severity {{ font-weight: bold; border-radius: 4px; padding: 2px 8px; font-size: 12px; color: white; display: inline-block; margin-bottom: 8px; }}
        .finding-title {{ font-weight: bold; font-size: 16px; margin-bottom: 4px; }}
        .finding-loc {{ color: #8c8c8c; font-size: 14px; margin-bottom: 8px; }}
        .context {{ font-family: monospace; background: #f5f5f5; padding: 8px; border-radius: 4px; display: block; overflow-x: auto; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="card header">
            <div>
                <h1>GhostCheck Scan Dashboard</h1>
                <p>Generated at: {now}</p>
            </div>
            <div class="score-box grade-{safe_grade_class}">
                <p style="margin:0; font-size:14px;">Security Grade</p>
                <div class="grade-text">{escaped_grade}</div>
                <p style="margin:0; font-size:14px;">Score: {escaped_score}/100</p>
            </div>
        </div>

        <div class="card">
            <h2>Scan Findings ({len(findings)})</h2>
            <div id="findings-list">
        """
        
        for f in findings:
            sev = f.get('severity') or 'INFO'
            sev_str = str(sev).upper()
            color = severity_colors.get(sev_str, "#8c8c8c")
            escaped_sev = html.escape(sev_str)
            title = f.get('name') or f.get('pattern_name') or f.get('rule_name') or f.get('package') or "Security Issue"
            loc = f"{f.get('file')}:{f.get('line')}" if f.get('line') else f.get('file', 'N/A')
            owasp = f.get('owasp_llm', '')
            
            # Escape fields to prevent XSS and HTML structure breakage
            escaped_title = html.escape(str(title))
            escaped_loc = html.escape(str(loc))
            escaped_owasp = html.escape(str(owasp)) if owasp else ''
            escaped_message = html.escape(str(f.get('message', '')))
            escaped_remediation = html.escape(str(f.get('remediation') or f.get('suggestion', 'N/A')))
            
            # Defense-in-depth masking for plain credentials in HTML context
            raw_val = f.get('_raw_value')
            context_val = f.get('context') or f.get('value_preview', '')
            escaped_context = ""
            if context_val:
                context_str = str(context_val)
                if raw_val is not None and str(raw_val) != "":
                    raw_str = str(raw_val)
                    if raw_str in context_str:
                        masked_val = raw_str[:4] + "*" * (len(raw_str) - 8) + raw_str[-4:] if len(raw_str) > 8 else "****"
                        context_str = context_str.replace(raw_str, masked_val)
                escaped_context = html.escape(context_str)
                
            html_content += f"""
                <div class="finding" style="border-left-color: {color}">
                    <div class="severity" style="background: {color}">{escaped_sev}</div>
                    {f'<span class="severity" style="background: #1f1f1f; margin-left: 8px;">{escaped_owasp}</span>' if escaped_owasp else ''}
                    <div class="finding-title">{escaped_title}</div>
                    <div class="finding-loc">Location: {escaped_loc}</div>
                    <p>{escaped_message}</p>
                    {f'<code class="context">{escaped_context}</code>' if escaped_context else ''}
                    <p><strong>Fix:</strong> {escaped_remediation}</p>
                </div>
            """
            
        html_content += """
            </div>
        </div>
    </div>
</body>
</html>
        """
        
        out_path = kwargs.get('output_path') or self.output_path
        if stream:
            stream.write(html_content)
            return os.path.abspath(out_path) if kwargs.get('output_path') else None
        else:
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            print(f"HTML Report generated at {out_path}")
        return os.path.abspath(out_path)
