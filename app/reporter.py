import json
from datetime import datetime


def _severity_color(sev):
    return {"critical": "#ff4d4d", "high": "#ff9900", "medium": "#ffd633"}.get(sev, "#888")


def _render_path(path):
    """Render a path as a styled attack chain."""
    if not path:
        return ""
    html = '<div class="chain">'
    for i, (node, rel) in enumerate(path):
        label = node.split("@")[0] if "@" in node else node
        if i == 0:
            html += f'<span class="chain-node start">{label}</span>'
        else:
            rel_label = rel or "→"
            html += f'<span class="chain-arrow">{rel_label}</span>'
            is_last = i == len(path) - 1
            cls = "chain-node da" if is_last else "chain-node"
            html += f'<span class="{cls}">{label}</span>'
    html += "</div>"
    return html


def generate_report(job_id):
    with open(f"/tmp/results/{job_id}.json") as f:
        data = json.load(f)

    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    critical = [x for x in data if x.get("severity") == "critical"]
    high = [x for x in data if x.get("severity") == "high"]
    medium = [x for x in data if x.get("severity") == "medium"]

    findings_html = ""
    for f in data:
        sev = f.get("severity", "info")
        color = _severity_color(sev)
        findings_html += f"""
        <div class="finding" style="border-left:5px solid {color}">
          <div class="finding-title">{f.get('title','Unknown')}</div>
          <div class="finding-meta">
            <span class="badge" style="background:{color}">{sev.upper()}</span>
            <span class="score">Risk Score: {f.get('risk_score', '?')}</span>
          </div>
        """
        if f.get("user"):
            findings_html += f'<div class="detail">👤 User: <code>{f["user"]}</code></div>'
        if f.get("template"):
            findings_html += f'<div class="detail">📜 Template: <code>{f["template"]}</code></div>'
        if f.get("vuln_type"):
            findings_html += f'<div class="detail">⚠️ Vulnerability: <code>{f["vuln_type"]}</code></div>'
        if f.get("users"):
            users_str = ", ".join(f["users"])
            findings_html += f'<div class="detail">👥 Affected users: <code>{users_str}</code></div>'
        if f.get("path"):
            findings_html += "<div class='detail'>🗺️ Attack path:</div>"
            findings_html += _render_path(f["path"])
        findings_html += "</div>"

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>🦡 Honeybadger Cred Sniffer Portal — Report</title>
<style>
  body {{ margin:0; font-family:'Segoe UI',Arial,sans-serif; background:#0d1117; color:#e6edf3; }}
  header {{ background:#161b22; padding:20px 30px; border-bottom:1px solid #30363d; display:flex; justify-content:space-between; align-items:center; }}
  h1 {{ margin:0; font-size:22px; }}
  .meta {{ color:#8b949e; font-size:13px; }}
  .container {{ padding:30px; max-width:1100px; margin:0 auto; }}
  .summary {{ display:flex; gap:15px; margin-bottom:25px; }}
  .stat {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:15px 25px; text-align:center; flex:1; }}
  .stat .num {{ font-size:32px; font-weight:bold; }}
  .stat .label {{ color:#8b949e; font-size:13px; }}
  .finding {{ background:#161b22; border:1px solid #30363d; border-radius:6px; padding:15px; margin-bottom:12px; }}
  .finding-title {{ font-size:16px; font-weight:bold; margin-bottom:8px; }}
  .finding-meta {{ display:flex; gap:10px; align-items:center; margin-bottom:8px; }}
  .badge {{ padding:2px 8px; border-radius:4px; font-size:11px; font-weight:bold; color:#000; }}
  .score {{ color:#8b949e; font-size:13px; }}
  .detail {{ font-size:13px; color:#8b949e; margin-top:4px; }}
  code {{ background:#0d1117; padding:2px 5px; border-radius:3px; color:#79c0ff; font-family:monospace; font-size:12px; }}
  .chain {{ display:flex; align-items:center; flex-wrap:wrap; gap:4px; margin-top:8px; padding:10px; background:#0d1117; border-radius:5px; }}
  .chain-node {{ background:#21262d; padding:4px 10px; border-radius:12px; font-size:12px; font-family:monospace; }}
  .chain-node.start {{ background:#1f4d2e; color:#56d364; }}
  .chain-node.da {{ background:#4d1f1f; color:#f85149; }}
  .chain-arrow {{ color:#58a6ff; font-size:11px; }}
  h2 {{ border-bottom:1px solid #30363d; padding-bottom:8px; }}
  footer {{ text-align:center; padding:20px; color:#8b949e; font-size:12px; border-top:1px solid #30363d; margin-top:30px; }}
</style>
</head>
<body>
<header>
  <h1>🦡 Honeybadger Cred Sniffer Portal — Assessment Report</h1>
  <div class="meta">Generated: {now} &nbsp;|&nbsp; Job: {job_id[:8]}...</div>
</header>
<div class="container">
  <div class="summary">
    <div class="stat">
      <div class="num" style="color:#ff4d4d">{len(critical)}</div>
      <div class="label">CRITICAL</div>
    </div>
    <div class="stat">
      <div class="num" style="color:#ff9900">{len(high)}</div>
      <div class="label">HIGH</div>
    </div>
    <div class="stat">
      <div class="num" style="color:#ffd633">{len(medium)}</div>
      <div class="label">MEDIUM</div>
    </div>
    <div class="stat">
      <div class="num">{len(data)}</div>
      <div class="label">TOTAL FINDINGS</div>
    </div>
  </div>

  <h2>Findings</h2>
  {findings_html}
</div>
<footer>Honeybadger Cred Sniffer Portal — For authorized security assessments only</footer>
</body>
</html>"""

    path = f"/tmp/results/{job_id}.html"
    with open(path, "w") as f:
        f.write(html)

    return path
