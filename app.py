from flask import Flask, render_template_string, request
import scanner  # this imports your scanner.py file

app = Flask(__name__)

HTML = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>MiniScanner Dashboard</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 30px; background:#f4f6f8; }
    h1 { margin-bottom: 14px; }
    .card { background:white; padding:20px; border-radius:10px; box-shadow:0 2px 6px rgba(0,0,0,0.08); max-width: 900px; }
    label { font-weight: 600; }
    input { padding: 10px; margin: 6px 0 12px 0; width: 360px; border: 1px solid #ccc; border-radius: 8px; }
    button { padding: 10px 16px; cursor:pointer; border: none; border-radius: 8px; background:#222; color:white; font-weight: 600; }
    .hint { color: #666; font-size: 14px; margin-top: -8px; margin-bottom: 10px; }

    table { border-collapse: collapse; margin-top: 20px; width: 100%; background:white; border-radius: 10px; overflow: hidden; box-shadow:0 2px 6px rgba(0,0,0,0.08); }
    th, td { border-bottom: 1px solid #eee; padding: 10px; text-align: left; vertical-align: top; }
    th { background: #111; color: white; }

    .pill { display:inline-block; padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; margin-right: 6px; }
    .sev-high { background:#ffebee; color:#b00020; }
    .sev-medium { background:#fff3e0; color:#e65100; }
    .sev-low { background:#e8f5e9; color:#2e7d32; }
    .sev-info { background:#e3f2fd; color:#1565c0; }

    .muted { color:#666; font-size: 13px; margin-top: 4px; }
    .open { font-weight: 700; color:#2e7d32; }
    .closed { color:#777; }
    .small { font-size: 13px; color:#333; margin-top: 4px; white-space: pre-wrap; }
  </style>
</head>
<body>

<h1>MiniScanner Dashboard</h1>

<div class="card">
  <form method="POST">
    <div>
      <label>Target</label><br>
      <input name="target" placeholder="127.0.0.1" value="{{ target or '' }}" required>
    </div>

    <div>
      <label>Ports</label><br>
      <input name="ports" placeholder="22,80,443,8000" value="{{ ports or '8000' }}">
      <div class="hint">Examples: 80 | 22,80,443 | 1-1024 | 1-1024,8080</div>
    </div>

    <button type="submit">Scan</button>
  </form>
</div>

{% if results %}
  <table>
    <tr>
      <th style="width:120px;">Port</th>
      <th style="width:120px;">Service</th>
      <th style="width:120px;">Status</th>
      <th>Details</th>
      <th>Findings</th>
    </tr>

    {% for r in results %}
      <tr>
        <td>{{ r["port"] }}/tcp</td>
        <td>{{ r.get("service","unknown") }}</td>
        <td>
          {% if r.get("open") %}
            <span class="open">OPEN</span>
          {% else %}
            <span class="closed">closed</span>
          {% endif %}
        </td>

        <td>
          {% if r.get("open") %}
            {% if r.get("http_status") %}
              <div class="small">{{ r["http_status"] }}</div>
            {% elif r.get("banner_first_line") %}
              <div class="small">{{ r["banner_first_line"] }}</div>
            {% endif %}

            {% if r.get("http_server") %}
              <div class="muted">{{ r["http_server"] }}</div>
            {% endif %}
          {% else %}
            <span class="muted">—</span>
          {% endif %}
        </td>

        <td>
          {% if r.get("open") and r.get("findings") %}
            {% for f in r["findings"] %}
              {% set sev = f.get("severity","info").lower() %}
              <div style="margin-bottom:6px;">
                <span class="pill {% if sev=='high' %}sev-high{% elif sev=='medium' %}sev-medium{% elif sev=='low' %}sev-low{% else %}sev-info{% endif %}">
                  {{ sev.upper() }}
                </span>
                {{ f.get("title","Finding") }}
              </div>
            {% endfor %}
          {% elif r.get("open") %}
            <span class="muted">No findings</span>
          {% else %}
            <span class="muted">—</span>
          {% endif %}
        </td>
      </tr>
    {% endfor %}
  </table>
{% endif %}

</body>
</html>
"""

@app.route("/", methods=["GET", "POST"])
def home():
    target = ""
    ports = ""
    results = []

    if request.method == "POST":
        target = request.form.get("target", "").strip()
        ports = request.form.get("ports", "").strip() or "8000"

        parsed_ports = scanner.parse_ports(ports)

        for port in parsed_ports:
            r = scanner.scan_one(target, port, timeout=1.0)
            results.append(r)

        # Sort results by port
        results.sort(key=lambda x: x.get("port", 0))

    return render_template_string(HTML, results=results, target=target, ports=ports)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
