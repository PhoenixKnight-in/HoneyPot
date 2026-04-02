import threading
import time
import json
import os
import hashlib
import socket
import platform
from datetime import datetime
from flask import Flask, request, jsonify, render_template_string, redirect, url_for
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import logging

# ─────────────────────────── GLOBAL STATE ───────────────────────────────────
ALERTS = []          # in-memory alert list (shared across threads)
ALERT_LOCK = threading.Lock()
LOG_FILE = "honeypot_alerts.log"
CANARY_FILE = "secret_credentials.txt"

# ─────────────────────────── LOGGING SETUP ──────────────────────────────────
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

def get_geo(ip):
    """Return a safe geo hint (local IPs return 'LAN')."""
    try:
        if ip in ("127.0.0.1", "::1") or ip.startswith("192.168") or ip.startswith("10."):
            return "LAN / localhost"
        return f"External IP: {ip}"
    except Exception:
        return "Unknown"


def record_alert(trap_name: str, severity: str, details: dict):
    """Central function – writes alert to memory, log file, and console."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert = {
        "id": len(ALERTS) + 1,
        "timestamp": ts,
        "trap": trap_name,
        "severity": severity,
        "details": details,
    }
    with ALERT_LOCK:
        ALERTS.append(alert)

    log_line = (
        f"[{severity}] TRAP={trap_name} | "
        + " | ".join(f"{k}={v}" for k, v in details.items())
    )
    logging.warning(log_line)

    # ── Console banner ──────────────────────────────────────────────────────
    colours = {"CRITICAL": "\033[91m", "HIGH": "\033[93m",
               "MEDIUM": "\033[94m", "LOW": "\033[92m"}
    c = colours.get(severity, "\033[0m")
    print(f"\n{c}{'='*65}")
    print(f"  ⚠  HONEYPOT ALERT  [{severity}]  —  {ts}")
    print(f"  TRAP    : {trap_name}")
    for k, v in details.items():
        print(f"  {k:<12}: {v}")
    print(f"{'='*65}\033[0m")


# ═══════════════════════════════════════════════════════════════════════════
#  TRAP 1 – FAKE LOGIN PORTAL  (port 5001)
# ═══════════════════════════════════════════════════════════════════════════
LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Corporate Internal Portal – Login</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: 'Segoe UI', sans-serif;
    background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
    min-height: 100vh; display: flex; align-items: center; justify-content: center;
  }
  .card {
    background: rgba(255,255,255,0.07);
    backdrop-filter: blur(12px);
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 16px;
    padding: 48px 40px;
    width: 400px;
    text-align: center;
    box-shadow: 0 24px 60px rgba(0,0,0,0.5);
  }
  .logo { font-size: 42px; margin-bottom: 8px; }
  h1 { color: #e0e0e0; font-size: 22px; font-weight: 400; margin-bottom: 4px; }
  .sub { color: #7a8fa6; font-size: 13px; margin-bottom: 32px; }
  .notice {
    background: rgba(255,200,0,0.12);
    border: 1px solid rgba(255,200,0,0.3);
    border-radius: 8px;
    color: #ffd000;
    font-size: 12px;
    padding: 10px;
    margin-bottom: 28px;
    text-align: left;
  }
  label { display: block; text-align: left; color: #8fa3b1; font-size: 12px;
          margin-bottom: 6px; margin-top: 18px; letter-spacing: 1px; }
  input[type=text], input[type=password] {
    width: 100%;
    padding: 12px 16px;
    border-radius: 8px;
    border: 1px solid rgba(255,255,255,0.12);
    background: rgba(255,255,255,0.06);
    color: #dce8f0;
    font-size: 14px;
    outline: none;
    transition: border 0.2s;
  }
  input:focus { border-color: #4fc3f7; }
  .btn {
    margin-top: 28px;
    width: 100%;
    padding: 13px;
    border: none;
    border-radius: 8px;
    background: linear-gradient(135deg, #0288d1, #4fc3f7);
    color: white;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    transition: opacity 0.2s;
  }
  .btn:hover { opacity: 0.88; }
  .footer { margin-top: 24px; color: #475a6a; font-size: 11px; }
  {% if error %}
  .error-msg {
    background: rgba(255,80,80,0.15);
    border: 1px solid rgba(255,80,80,0.3);
    border-radius: 8px;
    color: #ff6b6b;
    font-size: 13px;
    padding: 10px;
    margin-top: 18px;
  }
  {% endif %}
</style>
</head>
<body>
<div class="card">
  <div class="logo">🏢</div>
  <h1>Acme Corp — Internal Portal</h1>
  <div class="sub">Employee Access Only</div>
  <div class="notice">
    🔒 This system is for authorized personnel only.<br>
    All login attempts are monitored and recorded.
  </div>
  <form method="POST">
    <label>USERNAME</label>
    <input type="text" name="username" placeholder="domain\\username" autocomplete="off">
    <label>PASSWORD</label>
    <input type="password" name="password" placeholder="••••••••">
    <button class="btn" type="submit">Sign In</button>
    {% if error %}
    <div class="error-msg">❌ Invalid credentials. This incident has been logged.</div>
    {% endif %}
  </form>
  <div class="footer">Acme Corp IT Security &nbsp;|&nbsp; v3.2.1</div>
</div>
</body>
</html>
"""

fake_login_app = Flask("fake_login")
fake_login_app.secret_key = "honeypot-login-key"

@fake_login_app.route("/", methods=["GET", "POST"])
def fake_login():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    user_agent = request.headers.get("User-Agent", "Unknown")
    error = False

    if request.method == "GET":
        record_alert(
            trap_name="FAKE_LOGIN_PORTAL",
            severity="MEDIUM",
            details={
                "event":      "PAGE_VISIT",
                "ip":         ip,
                "geo":        get_geo(ip),
                "user_agent": user_agent[:80],
                "url":        request.url,
            },
        )
        return render_template_string(LOGIN_HTML, error=False)

    # POST – someone actually submitted credentials!
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    pw_hash  = hashlib.sha256(password.encode()).hexdigest()[:16] + "..."

    record_alert(
        trap_name="FAKE_LOGIN_PORTAL",
        severity="CRITICAL",
        details={
            "event":      "CREDENTIAL_SUBMISSION",
            "ip":         ip,
            "geo":        get_geo(ip),
            "username":   username,
            "pw_hash":    pw_hash,
            "user_agent": user_agent[:80],
        },
    )
    error = True
    return render_template_string(LOGIN_HTML, error=error), 403


# ═══════════════════════════════════════════════════════════════════════════
#  TRAP 2 – DUMMY REST API  (port 5002)
# ═══════════════════════════════════════════════════════════════════════════
dummy_api_app = Flask("dummy_api")

def _api_alert(event, severity="HIGH", extra=None):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    details = {
        "event":      event,
        "ip":         ip,
        "geo":        get_geo(ip),
        "method":     request.method,
        "path":       request.path,
        "user_agent": request.headers.get("User-Agent", "?")[:80],
    }
    if extra:
        details.update(extra)
    record_alert("DUMMY_API", severity, details)

@dummy_api_app.route("/api/v1/users", methods=["GET"])
def api_users():
    _api_alert("LIST_USERS_ENDPOINT")
    return jsonify({
        "status": "ok",
        "data": [
            {"id": 1, "name": "Alice Admin", "role": "superuser"},
            {"id": 2, "name": "Bob Finance", "role": "manager"},
        ]
    })

@dummy_api_app.route("/api/v1/users/<int:uid>", methods=["GET", "PUT", "DELETE"])
def api_user_detail(uid):
    _api_alert(f"USER_DETAIL_{request.method}", extra={"target_id": uid})
    if request.method == "DELETE":
        return jsonify({"status": "forbidden", "msg": "Nice try."}), 403
    return jsonify({"id": uid, "name": "Decoy User", "email": "decoy@acme.internal"})

@dummy_api_app.route("/api/v1/data/export", methods=["GET", "POST"])
def api_export():
    _api_alert("DATA_EXPORT_ATTEMPT", severity="CRITICAL")
    return jsonify({"status": "processing", "job_id": "EXP-00042", "eta": "5 minutes"}), 202

@dummy_api_app.route("/api/v1/admin/shell", methods=["POST"])
def api_shell():
    body = request.get_json(silent=True) or {}
    _api_alert("REMOTE_SHELL_ATTEMPT", severity="CRITICAL",
               extra={"payload": str(body)[:120]})
    return jsonify({"error": "Not found"}), 404

@dummy_api_app.route("/", methods=["GET"])
def api_root():
    _api_alert("API_ROOT_PROBE", severity="LOW")
    return jsonify({
        "service": "Acme Internal API",
        "version": "2.4.0",
        "endpoints": ["/api/v1/users", "/api/v1/data/export", "/api/v1/admin/shell"],
    })


# ═══════════════════════════════════════════════════════════════════════════
#  TRAP 3 – CANARY / HIDDEN FILE WATCHER
# ═══════════════════════════════════════════════════════════════════════════
def create_canary_file():
    """Plant a fake 'credentials' file that looks enticing."""
    content = (
        "# ACME CORP — INTERNAL USE ONLY\n"
        "# DO NOT SHARE — CONFIDENTIAL\n\n"
        "db_host     = db-prod-01.acme.internal\n"
        "db_user     = svc_admin\n"
        "db_password = Acme@Sup3rS3cr3t!2024\n"
        "api_key     = sk-acme-prod-7f3a9c2e4b1d6f8a0e5c3d2b1a4f7e9c\n"
        "s3_bucket   = acme-prod-backups\n"
        "# Last rotated: 2024-12-01\n"
    )
    with open(CANARY_FILE, "w") as f:
        f.write(content)
    print(f"  [CANARY] Planted decoy file → '{CANARY_FILE}'")


class CanaryFileHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if os.path.basename(event.src_path) == CANARY_FILE:
            record_alert(
                trap_name="CANARY_FILE",
                severity="CRITICAL",
                details={
                    "event":     "FILE_MODIFIED",
                    "path":      event.src_path,
                    "host":      socket.gethostname(),
                    "os":        platform.system(),
                    "timestamp": datetime.now().isoformat(),
                },
            )

    def on_accessed(self, event):
        if os.path.basename(event.src_path) == CANARY_FILE:
            record_alert(
                trap_name="CANARY_FILE",
                severity="HIGH",
                details={
                    "event": "FILE_ACCESSED",
                    "path":  event.src_path,
                },
            )

    def on_deleted(self, event):
        if os.path.basename(event.src_path) == CANARY_FILE:
            record_alert(
                trap_name="CANARY_FILE",
                severity="CRITICAL",
                details={
                    "event": "FILE_DELETED",
                    "path":  event.src_path,
                },
            )
            # Re-plant so the trap stays active
            time.sleep(1)
            create_canary_file()


def start_canary_watcher():
    create_canary_file()
    handler  = CanaryFileHandler()
    observer = Observer()
    observer.schedule(handler, path=".", recursive=False)
    observer.start()
    print("  [CANARY] File watcher started.")
    return observer


# ═══════════════════════════════════════════════════════════════════════════
#  DASHBOARD  (port 5000)
# ═══════════════════════════════════════════════════════════════════════════
DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="refresh" content="5">
<title>Honeypot Security Dashboard</title>
<style>
  :root {
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #c9d1d9; --muted: #6e7681;
    --critical: #ff4444; --high: #ffa500; --medium: #3b9eff; --low: #3fb950;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text);
         font-family: 'Segoe UI', monospace; min-height: 100vh; }
  header {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 18px 32px;
    display: flex; align-items: center; justify-content: space-between;
  }
  header h1 { font-size: 20px; font-weight: 700; }
  header h1 span { color: var(--critical); }
  .badge { font-size: 12px; background: rgba(255,68,68,0.18);
           color: var(--critical); padding: 4px 12px; border-radius: 20px;
           border: 1px solid rgba(255,68,68,0.4); }
  .stats {
    display: grid; grid-template-columns: repeat(4, 1fr);
    gap: 16px; padding: 24px 32px;
  }
  .stat {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 10px; padding: 20px;
    display: flex; flex-direction: column; gap: 6px;
  }
  .stat .val { font-size: 36px; font-weight: 700; }
  .stat .lbl { font-size: 12px; color: var(--muted); letter-spacing: 1px; }
  .val.critical { color: var(--critical); }
  .val.high     { color: var(--high); }
  .val.medium   { color: var(--medium); }
  .val.low      { color: var(--low); }
  .section { padding: 0 32px 32px; }
  .section h2 { font-size: 15px; margin-bottom: 12px;
                color: var(--muted); letter-spacing: 1px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { background: var(--surface); color: var(--muted);
       font-size: 11px; letter-spacing: 1px; padding: 10px 14px;
       border-bottom: 1px solid var(--border); text-align: left; }
  td { padding: 11px 14px; border-bottom: 1px solid rgba(48,54,61,0.5); vertical-align: top; }
  tr:hover td { background: rgba(255,255,255,0.03); }
  .pill {
    display: inline-block; padding: 2px 10px; border-radius: 20px;
    font-size: 11px; font-weight: 700; letter-spacing: 0.5px;
  }
  .pill.CRITICAL { background: rgba(255,68,68,0.18); color: var(--critical);
                   border: 1px solid rgba(255,68,68,0.35); }
  .pill.HIGH     { background: rgba(255,165,0,0.18); color: var(--high);
                   border: 1px solid rgba(255,165,0,0.35); }
  .pill.MEDIUM   { background: rgba(59,158,255,0.18); color: var(--medium);
                   border: 1px solid rgba(59,158,255,0.35); }
  .pill.LOW      { background: rgba(63,185,80,0.18); color: var(--low);
                   border: 1px solid rgba(63,185,80,0.35); }
  .trap-tag {
    background: rgba(255,255,255,0.06); border-radius: 4px;
    padding: 2px 8px; font-family: monospace; font-size: 11px; color: #8b949e;
  }
  .details { color: var(--muted); font-size: 12px; margin-top: 4px; }
  .refresh-note { text-align: right; color: var(--muted);
                  font-size: 11px; padding: 8px 32px 0; }
  .empty { text-align: center; color: var(--muted); padding: 40px;
           font-size: 14px; }
</style>
</head>
<body>
<header>
  <h1>🛡 Honeypot <span>Security</span> Dashboard</h1>
  <span class="badge">● LIVE MONITORING</span>
</header>

<div class="stats">
  <div class="stat">
    <div class="val">{{ total }}</div>
    <div class="lbl">TOTAL ALERTS</div>
  </div>
  <div class="stat">
    <div class="val critical">{{ critical }}</div>
    <div class="lbl">CRITICAL</div>
  </div>
  <div class="stat">
    <div class="val high">{{ high }}</div>
    <div class="lbl">HIGH</div>
  </div>
  <div class="stat">
    <div class="val medium">{{ medium }}</div>
    <div class="lbl">MEDIUM / LOW</div>
  </div>
</div>

<div class="refresh-note">Auto-refreshes every 5 seconds</div>

<div class="section" style="margin-top:16px">
  <h2>RECENT ALERT LOG</h2>
  {% if alerts %}
  <table>
    <thead>
      <tr>
        <th>#</th>
        <th>TIMESTAMP</th>
        <th>TRAP</th>
        <th>SEVERITY</th>
        <th>DETAILS</th>
      </tr>
    </thead>
    <tbody>
    {% for a in alerts %}
      <tr>
        <td style="color:var(--muted)">{{ a.id }}</td>
        <td style="white-space:nowrap;color:var(--muted)">{{ a.timestamp }}</td>
        <td><span class="trap-tag">{{ a.trap }}</span></td>
        <td><span class="pill {{ a.severity }}">{{ a.severity }}</span></td>
        <td>
          {% for k, v in a.details.items() %}
          <span style="color:var(--muted)">{{ k }}:</span>
          <span>{{ v }}</span>
          {% if not loop.last %}&nbsp; &bull; &nbsp;{% endif %}
          {% endfor %}
        </td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="empty">🟢 No alerts yet — traps are armed and watching…</div>
  {% endif %}
</div>
</body>
</html>
"""

dashboard_app = Flask("dashboard")

@dashboard_app.route("/")
def dashboard():
    with ALERT_LOCK:
        alerts_copy = list(reversed(ALERTS))
    return render_template_string(
        DASHBOARD_HTML,
        alerts   = alerts_copy,
        total    = len(alerts_copy),
        critical = sum(1 for a in alerts_copy if a["severity"] == "CRITICAL"),
        high     = sum(1 for a in alerts_copy if a["severity"] == "HIGH"),
        medium   = sum(1 for a in alerts_copy if a["severity"] in ("MEDIUM", "LOW")),
    )

@dashboard_app.route("/api/alerts")
def api_alerts_json():
    with ALERT_LOCK:
        return jsonify(list(reversed(ALERTS)))


# ═══════════════════════════════════════════════════════════════════════════
#  RUNNER
# ═══════════════════════════════════════════════════════════════════════════
def run_flask(app, port):
    import logging as _l
    _l.getLogger("werkzeug").setLevel(_l.ERROR)
    app.run(host="0.0.0.0", port=port, threaded=True)


def main():
    print("\n" + "="*65)
    print("   HONEYPOT SECURITY SYSTEM — STARTING UP")
    print("="*65)

    # 1. Canary file watcher
    print("\n[1/4] Arming canary file trap …")
    observer = start_canary_watcher()

    # 2. Fake login portal
    print("[2/4] Launching fake login portal       → http://localhost:5001")
    t_login = threading.Thread(
        target=run_flask, args=(fake_login_app, 5001), daemon=True)
    t_login.start()

    # 3. Dummy API
    print("[3/4] Launching dummy REST API          → http://localhost:5002")
    t_api = threading.Thread(
        target=run_flask, args=(dummy_api_app, 5002), daemon=True)
    t_api.start()

    # 4. Dashboard
    print("[4/4] Launching security dashboard      → http://localhost:5000")
    t_dash = threading.Thread(
        target=run_flask, args=(dashboard_app, 5000), daemon=True)
    t_dash.start()

    print("\n" + "="*65)
    print("  ALL TRAPS ARMED.  Monitoring for suspicious activity …")
    print("  Dashboard  : http://localhost:5000")
    print("  Fake Login : http://localhost:5001")
    print("  Dummy API  : http://localhost:5002")
    print("  Canary File: ./" + CANARY_FILE)
    print("  Log File   : ./" + LOG_FILE)
    print("  Press Ctrl+C to stop.")
    print("="*65 + "\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] Shutting down honeypot system …")
        observer.stop()
        observer.join()
        print("[✓] All traps disarmed. Goodbye.")


if __name__ == "__main__":
    main()