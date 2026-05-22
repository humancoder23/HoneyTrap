"""
HoneyTrap — Flask Dashboard + API
"""

import os
import threading
import sqlite3
from datetime import datetime
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO

from honeytrap.engine import (
    init_db, db, DB_PATH,
    start_tcp_server, stop_all_servers,
    FakeSSHHandler, FakeFTPHandler, FakeHTTPHandler,
    run_demo, stop_demo,
    on_event, active_sessions, attack_counts
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(__name__,
            template_folder=os.path.join(BASE_DIR, "templates"),
            static_folder=None)
app.config["SECRET_KEY"] = "honeytrap-2024"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ── Wire engine events → SocketIO ───────────────────────────────────────────
def handle_engine_event(event_type, data):
    socketio.emit(event_type, data)

on_event(handle_engine_event)

# ── Honeypot state ───────────────────────────────────────────────────────────
trap_active  = False
demo_mode    = False
demo_thread  = None

# Default ports (non-privileged so no root needed by default)
PORTS = {"SSH": 2222, "FTP": 2121, "HTTP": 8080}

# ── Routes ───────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html",
                           ports=PORTS,
                           demo_mode=demo_mode)

@app.route("/api/status")
def api_status():
    return jsonify({
        "active":       trap_active,
        "demo":         demo_mode,
        "ports":        PORTS,
        "active_sessions": len(active_sessions),
    })

@app.route("/api/stats")
def api_stats():
    with db() as conn:
        total_sessions  = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        total_attempts  = conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0]
        unique_attackers= conn.execute("SELECT COUNT(DISTINCT ip) FROM sessions").fetchone()[0]
        ssh_hits        = conn.execute("SELECT COUNT(*) FROM attempts WHERE service='SSH'").fetchone()[0]
        ftp_hits        = conn.execute("SELECT COUNT(*) FROM attempts WHERE service='FTP'").fetchone()[0]
        http_hits       = conn.execute("SELECT COUNT(*) FROM attempts WHERE service='HTTP'").fetchone()[0]
    return jsonify({
        "total_sessions":   total_sessions,
        "total_attempts":   total_attempts,
        "unique_attackers": unique_attackers,
        "ssh_hits":         ssh_hits,
        "ftp_hits":         ftp_hits,
        "http_hits":        http_hits,
    })

@app.route("/api/recent_attempts")
def api_recent_attempts():
    limit = int(request.args.get("limit", 80))
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM attempts ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/attackers")
def api_attackers():
    limit = int(request.args.get("limit", 50))
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM attacker_profiles ORDER BY total_attempts DESC LIMIT ?", (limit,)
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/attacker/<ip>")
def api_attacker_detail(ip):
    with db() as conn:
        profile  = conn.execute("SELECT * FROM attacker_profiles WHERE ip=?", (ip,)).fetchone()
        sessions = conn.execute("SELECT * FROM sessions WHERE ip=? ORDER BY started_at DESC", (ip,)).fetchall()
        attempts = conn.execute("SELECT * FROM attempts WHERE ip=? ORDER BY timestamp DESC LIMIT 100", (ip,)).fetchall()
        # Top credentials
        top_user = conn.execute(
            "SELECT username, COUNT(*) c FROM attempts WHERE ip=? AND username!='' GROUP BY username ORDER BY c DESC LIMIT 1", (ip,)
        ).fetchone()
        top_pass = conn.execute(
            "SELECT password, COUNT(*) c FROM attempts WHERE ip=? AND password!='' GROUP BY password ORDER BY c DESC LIMIT 1", (ip,)
        ).fetchone()
    if not profile:
        return jsonify({"error": "Attacker not found"}), 404
    return jsonify({
        "profile":   dict(profile),
        "sessions":  [dict(s) for s in sessions],
        "attempts":  [dict(a) for a in attempts],
        "top_user":  dict(top_user) if top_user else None,
        "top_pass":  dict(top_pass) if top_pass else None,
    })

@app.route("/api/top_credentials")
def api_top_credentials():
    with db() as conn:
        users = conn.execute(
            "SELECT username, COUNT(*) c FROM attempts WHERE username!='' GROUP BY username ORDER BY c DESC LIMIT 10"
        ).fetchall()
        passwords = conn.execute(
            "SELECT password, COUNT(*) c FROM attempts WHERE password!='' GROUP BY password ORDER BY c DESC LIMIT 10"
        ).fetchall()
    return jsonify({"users": [dict(r) for r in users], "passwords": [dict(r) for r in passwords]})

@app.route("/api/timeline")
def api_timeline():
    with db() as conn:
        rows = conn.execute("""
            SELECT strftime('%H:%M', timestamp) as minute, COUNT(*) as count
            FROM attempts
            WHERE timestamp >= datetime('now', '-2 hours')
            GROUP BY minute ORDER BY minute
        """).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/country_distribution")
def api_country_dist():
    with db() as conn:
        rows = conn.execute(
            "SELECT country, COUNT(*) c FROM attacker_profiles WHERE country!='' GROUP BY country ORDER BY c DESC LIMIT 15"
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/http_paths")
def api_http_paths():
    with db() as conn:
        rows = conn.execute(
            """SELECT command, COUNT(*) c FROM attempts WHERE service='HTTP' AND command!=''
               GROUP BY command ORDER BY c DESC LIMIT 20"""
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/trap/start", methods=["POST"])
def start_trap():
    global trap_active, demo_mode, demo_thread
    if trap_active:
        return jsonify({"status": "already_running"})
    data      = request.json or {}
    use_demo  = data.get("demo", False)
    trap_active = True
    demo_mode   = use_demo

    if use_demo:
        demo_thread = threading.Thread(target=run_demo, daemon=True)
        demo_thread.start()
    else:
        start_tcp_server(PORTS["SSH"],  FakeSSHHandler,  "SSH")
        start_tcp_server(PORTS["FTP"],  FakeFTPHandler,  "FTP")
        start_tcp_server(PORTS["HTTP"], FakeHTTPHandler, "HTTP")

    return jsonify({"status": "started", "demo": use_demo, "ports": PORTS})

@app.route("/api/trap/stop", methods=["POST"])
def stop_trap():
    global trap_active, demo_mode
    trap_active = False
    demo_mode   = False
    stop_all_servers()
    return jsonify({"status": "stopped"})

@app.route("/api/clear", methods=["POST"])
def clear_data():
    with db() as conn:
        conn.execute("DELETE FROM attempts")
        conn.execute("DELETE FROM sessions")
        conn.execute("DELETE FROM attacker_profiles")
    attack_counts.clear()
    return jsonify({"status": "cleared"})

# ── Startup ──────────────────────────────────────────────────────────────────
def startup():
    init_db()
    app.start_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

if __name__ == "__main__":
    import sys
    startup()
    port = int(os.environ.get("PORT", 5001))
    print(f"\n{'='*52}")
    print(f"  HoneyTrap dashboard →  http://127.0.0.1:{port}")
    print(f"  Fake SSH  listening →  port {PORTS['SSH']}")
    print(f"  Fake FTP  listening →  port {PORTS['FTP']}")
    print(f"  Fake HTTP listening →  port {PORTS['HTTP']}")
    print(f"{'='*52}\n")
    socketio.run(app, host="127.0.0.1", port=port, debug=False,
                 use_reloader=False, allow_unsafe_werkzeug=True)
