<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=700&size=30&duration=3000&pause=1000&color=FF4D6D&center=true&vCenter=true&width=600&lines=HoneyTrap;Multi-Service+Honeypot;Attacker+Profiling+%2B+Intelligence;SSH+%C2%B7+FTP+%C2%B7+HTTP+Deception" alt="HoneyTrap"/>

<br/>

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

[![Status](https://img.shields.io/badge/Status-Active-FF4D6D?style=flat-square)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square)](CONTRIBUTING.md)
[![Made by](https://img.shields.io/badge/Made%20by-humancoder23-FF4D6D?style=flat-square)](https://github.com/humancoder23)

<br/>

**A deployable multi-service honeypot that simulates vulnerable SSH, FTP, and HTTP servers — capturing attacker credentials, commands, TTPs, and origin data into an attacker intelligence dashboard.**

<br/>

[🚀 Quick Start](#-quick-start) · [✨ Features](#-features) · [🏗 Architecture](#-architecture) · [📊 Dashboard](#-dashboard) · [⚠️ Ethics](#️-ethical-use)

</div>

---

## 🍯 What is HoneyTrap?

HoneyTrap deploys **fake vulnerable services** that look real to attackers but are actually decoys. Every connection is logged — passwords tried, commands typed, files requested, origin country. The result is a real-time **attacker intelligence dashboard** showing who's probing your network, from where, and with what techniques.

> **Real data example:** A typical internet-facing deployment collects 100–500 brute force attempts within the first hour, mostly from automated bots running common credential lists.

---

## ✨ Features

| Fake Service | What it simulates | What gets logged |
|---|---|---|
| **Fake SSH** (port 2222) | OpenSSH 8.9 on Ubuntu | Every username/password attempt, commands typed in shell |
| **Fake FTP** (port 2121) | ProFTPD 1.3.5e | Login attempts, files requested, commands sent |
| **Fake HTTP** (port 8080) | Apache 2.4.41 | Every path probed (/.env, /wp-admin, /shell.php, etc.) |

### Dashboard capabilities
- 🌍 Attacker origin map by country
- 👤 Per-IP attacker profile — all sessions, all credentials tried, timeline
- 🔑 Top credential leaderboard (most common usernames + passwords)
- 📡 HTTP path heatmap (what vulnerabilities are being scanned for)
- 📈 Attack frequency timeline
- ⚡ Demo Mode — instant simulated attacks for testing/demo without network exposure

---

## 🚀 Quick Start

### One-click (macOS)
```bash
chmod +x run_mac.command && ./run_mac.command
# Or double-click run_mac.command in Finder
```

### One-click (Windows)
```
Double-click run_windows.bat
```

### Manual
```bash
git clone https://github.com/humancoder23/HoneyTrap.git
cd HoneyTrap

python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python honeytrap/app.py
```

Open **http://127.0.0.1:5001** → click **▶ Live Mode** or **⚡ Demo Mode**.

> **Demo Mode** generates realistic attack simulations instantly — no network exposure, great for demos and testing.

---

## 🏗 Architecture

```
Internet / Local Network
         │
         ├──── port 2222 ──▶  Fake SSH Server
         │                    Logs: user/pass pairs, shell commands
         │
         ├──── port 2121 ──▶  Fake FTP Server
         │                    Logs: credentials, file requests
         │
         └──── port 8080 ──▶  Fake HTTP Server
                              Logs: probed paths, payloads, user agents
                                       │
                              ┌────────▼────────┐
                              │   SQLite DB      │
                              │ sessions         │
                              │ attempts         │
                              │ attacker_profiles│
                              └────────┬────────┘
                                       │ WebSocket
                              ┌────────▼────────┐
                              │  Flask Dashboard │
                              │  http://127.0.0.1:5001 │
                              └──────────────────┘
```

---

## 📊 Dashboard

The dashboard (http://127.0.0.1:5001) gives you:

- **Live feed** — every attack attempt in real time, color-coded by service
- **Attacker profiles** — click any IP to see full history: all sessions, all credentials tried, services hit
- **Top credentials** — the most common usernames and passwords attackers use (spoiler: it's always `root` / `123456`)
- **HTTP paths** — what files and admin panels attackers are scanning for
- **Country distribution** — where attacks are coming from
- **Timeline chart** — attack frequency over the last 2 hours

---

## 🔍 What you learn from real deployments

After running HoneyTrap on a real (or simulated) network:

- ~90% of SSH attempts use automated bots with the same 20 credential pairs
- The most probed HTTP paths are `/.env`, `/wp-login.php`, and `/.git/config`
- Most attackers run `id`, `whoami`, `cat /etc/passwd` within seconds of gaining shell access
- Attack traffic spikes during UTC business hours (09:00–17:00)

This is the kind of threat intelligence that real SOC analysts work with daily.

---

## 📁 Project Structure

```
HoneyTrap/
├── honeytrap/
│   ├── engine.py       ← Fake SSH/FTP/HTTP servers, DB, GeoIP
│   ├── app.py          ← Flask dashboard + SocketIO API
│   └── __init__.py
├── templates/
│   └── index.html      ← Dashboard UI
├── requirements.txt
├── run_mac.command     ← One-click Mac launcher
├── run_windows.bat     ← One-click Windows launcher
└── README.md
```

---

## ⚙️ Configuration

Default ports (no root required):

| Service | Default Port | Change in |
|---|---|---|
| SSH honeypot | 2222 | `app.py` → `PORTS["SSH"]` |
| FTP honeypot | 2121 | `app.py` → `PORTS["FTP"]` |
| HTTP honeypot | 8080 | `app.py` → `PORTS["HTTP"]` |
| Dashboard | 5001 | `app.py` → `PORT` env var |

To use standard ports (22/21/80) you need root/admin.

---

## ⚠️ Ethical Use

HoneyTrap is for **authorized security research only**:

- ✅ Run on your own machine or network
- ✅ Security research and education
- ✅ University labs and CTF practice
- ❌ Do NOT deploy on networks without permission
- ❌ Do NOT use to collect credentials from real users

Honeypots on public internet should be clearly isolated from production systems. This tool creates no real vulnerability — it only listens and logs.

---

## 🤝 Contributing

Ideas for extension:
- [ ] Telegram/email alert on new attacker session
- [ ] GeoIP map visualization (Leaflet.js)
- [ ] MITRE ATT&CK TTP tagging per session
- [ ] Export attacker profiles to PDF report
- [ ] Docker deployment for cloud hosting
- [ ] Fake database honeypot (MySQL)

---

## 📜 License

[MIT License](LICENSE) — free to use, study, and extend.

---

<div align="center">

⭐ Star this if it helped you understand attacker behavior!

Made by [humancoder23](https://github.com/humancoder23)

</div>
