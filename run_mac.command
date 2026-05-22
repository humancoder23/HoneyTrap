#!/bin/bash
cd "$(dirname "$0")"
echo ""
echo "  HoneyTrap — Multi-Service Honeypot"
echo "  Fake SSH · FTP · HTTP with attacker profiling"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

if ! command -v python3 &>/dev/null; then
  echo "❌  Python 3 not found. Install from https://python.org"; read; exit 1
fi

if [ ! -d ".venv" ]; then
  echo "  ⏳  Creating virtual environment..."
  python3 -m venv .venv
fi
source .venv/bin/activate
echo "  ⏳  Checking dependencies..."
pip install -q --upgrade pip
pip install -q -r requirements.txt
echo "  ✓  Ready"
echo ""
echo "  Dashboard →  http://127.0.0.1:5001"
echo "  Fake SSH  →  port 2222"
echo "  Fake FTP  →  port 2121"
echo "  Fake HTTP →  port 8080"
echo ""
(sleep 2 && open "http://127.0.0.1:5001") &
python honeytrap/app.py
