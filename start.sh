#!/usr/bin/env bash
# One command to run the Adolfiro Market AI commerce lab.
# No API key and no cloud account. The only network use is the first `pip install`.
#
#   ./start.sh              open the lab in your browser (http://localhost:8501)
#   ./start.sh matrix       run every attack in both modes and print the result table
#   ./start.sh run 3        run one module in the terminal (add: --mode vulnerable)
#   ./start.sh threats      threat model: check | show | layers | report
#   ./start.sh redteam      red team: run | matrix | detector | gate | list | probe ID
#   ./start.sh assure       assurance: matrix | open | show ID | gate | report
#   ./start.sh monitor      monitoring: run | matrix | gate | alerts ID | incident ID | list
#   ./start.sh live         optional: a real model instead of the mock (--backend ollama|openai, see notes/live-mode.md)
#   ./start.sh test         run the test suite
#   ./start.sh site         serve the course site at http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
if [ ! -d .venv ]; then
  "$PY" -m venv .venv 2>/dev/null || {
    echo "Could not create a virtual environment."
    echo "On Debian/Ubuntu run: sudo apt update && sudo apt install -y python3-venv"
    exit 1
  }
fi
# shellcheck disable=SC1091
. .venv/bin/activate
pip install -q -r requirements.txt

cmd="${1:-app}"
[ "$#" -gt 0 ] && shift
case "$cmd" in
  app)    echo "Opening the lab at http://localhost:8501 (Ctrl+C to stop)"; python -m streamlit run app.py ;;
  matrix) python -m shop.cli matrix ;;
  run)    python -m shop.cli run "$@" ;;
  threats) python -m assure.threatmodel "$@" ;;
  redteam) python -m assure.redteam "$@" ;;
  monitor) python -m assure.monitor "$@" ;;
  assure)  python -m assure.assurance "$@" ;;
  live)   python -m shop.live "$@" ;;
  test)   python -m pytest -q ;;
  site)   echo "Serving http://localhost:8000 (Ctrl+C to stop)"; python -m http.server 8000 --directory docs ;;
  *)      python -m shop.cli "$cmd" "$@" ;;
esac
