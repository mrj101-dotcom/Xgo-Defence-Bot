#!/usr/bin/env bash
# Xgo Decepticon Defence Bot v1000.0 — macOS launcher
# By Joel Garland / Xgo Australia. Defensive software for your own website.
set -u
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 22.6 or newer is needed. Install it from https://nodejs.org then run this again."
  exit 1
fi
major="$(node -p 'process.versions.node.split(".")[0]')"
if [ "$major" -lt 22 ]; then
  echo "Your Node.js is too old. Install Node.js 22.6 or newer from https://nodejs.org"
  exit 1
fi
while true; do
  echo
  echo " Xgo Decepticon Defence Bot v1000.0"
  echo " ----------------------------------"
  echo " 1  Start protection (needs config.json)"
  echo " 2  First-time setup (creates config.json)"
  echo " 3  Health check (doctor - no secret values shown)"
  echo " 4  Run tests"
  echo " 5  Simulated attack test (safe, this computer only)"
  echo " 6  Exit"
  printf "Choose 1-6: "
  read -r choice || exit 0
  case "$choice" in
    1) node --experimental-strip-types defence-bot.ts ;;
    2) node --experimental-strip-types defence-bot.ts --init ;;
    3) node --experimental-strip-types defence-bot.ts --doctor ;;
    4) node --experimental-strip-types test.js ;;
    5) node --experimental-strip-types defence-bot.ts --simulate-attacks ;;
    6) exit 0 ;;
    *) echo "Please choose 1-6." ;;
  esac
done
