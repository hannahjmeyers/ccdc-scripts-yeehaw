#!/bin/bash
# get_tools.sh - download CCDC tools and make them executable
# Usage: ./get_tools.sh [download_dir]   (default: current directory)

DIR="${1:-.}"
mkdir -p "$DIR" && cd "$DIR" || exit 1

URLS=(
  "https://raw.githubusercontent.com/UWStout-CCDC/CCDC-scripts/master/linux/defender/linux-defender-1.0.46"
  "https://raw.githubusercontent.com/hannahjmeyers/ccdc-scripts-yeehaw/refs/heads/main/first5.sh"
  "https://raw.githubusercontent.com/UWStout-CCDC/CCDC-scripts/master/firewall/host_firewall/nftbuild"
)

# Use wget if present, otherwise curl
if command -v wget >/dev/null; then
  GET() { wget -q -O "$2" "$1"; }
elif command -v curl >/dev/null; then
  GET() { curl -fsSL -o "$2" "$1"; }
else
  echo "[!] Neither wget nor curl is installed." >&2; exit 1
fi

FAIL=0
for url in "${URLS[@]}"; do
  f="$(basename "$url")"
  if GET "$url" "$f" && [ -s "$f" ] && ! head -c 100 "$f" | grep -qi '<html'; then
    chmod +x "$f"
    echo "[+] $f  ($(du -h "$f" | cut -f1))"
  else
    echo "[!] FAILED: $f  (no internet/DNS? check: ping -c 2 8.8.8.8 ; cat /etc/resolv.conf)" >&2
    rm -f "$f"
    FAIL=1
  fi
done

[ "$FAIL" -eq 0 ] && echo "[*] All tools downloaded to $(pwd)"
exit "$FAIL"
