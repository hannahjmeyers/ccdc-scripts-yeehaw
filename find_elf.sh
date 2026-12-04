#!/bin/bash
# find_elf.sh - list ELF binaries outside the normal system binary/library paths.
# Usage: sudo ./find_elf.sh [output_file]
# Default output file: elf_results_<host>_<timestamp>.txt in the current directory.

OUT="${1:-elf_results_$(hostname)_$(date +%Y%m%d_%H%M%S).txt}"

if [ "$EUID" -ne 0 ]; then
    echo "[!] Not running as root - some directories will be skipped. Use sudo." >&2
fi

echo "[*] Scanning for ELF files... (this can take a few minutes)"

find / \( \
    -path /proc -o \
    -path /sys -o \
    -path /dev -o \
    -path /run -o \
    -path /boot -o \
    -path /bin -o \
    -path /sbin -o \
    -path /usr/bin -o \
    -path /usr/sbin -o \
    -path /lib -o \
    -path /lib64 -o \
    -path /usr/lib -o \
    -path /usr/lib64 -o \
    -path /usr/libexec -o \
    -path '/opt/splunk*' -o \
    -path /var/spool/postfix \
  \) -prune -o -type f -exec sh -c '
    for file; do
        # ELF magic bytes are 7f 45 4c 46 (\x7fELF)
        magic=$(head -c 4 "$file" 2>/dev/null | od -An -tx1 | tr -d " \n")
        [ "$magic" = "7f454c46" ] && echo "$file"
    done
  ' sh {} + 2>/dev/null | tee "$OUT"

echo
echo "[*] Found $(wc -l < "$OUT") ELF file(s). Results saved to: $OUT"
