#!/usr/bin/env bash
# Builds a standalone VulnScanner binary on macOS/Linux.
# Requirements: Python 3.10+ installed.
set -e

echo "============================================"
echo "  Building VulnScanner"
echo "============================================"

echo
echo "[1/3] Installing dependencies..."
pip install -r requirements.txt --break-system-packages 2>/dev/null || pip install -r requirements.txt
pip install pyinstaller --break-system-packages 2>/dev/null || pip install pyinstaller

echo
echo "[2/3] Building executable (this can take a minute)..."
pyinstaller vulnscanner.spec --noconfirm

echo
echo "[3/3] Done!"
echo "Your executable is at: dist/VulnScanner"
echo
echo "NOTE: Nmap must also be installed separately for the scanner to work."
echo "  macOS:  brew install nmap"
echo "  Linux:  sudo apt-get install nmap"
