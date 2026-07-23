@echo off
REM Builds VulnScanner.exe on Windows. Double-click this file, or run it
REM from a Command Prompt / PowerShell window in this folder.
REM
REM Requirements: Python 3.10+ installed and on PATH (get it from
REM python.org - during install, check "Add python.exe to PATH").

echo ============================================
echo   Building VulnScanner.exe
echo ============================================

echo.
echo [1/3] Installing dependencies...
pip install -r requirements.txt
pip install pyinstaller

echo.
echo [2/3] Building executable (this can take a minute)...
pyinstaller vulnscanner.spec --noconfirm

echo.
echo [3/3] Done!
echo Your executable is at: dist\VulnScanner.exe
echo.
echo NOTE: Nmap must also be installed separately for the scanner to work.
echo Download it from https://nmap.org/download.html if you haven't already.
echo.
pause
