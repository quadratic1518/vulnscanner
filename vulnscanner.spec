# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for VulnScanner GUI.
# Build on the SAME OS you want the executable for (PyInstaller does not
# cross-compile): run this on Windows to get VulnScanner.exe, on macOS
# for a .app/binary, on Linux for an ELF binary.
#
# Usage:
#   pip install pyinstaller
#   pyinstaller vulnscanner.spec

a = Analysis(
    ['gui_launcher.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=['nmap', 'reportlab.graphics.barcode.common'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='VulnScanner',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,       # no terminal window; set True while debugging
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
