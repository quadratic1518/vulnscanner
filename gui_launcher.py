"""
Entry point used only for the PyInstaller-built executable. Launches the
GUI directly with no argument parsing, so double-clicking the .exe just
opens the app.
"""

from vulnscanner.gui import main

if __name__ == "__main__":
    main()
