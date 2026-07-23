#!/usr/bin/env python3
"""
Entry point for the vulnerability scanner.

Usage:
    python main.py gui                                  # launch the GUI
    python main.py cli --target 192.168.1.10             # run the CLI
    python main.py cli --target 192.168.1.0/24 --no-cve --report out.html
    python main.py cli --help                            # full CLI options
"""

import sys


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("cli", "gui"):
        mode = sys.argv.pop(1)
    else:
        mode = "gui"

    if mode == "gui":
        from vulnscanner.gui import main as gui_main
        gui_main()
    else:
        from vulnscanner.cli import main as cli_main
        sys.exit(cli_main(sys.argv[1:]))


if __name__ == "__main__":
    main()
