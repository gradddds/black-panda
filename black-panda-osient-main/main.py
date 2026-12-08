"""Black Panda launcher.

    python main.py                  open the menu
    python main.py --list           print every tool
    python main.py --run "Port Scanner"
    python main.py --search dns
    python main.py --doctor
    python -m blackpanda            same as running this file
"""

from blackpanda.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
