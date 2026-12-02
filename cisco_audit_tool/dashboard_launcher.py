"""`cisco-audit-dashboard` command: starts the Streamlit dashboard shipped in the package."""
from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    try:
        from streamlit.web import cli as stcli
    except ImportError:
        print('The dashboard needs extra packages: pip install "cisco-audit-tool[dashboard]"', file=sys.stderr)
        return 1
    sys.argv = ["streamlit", "run", str(Path(__file__).with_name("dashboard.py")), *sys.argv[1:]]
    return stcli.main()


if __name__ == "__main__":
    raise SystemExit(main())
