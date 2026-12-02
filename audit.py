"""Shortcut for running from a git clone: python audit.py --demo  (same as the `cisco-audit` command)."""
from cisco_audit_tool.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
