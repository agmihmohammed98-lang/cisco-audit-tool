"""Shortcut for running from a git clone: python check_env.py  (same as the `cisco-audit-check` command)."""
from cisco_audit_tool.check_env import main

if __name__ == "__main__":
    raise SystemExit(main())
