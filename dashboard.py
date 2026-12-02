"""Shortcut for running from a git clone: streamlit run dashboard.py  (same as `cisco-audit-dashboard`)."""
import runpy
from pathlib import Path

# run_path (not import) so that Streamlit re-executes the page on every interaction
runpy.run_path(str(Path(__file__).parent / "cisco_audit_tool" / "dashboard.py"), run_name="__main__")
