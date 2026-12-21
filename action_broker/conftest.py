"""Action-broker tests: dry-run executor, audit to a throwaway path."""
import os
import tempfile

os.environ.setdefault("VANTAGE_EXECUTOR", "dryrun")
os.environ.setdefault(
    "VANTAGE_ACTION_AUDIT_LOG", os.path.join(tempfile.gettempdir(), "vantage-action-test.jsonl")
)
