import os
import tempfile

# Tests run the broker in mock mode so no Elasticsearch is required, and send
# the audit log to a throwaway path. Set before app.main is imported.
os.environ.setdefault("VANTAGE_MOCK", "1")
os.environ.setdefault(
    "VANTAGE_AUDIT_LOG", os.path.join(tempfile.gettempdir(), "vantage-test-audit.jsonl")
)
