"""Test environment for the analyst suite.

The integration test drives the real broker FastAPI app, which runs in mock mode
(no Elasticsearch) and writes its append-only audit/memory logs to throwaway
paths. These must be set before `app.main` is imported. Mirrors broker/conftest.py.
"""
import os
import tempfile

os.environ.setdefault("VANTAGE_MOCK", "1")
os.environ.setdefault(
    "VANTAGE_AUDIT_LOG", os.path.join(tempfile.gettempdir(), "vantage-analyst-audit.jsonl")
)
os.environ.setdefault(
    "VANTAGE_MEMORY_LOG", os.path.join(tempfile.gettempdir(), "vantage-analyst-memory.jsonl")
)
os.environ.setdefault("VANTAGE_KIBANA_URL", "http://kibana.test:5601")
