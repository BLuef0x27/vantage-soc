"""Fleet integration test backs the orchestrator with the REAL broker app in
mock mode; set its env before app.main is imported (mirrors broker/conftest.py)."""
import os
import tempfile

os.environ.setdefault("VANTAGE_MOCK", "1")
os.environ.setdefault("VANTAGE_AUDIT_LOG", os.path.join(tempfile.gettempdir(), "vantage-fleet-audit.jsonl"))
os.environ.setdefault("VANTAGE_MEMORY_LOG", os.path.join(tempfile.gettempdir(), "vantage-fleet-memory.jsonl"))
os.environ.setdefault("VANTAGE_FINDINGS_LOG", os.path.join(tempfile.gettempdir(), "vantage-fleet-findings.jsonl"))
os.environ.setdefault("VANTAGE_KIBANA_URL", "http://kibana.test:5601")
