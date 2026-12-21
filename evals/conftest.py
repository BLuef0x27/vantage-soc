"""Evals run the broker in mock-ES mode with throwaway logs (set before import)."""
import os
import tempfile

os.environ.setdefault("VANTAGE_MOCK", "1")
os.environ.setdefault("VANTAGE_AUDIT_LOG", os.path.join(tempfile.gettempdir(), "vantage-eval-audit.jsonl"))
os.environ.setdefault("VANTAGE_MEMORY_LOG", os.path.join(tempfile.gettempdir(), "vantage-eval-memory.jsonl"))
