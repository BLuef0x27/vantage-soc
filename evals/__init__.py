"""Vantage analyst evaluation: labeled scenarios, offline harness, scoring.

One live scenario only proves an analyst can say "attack" when it is one. This
package measures the other half too: several scenarios that all fire the SAME
alert (`aws-iam-create-access-key`), some malicious and some routine, so a
model has to tell them apart from context. Scenarios are deterministic
synthetic CloudTrail (safe to publish); the harness runs them through the real
broker (mock-ES mode, SOF-ELK document shape) and the real analyst engine.

    python -m evals.run --model scripted:oracle --model ollama:qwen3-coder:30b
"""
