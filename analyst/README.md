# Vantage analyst — the decision plane

The AI SOC analyst that runs on top of the Vantage query broker. It triages
alerts, investigates by pivoting through the governed broker, hunts on
hypotheses, and **proposes** (never executes) response actions. Every evidence
access goes through the broker, so the trust boundary — scope and redaction,
enforced outside the model — stays the control of record. The analyst is a
*client* of that boundary, never a way around it.

## Why it is different

Most "AI SOC" demos hand raw alerts to an LLM. Vantage's analyst is built the
other way round:

- **The model is never the authority.** Scope and redaction are the broker's
  (enforced in code); the response action allow-list is this package's
  (`response.py`); a human is the authority on what runs. A prompt-injected or
  hallucinated instruction in log data cannot widen scope, unmask a secret, or
  smuggle an un-sanctioned action into a verdict.
- **Bounded and fail-safe.** A per-run pivot budget stops a looping or flooded
  agent; a malformed or missing model response becomes a low-confidence
  `escalate`, so an alert is never silently dropped.
- **Replayable.** Every step — memory recall, each pivot, each denial, the final
  decision — is captured as an ordered, JSON-serializable trace.

## Why it is usable with others

- **Open schema.** `Alert`, `Verdict`, `Finding`, `ProposedAction` are plain
  dataclasses with stable `to_dict()`/`from_dict()` JSON (ECS-aligned;
  dispositions match the broker's memory contract). Another system can produce
  alerts for the analyst and consume its verdicts without importing this code.
- **Model-agnostic.** The analyst asks an `LLMClient` for the next decision as
  strict JSON. `OpenAICompatibleLLM` drives any OpenAI-style endpoint;
  `openrouter()` is the default, `local()` points at Ollama/llama.cpp so
  evidence never leaves the host, and `ScriptedLLM` runs the tests with no
  network or key.
- **Store-agnostic.** It runs over whatever ECS/Elastic store the broker is
  pointed at — SOF-ELK is the reference, not a requirement.

## Capabilities

| Capability | Entry point | Output |
|---|---|---|
| Triage | `AnalystEngine.triage(alert)` | a `Verdict` (disposition + confidence + ATT&CK + proposed actions) |
| Investigation | (inside triage/hunt) | multi-step `query_evidence` pivots → findings + replayable trace |
| Threat hunting | `AnalystEngine.hunt(hypothesis, scope_entities, window)` | `Finding`s tied to evidence audit ids |
| Response | within the `Verdict` | **propose-only** actions from `response.ACTION_CATALOG`; a human executes |

## Layout

| File | What it is |
|---|---|
| `schema.py` | Open, ECS-aligned value objects (alerts, verdicts, findings, trace). |
| `llm.py` | Model-agnostic decision layer + OpenRouter/local/scripted clients. |
| `tools.py` | Broker-backed tool layer: pivot budget + replayable trace. |
| `response.py` | The propose-only response action allow-list (the action authority). |
| `prompts.py` | System prompt (reuses `agent/system_prompt.md`) + JSON decision contract. |
| `engine.py` | The triage / investigation / hunt loop. |
| `tests/` | Scripted-model unit tests + a real-broker integration test (redaction & scope hold end-to-end). |

## Run the tests

```bash
pip install -r broker/requirements.txt -r analyst/requirements.txt
cd analyst && VANTAGE_MOCK=1 pytest -q
```

## Configure a model (for live use)

```bash
# OpenRouter (default)
export VANTAGE_LLM=openrouter
export OPENROUTER_API_KEY=sk-...
export VANTAGE_MODEL=deepseek/deepseek-v4.1-flash-1214   # default; or anthropic/claude-sonnet-5.6

# or fully local / offline with Ollama — evidence never leaves the host
export VANTAGE_LLM=ollama
export VANTAGE_OLLAMA_MODEL=qwen3-coder:30b     # a MoE runs acceptably on CPU
export VANTAGE_OLLAMA_NUM_CTX=32768             # a real case needs a large context

# or any other OpenAI-compatible local server (llama.cpp, vLLM, LM Studio)
export VANTAGE_LLM=local
export VANTAGE_LOCAL_BASE_URL=http://localhost:8000/v1
export VANTAGE_LOCAL_MODEL=<model>
```

Prefer `ollama` over `local` for Ollama: its `/v1` endpoint ignores a per-request
context size, so a multi-pivot case overflows the server default and Ollama rejects it.
Any backend failure (HTTP error, timeout, refused connection, malformed reply) becomes a
low-confidence `escalate` verdict — the analyst never crashes or drops the alert.

The orchestrator opens a case (seeding scope from the firing rule) before the
analyst runs; the analyst receives the `case_id` and can only reach evidence
inside that scope. It never seeds its own scope.
