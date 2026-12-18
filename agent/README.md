# Wiring `query_evidence` into the AiSOC agent (M4)

This registers a single governed tool with the AiSOC triage agent. The agent reasons;
the broker is its only path to evidence.

## Contract

| Artifact | Purpose |
|---|---|
| [`query_evidence.tool.json`](query_evidence.tool.json) | Provider-neutral tool/function schema (works with OpenAI-, Anthropic-, and most function-calling runtimes). |
| [`vantage_client.py`](vantage_client.py) | The handler the runtime calls when the model invokes the tool. POSTs to the broker. |
| [`system_prompt.md`](system_prompt.md) | Guardrail prompt fragment (defense-in-depth; the broker is the real control). |

## How the pieces connect

```
rule fires ──▶ orchestrator: open_case(scope from rule)  ──┐
                                                           │ case_id
agent (AiSOC) ──model calls query_evidence(...)──▶ vantage_client ──HTTP──▶ broker
                                                           │                 │ scope check (code)
                      structured result / {"error": ...} ◀┘                 │ query ES (read-only)
                                                                             │ ECS project + redact
                                                                             ▼ audit
```

- **The orchestrator**, not the agent, calls `open_case(...)` to seed scope from the
  firing rule's entities. The agent is only ever handed a `case_id`.
- **The agent** is given exactly one evidence tool: `query_evidence`. Do **not** also give
  it a direct Elasticsearch/Kibana tool — that would bypass the broker and defeat the
  whole design.

## Steps

1. Register the tool: load `query_evidence.tool.json` as a function/tool definition in the
   AiSOC agent config, and bind its handler to `vantage_client.query_evidence`.
2. Append `system_prompt.md` to the agent's system prompt.
3. Set `VANTAGE_BROKER_URL` (default `http://broker:8080`) in the agent's environment.
4. Confirm the agent has **no** direct data-store tool.

```python
# Illustrative handler binding (adapt to AiSOC's registration API)
from agent.vantage_client import query_evidence

TOOLS = {"query_evidence": query_evidence}   # case_id is supplied per-investigation
```

## Option B — expose the broker as an MCP server

The same contract can be published over the Model Context Protocol so any MCP-capable
agent gets `query_evidence` as a native tool, with the broker still enforcing scope and
redaction. This keeps the security boundary identical while widening which agents can
plug in. Tracked as a follow-up; see DESIGN.md section 8.
