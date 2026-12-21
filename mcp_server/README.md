# Vantage MCP server

Exposes the broker's agent-safe tools over the [Model Context Protocol](https://modelcontextprotocol.io)
so any MCP-capable agent can investigate through Vantage — while the broker stays the single
place scope and redaction are enforced.

## What it exposes

Two layers: the governed evidence reads, and the whole analyst.

| MCP tool | Maps to | Notes |
|---|---|---|
| `query_evidence` | broker `POST /query_evidence` | Read-only, scoped, redacted. |
| `recall_memory` | broker `GET /memory` | Prior verdicts for an entity. |
| `triage` | `analyst.service.run_triage` | Runs the full analyst on one alert inside an already-open case → proposed verdict + ATT&CK + propose-only actions + replayable trace. |
| `hunt` | `analyst.service.run_hunt` | Hypothesis-driven hunt inside an already-open case → findings tied to evidence. |

`triage` and `hunt` let another agent (AiSOC, Claude, Cursor, Continue) drive a whole
investigation, not just pull evidence. They run **inside a case the orchestrator already
opened** (they take a `case_id`): they never open a case or seed scope, every pivot they make is
still scoped and redacted by the broker, and their response actions are **propose-only**. Running
them requires a model configured via `VANTAGE_LLM` (OpenRouter default, or `local` for offline).

**Deliberately NOT exposed:** `open_case` and `submit_verdict`. Seeding case scope and writing
verdicts are orchestrator / analyst actions — an agent must not be able to do them, so they are
not MCP tools. This keeps the trust model identical to the direct-tool wiring.

## Design invariant

This server is a **thin passthrough**. It does not re-implement scope checks or redaction and holds
**no Elasticsearch credential** — it calls the broker over HTTP, and the broker is the control point.
Compromising the MCP server grants nothing the broker would not already allow an in-scope caller.

## Run (stdio)

```bash
pip install -r mcp_server/requirements.txt
VANTAGE_BROKER_URL=http://localhost:8080 python -m mcp_server.server
```

## Register with an MCP client

Example client config (adapt paths; most MCP clients use this shape):

```json
{
  "mcpServers": {
    "vantage": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "env": { "VANTAGE_BROKER_URL": "http://localhost:8080" }
    }
  }
}
```

The broker (and, in the full topology, SOF-ELK's Elasticsearch) must be reachable at
`VANTAGE_BROKER_URL`. See [../docker-compose.yml](../docker-compose.yml).
