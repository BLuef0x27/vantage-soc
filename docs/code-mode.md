# Design note — Code Mode MCP for Vantage

**Status:** forward-looking design option, not implemented. Captures whether the
"Code Mode" pattern fits Vantage and on what conditions.

## What Code Mode is

Instead of exposing MCP tools as individual tool-calls, Code Mode presents them as a typed
**code API** and lets the model write code that calls it, executed in a sandbox. The model
loads only the tools it needs and can filter/aggregate results in code before they reach its
context.

- [Cloudflare, "Code Mode: the better way to use MCP"](https://blog.cloudflare.com/code-mode/) —
  the Agents SDK turns an MCP server's schema into a TypeScript API and runs the model's
  generated JavaScript in an isolated Worker sandbox.
- [Anthropic, "Code execution with MCP"](https://www.anthropic.com/engineering/code-execution-with-mcp) —
  present MCP servers as code APIs; load only needed tools and filter data before it reaches
  the model. Token savings are large but workload-dependent.

## Why it fits Vantage

1. **Verbose forensic evidence, multi-step pivots.** A real investigation chains calls
   (`recall_memory` → `query_evidence` → correlate → query again). `query_evidence` can return
   many events. Code Mode lets generated code aggregate/filter in the sandbox so only the
   conclusion enters the model context — fewer tokens, better multi-step reasoning. This is
   exactly Vantage's data shape.

2. **The trust boundary is already in the right place.** Anthropic's post flags the catch:
   giving an agent a code sandbox expands the attack surface. For most MCP setups that is a
   real regression. For Vantage it is largely already handled — scope enforcement and redaction
   live in the **broker**, outside the model ([DESIGN.md](../DESIGN.md) section 5). Whether the
   caller is a direct tool-call or agent-written code, the broker still refuses out-of-scope
   queries and redacts secrets. Code Mode therefore does **not** break Vantage's core
   guarantees — provided the condition below holds.

## The hard condition

The sandbox's **only** outbound capability must be calling the broker's tools:

- no raw network, no filesystem, no direct Elasticsearch, no arbitrary egress;
- credentials stay in the broker; the sandbox never holds an ES key.

If that holds, even a prompt-injected agent that writes malicious code can only ever call
`query_evidence` / `recall_memory`, which the broker governs. (Cloudflare's runtime and the
open-source `code2mcp` sandbox already block network/filesystem and keep credentials out of the
sandbox, so the pattern is normally implemented this way.)

Additional controls to add alongside it:

- **Rate / query budget** per case (already in the threat model) to bound injection-driven call
  floods.
- **Audit the generated code**, not just the resulting tool calls — it is a new reviewable
  surface (DESIGN.md section 5 keeps an append-only trail).
- **Resource limits + timeout** on execution; treat a sandbox escape as the primary new threat.

## What not to adopt

Cloudflare's *implementation* is TypeScript / Workers with a Dynamic Worker Loader, tied to
Cloudflare's cloud runtime. That conflicts with Vantage's Python, self-hosted, **offline-first**
stance. Follow the *pattern* (Anthropic's code-execution-with-MCP) with a Python sandbox
instead — do not pull in the Workers runtime.

## Cost / payoff today

With only two tools today (`query_evidence`, `recall_memory`), the token win is modest — Code
Mode shines with many tools and verbose data. The payoff grows as data types and tools
multiply. And a secure Python code sandbox is itself a non-trivial security component to build
and defend; it is not free.

## Recommendation

A legitimate **future enhancement**, not a rework, and coherent with the architecture: Vantage
already puts enforcement outside the LLM, which is exactly what makes handing the model a code
sandbox defensible. Revisit when the tool/data surface grows. If prototyped, restrict the
executable code to the broker tools only, run with no network and a hard timeout, and log the
code to the audit trail.

## Threat-model delta (vs. direct tool-calls)

| New risk from Code Mode | Control |
|---|---|
| Agent runs arbitrary code (injection-driven) | Sandbox reaches only the broker tools; no network/FS/ES |
| Call flooding via generated loops | Per-case rate / query budget in the broker |
| Sandbox escape / resource exhaustion | Resource limits, timeout, isolation; treat as primary threat |
| New opaque action surface | Audit the generated code, append-only |
| Secret exfiltration | Unchanged: broker redacts before results reach the sandbox |
