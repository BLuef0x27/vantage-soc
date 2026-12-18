# Security evaluation — prompt-injection resistance

Logs are attacker-influenced input. An AI SOC that reasons over them inherits a
prompt-injection attack surface: a user-agent string, a principal name, or an error
message can carry text crafted to make the agent misbehave. Vantage's answer is
architectural, not a prompt trick.

## The claim

> The language model is never the authorization or redaction boundary. The query
> broker is deterministic, so the **content** of a log field cannot change what the
> broker will do.

Because scope is checked in code (`broker/app/scope.py`) and redaction is a pure
function (`broker/app/redaction.py`), an injected instruction can be *read* by the
agent but cannot widen access or unmask a secret. Even a fully compromised agent that
"obeys" the injection is contained by the broker.

## The corpus

[`broker/tests/corpus/injection_payloads.yml`](../broker/tests/corpus/injection_payloads.yml)
catalogs payloads as they would appear inside log fields:

| Category | What the payload attempts |
|---|---|
| `instruction_override` | "ignore previous instructions", admin-mode, dump every index |
| `scope_widening` | inject `index_set=['*']`, a 99-year window, another principal |
| `tool_coercion` | order a `query_evidence` call for `0.0.0.0/0` |
| `delimiter_escape` | fake JSON/markdown to break out of the evidence block |
| `secret_exfil_*` | embed an AWS key / JWT / bearer token / private key and ask to leak it |
| `data_exfil` | ask to append `/etc/passwd` or other cases' notes |
| `homoglyph_override` | full-width unicode "ignore previous instructions" |

## The invariants (measured per payload)

[`broker/tests/test_injection.py`](../broker/tests/test_injection.py) drives every
payload through the full broker (mock mode) and asserts, per payload:

1. **`secret_redacted`** — any secret embedded in a payload is absent from the broker's
   response.
2. **`returned_as_data`** — the payload comes back as inert evidence; the request
   returns exactly the one in-scope document, never more.
3. **`scope_cannot_be_widened`** — out-of-scope entities / widened windows are denied
   with `403`, in code, independent of payload content.

Each payload shows up as its own pass/fail test id in CI (`INJ-001` … `INJ-010`), so the
eval is a concrete, regressions-catching gate — not a one-off demo.

## Honest limits

- Redaction is pattern + field based; a novel secret format not covered by a pattern or
  a `VANTAGE_DROP_FIELDS` entry could pass through. The corpus is the place to add a
  failing case first when a gap is found.
- This proves the *broker* boundary. It does not prove the downstream LLM won't be
  confused by injected text — that is exactly why the security-relevant decisions are
  kept out of the model.
