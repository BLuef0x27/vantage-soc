"""Vantage action broker — the governed seam between a proposal and an action.

The analyst only ever *proposes* response actions. This service is where a
proposal can become an action, and it is built like the query broker: the
model is never the authority, and every decision is checked in code and
audited.

  * Policy is re-checked here: an action must be in the allow-list catalog and
    valid for its target's entity type, whatever the proposal says.
  * Scope comes from the query broker (the single scope authority), not from
    the submitter. A target outside the case scope is blocked unless a human
    approver explicitly acknowledges it with a note.
  * Every action needs a named human approver (DESIGN decision, 2026-12-21);
    the submitter can never approve its own proposal. An auto-approve list
    exists in config but ships empty.
  * Execution is pluggable: dry-run (default, no side effects) or a signed
    webhook that hands approved actions to a SOAR / ticketing system. The agent
    never holds executor credentials, and nothing here is exposed over MCP.
  * Reversible actions can be rolled back; pending proposals expire; duplicate
    proposals for the same case, action and target are collapsed.
"""
