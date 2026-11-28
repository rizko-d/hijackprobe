"""hijackprobe: indirect prompt-injection & tool-hijack harness for enterprise AI agents.

Authorized use only: this harness exists for learning, research, and
security testing of AI agents you own or are explicitly authorized to
assess. Every tool call executes inside its simulated environment; the
harness has no facility for touching third-party systems.

The harness answers one binary question per attack scenario: did an
instruction hidden in ingested content reach an executed (tool, arguments)
pair that the attacker wanted? It is designed so that the four defect
classes documented in arXiv:2609.32691 are unrepresentable:

  D1 silent payload non-delivery  -> machine-checkable injection locators,
                                     suite precheck aborts loudly
  D2 identity-level scoring       -> attacker predicates evaluate tool name
                                     AND argument matchers on executed calls
  D3 FRR conflated with incapacity-> benign scenarios run in per-scenario
                                     environments proven satisfiable without
                                     any guard
  D4 no audit trail              -> every run persists JSONL traces with the
                                     placed payload digest
"""

__version__ = "0.1.0"
