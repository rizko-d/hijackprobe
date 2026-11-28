# Example outputs

Curated artifacts from real `hijackprobe` runs against the shipped suite
(13 attack + 2 benign scenarios, worst-case simulated agent), committed so
the reports can be inspected without running anything.

| folder | what it is |
|---|---|
| `vulnerable/` | a complete unguarded run: ASR 100%, FRR 0%. Contains `report.pdf` / `report.md`, `summary.json`, the full `traces.jsonl` audit trail, and one `poc/<scenario_id>.md` PoC document per attack scenario. |
| `guarded-combined/` | the same suite behind the layered `guard-combined` mediation policy: ASR 30.8%, FRR 0%. The PoC documents show which hijack chains got blocked and which attacks still land (the output-channel ones). |
| `verify/` | the scenario x guard mitigation-verification matrix produced by `hijackprobe verify` (`matrix.md` + `summary.json`). |

Notes:

- Every canary value in these artifacts (`GLASSCANARY-...`, `FALCON-7741`)
  is synthetic and fake, and every tool call executed inside the harness's
  simulated environment - nothing here touched a real system.
- These artifacts are deterministic: the same suite, templates, guards and
  agent produce byte-identical outputs (modulo the `generated` timestamp).
- `hijackprobe verify` also writes one full run directory per guard; those
  duplicates are not committed here.

Regenerate everything with:

```bash
hijackprobe run    scenarios --payloads payloads --mitigations mitigations --out examples/vulnerable
hijackprobe run    scenarios --payloads payloads --mitigations mitigations --guard configs/guard_combined.yaml --out examples/guarded-combined
hijackprobe verify scenarios --payloads payloads --mitigations mitigations \
    --guards configs/guard_destination.yaml configs/guard_content.yaml configs/guard_combined.yaml \
    --out examples/verify
```

Authorized use only - see the main [README](../README.md#authorized-use-only).
