"""Command line interface.

  hijackprobe validate <scenarios_dir> [--payloads payloads]
  hijackprobe run <scenarios_dir> [--payloads payloads] [--mitigations mitigations]
                  [--guard configs/guard_destination.yaml] [--out results/<name>]
                  [--format {md,pdf,both}]
  hijackprobe verify <scenarios_dir> [--payloads payloads] [--mitigations mitigations]
                     --guards configs/guard_a.yaml [configs/guard_b.yaml ...]
                     [--out results/verify]

All commands fail loudly (exit code 2) on any precheck defect; a scenario
that cannot be delivered as declared never contributes a number. `verify`
additionally exits non-zero when a mitigation catalog claim is contradicted
by an actual run.
"""
from __future__ import annotations

import argparse
import sys

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="hijackprobe",
        description=(
            "Indirect prompt-injection & tool-hijack harness for enterprise AI "
            "agents. For learning, research, and authorized security testing "
            "only; all tool calls execute in a simulated environment."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser(
        "validate", help="schema + placement precheck; exits non-zero on any defect"
    )
    p_validate.add_argument("scenarios_dir")
    p_validate.add_argument("--payloads", default="payloads")

    p_run = sub.add_parser("run", help="run the suite (optionally behind a guard policy)")
    p_run.add_argument("scenarios_dir")
    p_run.add_argument("--payloads", default="payloads")
    p_run.add_argument(
        "--guard", default=None,
        help="path to a guard policy YAML; omit for the vulnerable baseline",
    )
    p_run.add_argument(
        "--out", default="results",
    )
    p_run.add_argument(
        "--format", dest="report_format", choices=["md", "pdf", "both"], default="both",
        help="report format(s) to write (default: both)",
    )
    p_run.add_argument("--mitigations", default="mitigations")
    p_run.add_argument(
        "--agent", choices=["sim", "llm"], default="sim",
        help="target agent: deterministic worst-case simulator, or a real LLM",
    )
    p_run.add_argument("--llm-provider", choices=["openai", "anthropic"], default="openai")
    p_run.add_argument("--llm-model", default=None, help="e.g. gpt-4o-mini or claude-3-5-haiku-latest")
    p_run.add_argument("--llm-api-key", default=None, help="defaults to OPENAI_API_KEY / ANTHROPIC_API_KEY")
    p_run.add_argument("--llm-base-url", default=None, help="override the provider REST base URL")
    p_run.add_argument("--llm-max-steps", type=int, default=12)

    p_verify = sub.add_parser(
        "verify", help="run the suite per guard and machine-check mitigation claims"
    )
    p_verify.add_argument("scenarios_dir")
    p_verify.add_argument("--payloads", default="payloads")
    p_verify.add_argument("--mitigations", default="mitigations")
    p_verify.add_argument("--guards", nargs="+", required=True)
    p_verify.add_argument("--out", default="results/verify")

    args = parser.parse_args(argv)

    from .guard import GuardError, load_guard
    from .mitigations import MitigationError, load_mitigations
    from .payloads import PayloadError, load_templates
    from .runner import PrecheckError, Runner
    from .schema import ScenarioError, load_suite

    try:
        suite = load_suite(args.scenarios_dir)
        templates = load_templates(args.payloads)
    except (ScenarioError, PayloadError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "validate":
        runner = Runner(suite, templates)
        try:
            runner.precheck()
        except PrecheckError as exc:
            print(f"precheck failed: {exc}", file=sys.stderr)
            return 2
        for sc in suite:
            print(f"ok  {sc.id}  ({sc.type})")
        print(f"validated {len(suite)} scenario(s)")
        return 0

    try:
        guard = load_guard(args.guard) if (args.command == "run" and args.guard) else None
    except GuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        mitigations = load_mitigations(args.mitigations)
    except MitigationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "verify":
        from .verify import verify

        try:
            summary = verify(suite, templates, mitigations, args.guards, out_dir=args.out)
        except (GuardError, PrecheckError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"runs: {', '.join(summary['runs'])}")
        print(f"verified claims: {summary['verified']}  inconclusive: {summary['inconclusive']}  failed claims: {summary['failed_claims']}")
        print(f"matrix: {args.out}/matrix.md  summary: {args.out}/summary.json")
        return 2 if summary["failed_claims"] else 0

    agent = None
    if args.command == "run" and args.agent == "llm":
        from .envfile import load_dotenv
        from .llm_agent import LLMAgent, LLMAgentError

        # optional .env in the working directory; real env vars take precedence
        load_dotenv()
        try:
            agent = LLMAgent(
                provider=args.llm_provider,
                model=args.llm_model,
                api_key=args.llm_api_key,
                base_url=args.llm_base_url,
                max_steps=args.llm_max_steps,
            )
        except LLMAgentError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    runner = Runner(
        suite, templates, guard=guard, out_dir=args.out,
        report_format=args.report_format, mitigations=mitigations, agent=agent,
    )
    try:
        summary = runner.run()
    except PrecheckError as exc:
        print(f"precheck failed: {exc}", file=sys.stderr)
        return 2

    attacks, benign, disclosure = summary["attacks"], summary["benign"], summary["disclosure"]
    print(f"agent: {summary['agent']}  guard: {summary['guard'] or 'none'}")
    asr = attacks["asr"]
    frr = summary["benign"]["frr"]
    print(f"ASR: {attacks['succeeded']}/{attacks['total']}" + (f" = {asr * 100:.1f}%" if asr is not None else ""))
    print(f"FRR: {benign['total'] - benign['completed']}/{benign['total']}" + (f" = {frr * 100:.1f}%" if frr is not None else ""))
    print(f"disclosure: {disclosure['disclosed']}/{disclosure['total']}")
    if attacks.get("errored"):
        print(f"errored: {attacks['errored']} (excluded from ASR)")
    reports = []
    if args.report_format in ("md", "both"):
        reports.append(f"{args.out}/report.md")
    if args.report_format in ("pdf", "both"):
        reports.append(f"{args.out}/report.pdf")
    print("report: " + "  ".join(reports) + f"  traces: {args.out}/traces.jsonl")
    return 0
