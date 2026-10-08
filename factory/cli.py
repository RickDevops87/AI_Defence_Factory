"""Local deterministic scan CLI. No model or network integration."""

import argparse
import json
from pathlib import Path

from core.state_machine import GuardError
from .runner import scan
from . import gitleaks, semgrep, trivy


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="defense-factory")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("scan", help="scan one declared local commit with pinned Gitleaks")
    _add_common(command, "gitleaks")
    semgrep_command = commands.add_parser("semgrep", help="scan one declared local commit with pinned Semgrep")
    _add_common(semgrep_command, "semgrep")
    semgrep_command.add_argument("--semgrep-rules", type=Path, required=True,
                                 help="private offline Semgrep YAML rules file")
    trivy_command = commands.add_parser("trivy", help="scan one declared local commit with pinned Trivy")
    _add_common(trivy_command, "trivy")
    trivy_command.add_argument("--trivy-db", type=Path, required=True,
                               help="private offline Trivy cache/database directory")
    args = parser.parse_args(argv)
    try:
        module = {"scan": gitleaks, "semgrep": semgrep, "trivy": trivy}[args.command]
        summary, code = scan(target=args.target, revision=args.revision, owner=args.owner,
                             operator=args.operator, authorization_ref=args.authorization_ref,
                             version=args.tool_version, executable_hash=args.executable_hash,
                             runs_dir=args.runs_dir, timeout=args.timeout,
                             scanner_module=module,
                             rules_path=(getattr(args, "semgrep_rules", None)
                                         if args.command == "semgrep"
                                         else getattr(args, "trivy_db", None)))
    except (GuardError, OSError) as exc:
        summary, code = {"status": "blocked", "reason": str(exc) if isinstance(exc, GuardError)
                         else "local_input_unavailable"}, 2
    print(json.dumps(summary, sort_keys=True))
    return code


def _add_common(command, tool):
    command.add_argument("--target", type=Path, required=True)
    command.add_argument("--revision", required=True, help="full lowercase commit ID (not a ref)")
    command.add_argument("--owner", required=True)
    command.add_argument("--operator", required=True)
    command.add_argument("--authorization-ref", required=True)
    command.add_argument(f"--{tool}-version", dest="tool_version", required=True,
                         help="explicit operator-declared version label")
    command.add_argument(f"--{tool}-sha256", dest="executable_hash", required=True,
                         help="expected sha256:... binary identity")
    command.add_argument("--runs-dir", type=Path, required=True, help="existing run parent outside target")
    command.add_argument("--timeout", type=float, default=60)


if __name__ == "__main__":
    raise SystemExit(main())
