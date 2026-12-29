"""Command line entry point: audit key and secret rotation."""

from __future__ import annotations

import argparse
import json
import sys

from .audit import SEVERITIES, Audit, audit
from .inventory import InventoryError, load_estate

EXIT_CLEAN = 0
EXIT_INPUT_ERROR = 1
EXIT_FINDINGS = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rotations",
        description="Audit vault keys and secrets against the rotation intervals they claim.",
    )
    parser.add_argument("inventory", help="JSON vault inventory")
    parser.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit 2 when a finding at or above this severity exists")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    return parser


def render(result: Audit) -> str:
    estate = result.estate
    lines = [
        f"as of {estate.as_of.isoformat()}: {len(estate.keys)} key(s), {len(estate.secrets)} secret(s), "
        f"{len(result.overdue_keys)} key(s) and {len(result.overdue_secrets)} secret(s) overdue",
        "",
    ]
    for key in estate.keys:
        age = key.age_days(estate.as_of)
        interval = f"{key.rotation_interval_days}d" if key.rotation_interval_days else "none"
        lines.append(
            f"  key {key.name:<20} {key.protection_mode:<8} {key.algorithm}-{key.length}  age {age:>5}d  "
            f"interval {interval:<6} versions {key.versions}"
        )
    for secret in estate.secrets:
        age = secret.age_days(estate.as_of)
        shown = "never" if age is None else f"{age}d"
        interval = f"{secret.rotation_interval_days}d" if secret.rotation_interval_days else "none"
        consumers = ", ".join(secret.consumers) if secret.consumers else "none"
        lines.append(
            f"  secret {secret.name:<17} age {shown:>5}  interval {interval:<6} used by {consumers}"
        )
    lines.append("")
    if not result.findings:
        lines.append("no findings: every key and secret is inside its interval and rotates on its own")
        return "\n".join(lines)
    lines.append(f"{len(result.findings)} finding(s):")
    for finding in result.findings:
        lines.append(f"  {finding.severity:6} {finding.code}  {finding.subject}: {finding.message}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        estate = load_estate(args.inventory)
        result = audit(estate)
    except (InventoryError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(render(result))

    if args.fail_on and result.at_or_above(args.fail_on):
        return EXIT_FINDINGS
    return EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
