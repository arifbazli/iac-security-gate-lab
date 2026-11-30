#!/usr/bin/env python3
"""
scripts/autofix/remediate.py
============================
Deterministic, rule-based remediation of tfsec findings. (Formerly
scripts/ai/triage.py — renamed because nothing here is AI: every fix is a
fixed, reviewable template keyed on a tfsec rule ID.)

Role in the pipeline
--------------------
Called by .github/workflows/auto-fix.yml after a tfsec run. Reads tfsec JSON
(raw tfsec output or scan.sh's dashboard format), filters findings through a
hard-coded allowlist, and applies templated fixes to the ONE resource block
each finding names. Changes are validated with `terraform validate`; if
validation fails every touched file is restored.

SEC_INTENT — Allowlist (what this script MAY do)
-------------------------------------------------
  AVD-AWS-0088  S3 bucket unencrypted   → add a sibling
                                          aws_s3_bucket_server_side_encryption_configuration
  AVD-AWS-0090  S3 versioning disabled  → add a sibling aws_s3_bucket_versioning
  AVD-AWS-0026  EBS volume unencrypted  → set encrypted = true in that block
  AVD-AWS-0177  RDS deletion protection → set deletion_protection = true in that block

  S3 fixes use the AWS provider v5 split-resource style (the inline
  server_side_encryption_configuration / versioning blocks are deprecated).

BLOCKED (hard-coded refusals, not configurable)
-----------------------------------------------
  - Any file under modules/security/ or modules/azure-security/ (fixtures)
  - Fixture rules AVD-AWS-0057 and AVD-AZU-0013
  - Any severity other than MEDIUM / LOW
  - Removing or commenting out anything — fixes only ADD or flip to `true`
  - Leaving changes that fail `terraform validate`

Usage
-----
  python3 scripts/autofix/remediate.py \\
      --input  /tmp/tfsec.json --tf-dir terraform/ \\
      --output /tmp/remediation-report.json [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from collections.abc import Callable

# ---------------------------------------------------------------------------
# Policy constants
# ---------------------------------------------------------------------------

# Path fragments the remediator is NEVER allowed to modify.
BLOCKED_PATH_PARTS: tuple[str, ...] = (
    "modules/security/",
    "modules/azure-security/",
)

# Rule IDs that match the deliberate fixtures — never auto-fix.
FIXTURE_RULES: frozenset[str] = frozenset({"AVD-AWS-0057", "AVD-AZU-0013"})

ALLOWED_SEVERITIES: frozenset[str] = frozenset({"MEDIUM", "LOW"})

MARKER = "# autofix: added by scripts/autofix/remediate.py"

# ---------------------------------------------------------------------------
# HCL helpers (deliberately minimal — they only locate and extend blocks)
# ---------------------------------------------------------------------------


def find_block(content: str, res_type: str, res_name: str) -> tuple[int, int] | None:
    """Return (start, end) offsets of `resource "<type>" "<name>" { ... }`,
    end being the index just past the closing brace, or None."""
    m = re.search(
        rf'^resource\s+"{re.escape(res_type)}"\s+"{re.escape(res_name)}"\s*\{{',
        content,
        re.M,
    )
    if not m:
        return None
    depth, i = 0, m.end() - 1
    in_str = False
    while i < len(content):
        ch = content[i]
        if in_str:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "#" or content.startswith("//", i):
            nl = content.find("\n", i)
            i = len(content) if nl < 0 else nl
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return m.start(), i + 1
        i += 1
    return None


def set_bool_attr(content: str, res_type: str, res_name: str, attr: str, rule: str) -> tuple[str, bool]:
    """Ensure `attr = true` inside exactly one resource block."""
    span = find_block(content, res_type, res_name)
    if not span:
        return content, False
    start, end = span
    block = content[start:end]
    if re.search(rf"^\s*{attr}\s*=\s*true\b", block, re.M):
        return content, False
    if re.search(rf"^\s*{attr}\s*=", block, re.M):
        new_block = re.sub(rf"^(\s*){attr}\s*=.*$", rf"\1{attr} = true  {MARKER} ({rule})", block, count=1, flags=re.M)
    else:
        brace = block.index("{") + 1
        new_block = f"{block[:brace]}\n  {MARKER} ({rule})\n  {attr} = true\n{block[brace:].lstrip(chr(10))}"
    return content[:start] + new_block + content[end:], True


def add_sibling(content: str, res_type: str, res_name: str, sibling_type: str, body: str, rule: str) -> tuple[str, bool]:
    """Append `resource "<sibling_type>" "<res_name>"` after the bucket block,
    unless any sibling of that type already references the bucket."""
    span = find_block(content, res_type, res_name)
    if not span:
        return content, False
    ref = f"{res_type}.{res_name}."
    for m in re.finditer(rf'^resource\s+"{re.escape(sibling_type)}"\s+"([^"]+)"', content, re.M):
        sib = find_block(content, sibling_type, m.group(1))
        if sib and ref in content[sib[0]:sib[1]]:
            return content, False
    snippet = (
        f"\n\n{MARKER} ({rule})\n"
        f'resource "{sibling_type}" "{res_name}" {{\n'
        f"  bucket = {res_type}.{res_name}.id\n"
        f"{body}"
        f"}}"
    )
    end = span[1]
    return content[:end] + snippet + content[end:], True


# ---------------------------------------------------------------------------
# Remediation registry
# ---------------------------------------------------------------------------

Fix = Callable[[str, str, str], tuple[str, bool]]


@dataclass(frozen=True)
class Remediation:
    rule_id: str
    resource_type: str
    description: str
    apply: Fix  # (content, res_type, res_name) -> (new_content, changed)


REMEDIATIONS: dict[str, Remediation] = {
    "AVD-AWS-0088": Remediation(
        "AVD-AWS-0088", "aws_s3_bucket", "S3 bucket has no server-side encryption",
        lambda c, t, n: add_sibling(
            c, t, n, "aws_s3_bucket_server_side_encryption_configuration",
            "  rule {\n    apply_server_side_encryption_by_default {\n"
            '      sse_algorithm = "AES256"\n    }\n  }\n',
            "AVD-AWS-0088"),
    ),
    "AVD-AWS-0090": Remediation(
        "AVD-AWS-0090", "aws_s3_bucket", "S3 bucket versioning not enabled",
        lambda c, t, n: add_sibling(
            c, t, n, "aws_s3_bucket_versioning",
            '  versioning_configuration {\n    status = "Enabled"\n  }\n',
            "AVD-AWS-0090"),
    ),
    "AVD-AWS-0026": Remediation(
        "AVD-AWS-0026", "aws_ebs_volume", "EBS volume not encrypted",
        lambda c, t, n: set_bool_attr(c, t, n, "encrypted", "AVD-AWS-0026"),
    ),
    "AVD-AWS-0177": Remediation(
        "AVD-AWS-0177", "aws_db_instance", "RDS deletion protection disabled",
        lambda c, t, n: set_bool_attr(c, t, n, "deletion_protection", "AVD-AWS-0177"),
    ),
}

# ---------------------------------------------------------------------------
# Finding handling
# ---------------------------------------------------------------------------


def load_findings(input_path: Path) -> list[dict]:
    data = json.loads(input_path.read_text())
    # scan.sh dashboard format uses "findings"; raw tfsec uses "results".
    return data.get("findings") or data.get("results") or []


def parse_resource(resource: str) -> tuple[str, str] | None:
    """'module.storage.aws_s3_bucket.artifacts' -> ('aws_s3_bucket', 'artifacts')."""
    parts = [p for p in resource.split(".") if p]
    if len(parts) < 2:
        return None
    name = re.sub(r"\[.*\]$", "", parts[-1])
    return parts[-2], name


def is_blocked(finding: dict) -> tuple[bool, str]:
    rule_id = finding.get("rule_id", "")
    if rule_id in FIXTURE_RULES:
        return True, f"fixture rule {rule_id} — never auto-fix"
    sev = str(finding.get("severity", "")).upper()
    if sev not in ALLOWED_SEVERITIES:
        return True, f"severity {sev or '?'} outside allowlist"
    filename = (finding.get("location") or {}).get("filename", "")
    if any(part in filename.replace("\\", "/") for part in BLOCKED_PATH_PARTS):
        return True, f"file {filename!r} is a protected fixture module"
    return False, ""


def path_is_blocked(path: Path) -> bool:
    return any(part in path.as_posix() for part in BLOCKED_PATH_PARTS)


def resolve_tf_file(finding: dict, tf_dir: Path, res_type: str, res_name: str) -> Path | None:
    """Locate the .tf file that defines the resource: the tfsec location if it
    is inside tf_dir, otherwise a search of tf_dir/**/*.tf for the block."""
    tf_root = tf_dir.resolve()
    filename = (finding.get("location") or {}).get("filename", "")
    if filename:
        cand = Path(filename)
        cand = cand if cand.is_absolute() else (tf_root / cand)
        cand = cand.resolve()
        if cand.is_file() and tf_root in cand.parents:
            return cand
    for tf_path in sorted(tf_root.rglob("*.tf")):
        if ".terraform" in tf_path.parts:
            continue
        if find_block(tf_path.read_text(), res_type, res_name):
            return tf_path
    return None


def apply_remediations(findings: list[dict], tf_dir: Path, dry_run: bool) -> tuple[list[dict], dict[Path, str]]:
    """Returns (result records, {file: original_content} for touched files)."""
    results: list[dict] = []
    originals: dict[Path, str] = {}

    for finding in findings:
        rule_id = finding.get("rule_id", "UNKNOWN")
        resource = finding.get("resource", "")
        rec = {"rule_id": rule_id, "resource": resource}

        blocked, reason = is_blocked(finding)
        if blocked:
            results.append({**rec, "status": "skipped", "reason": reason})
            continue

        remediation = REMEDIATIONS.get(rule_id)
        if not remediation:
            results.append({**rec, "status": "no-remediation", "reason": "rule not in allowlist"})
            continue

        parsed = parse_resource(resource)
        if not parsed or parsed[0] != remediation.resource_type:
            results.append({**rec, "status": "error", "reason": f"expected a {remediation.resource_type} resource"})
            continue
        res_type, res_name = parsed

        tf_file = resolve_tf_file(finding, tf_dir, res_type, res_name)
        if not tf_file:
            results.append({**rec, "status": "error", "reason": "resource block not found under tf-dir"})
            continue
        if path_is_blocked(tf_file):
            results.append({**rec, "status": "skipped", "reason": f"{tf_file} is a protected fixture module"})
            continue

        current = tf_file.read_text()
        modified, changed = remediation.apply(current, res_type, res_name)
        if not changed:
            results.append({**rec, "status": "no-change", "reason": "already remediated or block not matched", "file": str(tf_file)})
            continue

        if not dry_run:
            originals.setdefault(tf_file, current)
            tf_file.write_text(modified)
        results.append({**rec, "status": "dry-run" if dry_run else "applied",
                        "description": remediation.description, "file": str(tf_file)})

    return results, originals


def validate_terraform(tf_dir: Path) -> tuple[bool, str]:
    proc = subprocess.run(["terraform", "validate", "-no-color"], cwd=tf_dir, capture_output=True, text=True)
    return proc.returncode == 0, proc.stdout + proc.stderr


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", required=True, type=Path, help="tfsec JSON output file")
    parser.add_argument("--tf-dir", required=True, type=Path, help="Terraform root directory")
    parser.add_argument("--output", type=Path, help="Report output path")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without writing files")
    parser.add_argument("--skip-validate", action="store_true", help="Skip terraform validate (tests only)")
    args = parser.parse_args(argv)

    if not args.input.exists():
        print(f"ERROR: input file not found: {args.input}", file=sys.stderr)
        return 1

    findings = load_findings(args.input)
    print(f"Loaded {len(findings)} findings from {args.input}")
    results, originals = apply_remediations(findings, args.tf_dir, dry_run=args.dry_run)

    counts: dict[str, int] = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    for status in ("applied", "dry-run", "skipped", "no-change", "no-remediation", "error"):
        print(f"  {status:<15}: {counts.get(status, 0)}")

    if originals and not args.skip_validate:
        ok, out = validate_terraform(args.tf_dir)
        if not ok:
            for path, text in originals.items():
                path.write_text(text)
            print(f"\nERROR: terraform validate failed — all changes reverted:\n{out}", file=sys.stderr)
            return 1
        print("terraform validate: OK")

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dry_run": args.dry_run,
        "input": str(args.input),
        "findings_total": len(findings),
        "results": results,
        "summary": counts,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2))
        print(f"Report written to {args.output}")

    return 1 if counts.get("error") else 0


if __name__ == "__main__":
    sys.exit(main())
