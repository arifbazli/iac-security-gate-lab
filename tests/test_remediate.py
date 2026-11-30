"""Tests for scripts/autofix/remediate.py."""
import json
import shutil
import subprocess

import pytest

from conftest import ROOT, load_script

rm = load_script("scripts/autofix/remediate.py", "remediate")

BUCKETS = '''resource "aws_s3_bucket" "logs" {
  bucket = "logs" # a } in a comment must not confuse brace matching
}

resource "aws_s3_bucket" "data" {
  bucket = "data-{literal}"
  tags   = { Name = "data" }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}
'''

DB = '''resource "aws_db_instance" "main" {
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  deletion_protection = false
}

resource "aws_db_instance" "other" {
  engine         = "mysql"
  instance_class = "db.t3.micro"
}
'''


def f(rule, resource, sev="MEDIUM", filename=""):
    return {"rule_id": rule, "resource": resource, "severity": sev, "location": {"filename": filename}}


# ── block matching ────────────────────────────────────────────────────────
def test_find_block_handles_braces_in_strings_and_comments():
    start, end = rm.find_block(BUCKETS, "aws_s3_bucket", "data")
    block = BUCKETS[start:end]
    assert block.startswith('resource "aws_s3_bucket" "data"') and block.endswith("}")
    assert 'tags   = { Name = "data" }' in block
    start, end = rm.find_block(BUCKETS, "aws_s3_bucket", "logs")
    assert BUCKETS[start:end].count("\n") == 2


def test_parse_resource():
    assert rm.parse_resource("module.storage.aws_s3_bucket.artifacts") == ("aws_s3_bucket", "artifacts")
    assert rm.parse_resource("aws_instance.app[0]") == ("aws_instance", "app")
    assert rm.parse_resource("x") is None


# ── policy ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("finding,reason", [
    (f("AVD-AWS-0057", "aws_iam_policy.x", "LOW"), "fixture"),
    (f("AVD-AZU-0013", "azurerm_key_vault.x", "LOW"), "fixture"),
    (f("AVD-AWS-0090", "aws_s3_bucket.x", "HIGH"), "severity"),
    (f("AVD-AWS-0090", "aws_s3_bucket.x", "LOW", "/r/terraform/modules/security/main.tf"), "protected"),
    (f("AVD-AWS-0090", "aws_s3_bucket.x", "LOW", "/r/terraform/modules/azure-security/main.tf"), "protected"),
])
def test_blocked(finding, reason):
    blocked, why = rm.is_blocked(finding)
    assert blocked and reason in why


# ── fixes are scoped to the named resource ────────────────────────────────
def test_versioning_only_for_bucket_without_one():
    new, changed = rm.REMEDIATIONS["AVD-AWS-0090"].apply(BUCKETS, "aws_s3_bucket", "logs")
    assert not changed                                     # logs already has a sibling
    new, changed = rm.REMEDIATIONS["AVD-AWS-0090"].apply(BUCKETS, "aws_s3_bucket", "data")
    assert changed
    assert 'resource "aws_s3_bucket_versioning" "data"' in new
    assert "bucket = aws_s3_bucket.data.id" in new
    # idempotent
    _, again = rm.REMEDIATIONS["AVD-AWS-0090"].apply(new, "aws_s3_bucket", "data")
    assert not again


def test_encryption_uses_split_resource_not_deprecated_inline_block():
    new, changed = rm.REMEDIATIONS["AVD-AWS-0088"].apply(BUCKETS, "aws_s3_bucket", "data")
    assert changed
    assert 'resource "aws_s3_bucket_server_side_encryption_configuration" "data"' in new
    s, e = rm.find_block(new, "aws_s3_bucket", "data")
    assert "server_side_encryption_configuration" not in new[s:e]


def test_set_bool_flips_false_and_only_touches_target():
    new, changed = rm.REMEDIATIONS["AVD-AWS-0177"].apply(DB, "aws_db_instance", "main")
    assert changed
    s, e = rm.find_block(new, "aws_db_instance", "main")
    assert "deletion_protection = true" in new[s:e] and "= false" not in new[s:e]
    s, e = rm.find_block(new, "aws_db_instance", "other")
    assert "deletion_protection" not in new[s:e]


def test_set_bool_inserts_when_missing():
    new, changed = rm.REMEDIATIONS["AVD-AWS-0177"].apply(DB, "aws_db_instance", "other")
    s, e = rm.find_block(new, "aws_db_instance", "other")
    assert changed and "deletion_protection = true" in new[s:e]


# ── end to end ────────────────────────────────────────────────────────────
def test_main_end_to_end(tmp_path):
    tf = tmp_path / "tf"
    (tf / "modules" / "storage").mkdir(parents=True)
    (tf / "modules" / "security").mkdir(parents=True)
    (tf / "modules" / "storage" / "main.tf").write_text(BUCKETS)
    sec = 'resource "aws_s3_bucket" "secret" {\n  bucket = "s"\n}\n'
    (tf / "modules" / "security" / "main.tf").write_text(sec)
    findings = {"results": [
        f("AVD-AWS-0090", "module.storage.aws_s3_bucket.data"),
        f("AVD-AWS-0090", "module.security.aws_s3_bucket.secret"),  # protected path via search
        f("AVD-AWS-0057", "module.security.aws_iam_policy.fixtures_admin", "HIGH"),
        f("AVD-AWS-9999", "module.storage.aws_s3_bucket.data"),
    ]}
    inp = tmp_path / "in.json"
    inp.write_text(json.dumps(findings))
    out = tmp_path / "report.json"
    rc = rm.main(["--input", str(inp), "--tf-dir", str(tf), "--output", str(out), "--skip-validate"])
    report = json.loads(out.read_text())
    assert rc == 0
    assert [r["status"] for r in report["results"]] == ["applied", "skipped", "skipped", "no-remediation"]
    assert (tf / "modules" / "security" / "main.tf").read_text() == sec


@pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform not installed")
def test_fixes_produce_valid_terraform(tmp_path):
    (tmp_path / "main.tf").write_text(BUCKETS + "\n" + DB)
    content = (tmp_path / "main.tf").read_text()
    for rule, t, n in [("AVD-AWS-0088", "aws_s3_bucket", "data"), ("AVD-AWS-0090", "aws_s3_bucket", "data"),
                       ("AVD-AWS-0177", "aws_db_instance", "main"), ("AVD-AWS-0177", "aws_db_instance", "other")]:
        content, _ = rm.REMEDIATIONS[rule].apply(content, t, n)
    (tmp_path / "main.tf").write_text(content)
    shutil.copy(ROOT / "terraform" / ".terraform.lock.hcl", tmp_path)
    (tmp_path / "providers.tf").write_text(
        'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws", version = "~> 5.0" }\n  }\n}\n')
    subprocess.run(["terraform", "init", "-backend=false", "-input=false"], cwd=tmp_path, check=True, capture_output=True)
    res = subprocess.run(["terraform", "validate", "-no-color"], cwd=tmp_path, capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr
