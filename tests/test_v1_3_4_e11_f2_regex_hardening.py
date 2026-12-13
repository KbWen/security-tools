import time
import pytest

from ghostcheck.checks.ci_auditor import CIAuditor
from ghostcheck.checks.iac_scanner import IaCScanner
from ghostcheck.checks.firebase_rules_auditor import FirebaseRulesAuditor
from ghostcheck.checks.docker import DockerRiskChecker


# =============================================================================
# AC-2.1: CIAuditor linear YAML block scanning
# =============================================================================

def test_ci_auditor_permissions_write_all_variants():
    auditor = CIAuditor()

    inline = "name: CI\non: push\npermissions: write-all\n"
    f1 = auditor.scan_file(".github/workflows/ci.yml", inline)
    assert [f["name"] for f in f1] == ["gha_write_all_permission"]
    assert f1[0]["line"] == 3
    assert set(f1[0].keys()) == {"file", "line", "name", "severity", "suggestion", "context"}

    quoted = 'name: CI\non: push\npermissions: "write-all"\n'
    f2 = auditor.scan_file(".github/workflows/ci.yml", quoted)
    assert [f["name"] for f in f2] == ["gha_write_all_permission"]

    block = "name: CI\non: push\npermissions:\n  write-all\njobs: {}\n"
    f3 = auditor.scan_file(".github/workflows/ci.yml", block)
    assert [f["name"] for f in f3] == ["gha_write_all_permission"]
    assert f3[0]["line"] == 4


def test_ci_auditor_permissions_no_cross_block_or_comment_false_positives():
    auditor = CIAuditor()
    content = """name: Safe CI
on:
  push:
    branches: [main]
permissions:
  # write-all is forbidden here
  contents: read
  issues: read
env:
  NOTE: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: |
          echo "write-all"
          echo "on: pull_request_target"
"""
    findings = auditor.scan_file(".github/workflows/safe.yml", content)
    assert findings == []


def test_ci_auditor_pull_request_target_variants_and_boundaries():
    auditor = CIAuditor()

    inline = "name: CI\non: pull_request_target\n"
    assert [f["name"] for f in auditor.scan_file(".github/workflows/a.yml", inline)] == [
        "gha_pull_request_target_risk"
    ]

    flow = "name: CI\non: [push, pull_request_target]\n"
    assert [f["name"] for f in auditor.scan_file(".github/workflows/b.yml", flow)] == [
        "gha_pull_request_target_risk"
    ]

    multiline_flow = "name: CI\non: [\n  push,\n  pull_request_target\n]\n"
    f_mf = auditor.scan_file(".github/workflows/c.yml", multiline_flow)
    assert [f["name"] for f in f_mf] == ["gha_pull_request_target_risk"]
    assert f_mf[0]["line"] == 4

    block_map = "name: CI\non:\n  push:\n    branches: [main]\n  pull_request_target:\n    types: [opened]\n"
    f_bm = auditor.scan_file(".github/workflows/d.yml", block_map)
    assert [f["name"] for f in f_bm] == ["gha_pull_request_target_risk"]
    assert f_bm[0]["line"] == 5

    zero_indent_seq = "name: CI\non:\n- push\n- pull_request_target\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
    f_zi = auditor.scan_file(".github/workflows/e.yml", zero_indent_seq)
    assert [f["name"] for f in f_zi] == ["gha_pull_request_target_risk"]
    assert f_zi[0]["line"] == 4

    safe = """name: Safe
on:
  # pull_request_target:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "pull_request_target"
"""
    assert auditor.scan_file(".github/workflows/safe.yml", safe) == []


def test_ci_auditor_large_input_linear_performance():
    auditor = CIAuditor()
    padding = "\n".join("      - name: step\n        run: echo ok" for _ in range(10000))
    content = (
        "name: Large\n"
        "on:\n"
        "  push:\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"{padding}\n"
    )
    t0 = time.perf_counter()
    findings = auditor.scan_file(".github/workflows/large.yml", content)
    elapsed = time.perf_counter() - t0
    assert findings == []
    assert elapsed < 1.0


# =============================================================================
# AC-2.2: IaCScanner multi-document YAML & Terraform S3 safety
# =============================================================================

def test_iac_scanner_multi_doc_yaml_no_cross_document_secret_leak():
    scanner = IaCScanner()
    content = """apiVersion: v1
kind: Secret
metadata:
  name: empty-secret
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-config
stringData:
  app_mode: "production"
  db_host: "localhost"
"""
    findings = scanner.scan_file("k8s/manifests.yaml", content)
    assert not any(f["name"] == "hardcoded_secret_in_yaml" for f in findings)


def test_iac_scanner_secret_string_data_accurate_lines_and_ignores_comments_or_empty():
    scanner = IaCScanner()
    content = """apiVersion: v1
kind: ConfigMap
metadata:
  name: cm
---
apiVersion: v1
kind: Secret
metadata:
  name: db-secret
stringData:
  # password: "commented_out"
  empty_double: ""
  empty_single: ''
  db_password: "super-secret-value"
  api_token: plain_token_value
metadata_after:
  unrelated: "should_not_trigger"
"""
    findings = scanner.scan_file("k8s/secret.yml", content)
    sec_findings = [f for f in findings if f["name"] == "hardcoded_secret_in_yaml"]
    assert len(sec_findings) == 2
    assert [f["line"] for f in sec_findings] == [14, 15]
    assert all(f["severity"] == "HIGH" for f in sec_findings)
    assert all(
        set(f.keys()) == {"file", "line", "name", "severity", "suggestion", "context"}
        for f in sec_findings
    )


def test_iac_scanner_string_data_before_kind_secret():
    scanner = IaCScanner()
    content = """apiVersion: v1
stringData:
  api_key: "secret123"
kind: Secret
"""
    findings = scanner.scan_file("secret.yaml", content)
    sec_findings = [f for f in findings if f["name"] == "hardcoded_secret_in_yaml"]
    assert len(sec_findings) == 1
    assert sec_findings[0]["line"] == 3


def test_iac_scanner_terraform_unencrypted_s3_bucket():
    scanner = IaCScanner()
    unencrypted_tf = '''
resource "aws_s3_bucket" "bad" {
  bucket = "my-bad-bucket"
}
'''
    encrypted_tf = '''
resource "aws_s3_bucket" "good" {
  bucket = "my-good-bucket"
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}
'''
    f_bad = scanner.scan_file("main.tf", unencrypted_tf)
    assert any(f["name"] == "unencrypted_s3_bucket" for f in f_bad)
    f_good = scanner.scan_file("main.tf", encrypted_tf)
    assert not any(f["name"] == "unencrypted_s3_bucket" for f in f_good)


def test_iac_scanner_large_yaml_linear_performance():
    scanner = IaCScanner()
    doc1 = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n"
    big_cm = "apiVersion: v1\nkind: ConfigMap\ndata:\n" + "\n".join(
        f"  key_{i}: value_{i}" for i in range(10000)
    )
    content = f"{doc1}---\n{big_cm}\n"
    t0 = time.perf_counter()
    findings = scanner.scan_file("large.yaml", content)
    elapsed = time.perf_counter() - t0
    assert findings == []
    assert elapsed < 1.0


# =============================================================================
# AC-2.3: FirebaseRulesAuditor statement-scoped checks & O(N) safety
# =============================================================================

def test_firebase_safe_rule_with_deleted_at_null_not_flagged():
    auditor = FirebaseRulesAuditor()
    rules = """
    service cloud.firestore {
      match /databases/{database}/documents {
        match /items/{itemId} {
          allow read: if request.auth != null && resource.data.deletedAt == null;
          allow write: if request.auth != null && request.resource.data.archivedAt == null;
        }
      }
    }
    """
    findings = auditor.scan_file("firestore.rules", rules)
    assert findings == []


def test_firebase_missing_auth_check_never_crosses_statements():
    auditor = FirebaseRulesAuditor()
    rules = """
    service cloud.firestore {
      match /databases/{database}/documents {
        match /users/{userId} {
          allow read: if request.auth != null;
        }
        function isAnon() {
          return request.auth == null;
        }
      }
    }
    """
    findings = auditor.scan_file("firestore.rules", rules)
    assert findings == []


def test_firebase_missing_auth_check_detects_explicit_null_auth():
    auditor = FirebaseRulesAuditor()
    rules = """
    service cloud.firestore {
      match /databases/{database}/documents {
        match /public/{docId} {
          allow read: if request.auth == null;
          allow create, update: if auth == null || request.auth.uid == docId;
          // allow delete: if request.auth == null;
        }
      }
    }
    """
    findings = auditor.scan_file("firestore.rules", rules)
    missing = [f for f in findings if f["name"] == "firebase_missing_auth_check"]
    assert len(missing) == 2
    assert [f["line"] for f in missing] == [5, 6]


def test_firebase_rtdb_and_allow_all_still_accurate():
    auditor = FirebaseRulesAuditor()
    rtdb = '{"rules": {".read": true, ".write": "true"}}'
    f_rtdb = auditor.scan_file("database.rules.json", rtdb)
    assert [f["name"] for f in f_rtdb] == ["rtdb_allow_all", "rtdb_allow_all"]

    fs = "service cloud.firestore { match /{doc=**} { allow read, write: if 1 == 1; } }"
    f_fs = auditor.scan_file("firestore.rules", fs)
    assert {f["name"] for f in f_fs} == {"firebase_allow_all_read", "firebase_allow_all_write"}


def test_firebase_adversarial_long_unterminated_allow_linear_time():
    auditor = FirebaseRulesAuditor()
    for adversarial in ("allow read " * 20000, ("allow read " * 20000) + ": if false;"):
        t0 = time.perf_counter()
        findings = auditor.scan_file("firestore.rules", adversarial)
        elapsed = time.perf_counter() - t0
        assert findings == []
        assert elapsed < 1.0


# =============================================================================
# AC-2.4: DockerRiskChecker logical-line ENV parsing
# =============================================================================

def test_docker_env_after_run_not_skipped():
    checker = DockerRiskChecker()
    dockerfile = """FROM python:3.12-slim
ENV APP_NAME=demo
RUN echo ok
ENV DB_PASSWORD=supersecret
USER appuser
"""
    findings = checker.check_dockerfile(dockerfile, "Dockerfile")
    secrets = [f for f in findings if f["rule_name"] == "Hardcoded Secret"]
    assert len(secrets) == 1
    assert secrets[0]["line"] == 4


def test_docker_multiline_env_secret_detected():
    checker = DockerRiskChecker()
    dockerfile = """FROM node:20-alpine
ENV FOO=bar \\
  # intermediate comment
  API_SECRET=123
USER node
"""
    findings = checker.check_dockerfile(dockerfile, "Dockerfile")
    secrets = [f for f in findings if f["rule_name"] == "Hardcoded Secret"]
    assert len(secrets) == 1
    assert secrets[0]["line"] == 2


def test_docker_env_ignores_comments_and_non_secret_instructions():
    checker = DockerRiskChecker()
    dockerfile = """FROM alpine:3.19
# ENV DB_PASSWORD=commented
ENV APP_HOME=/app
ENV NOTE="do not set PASSWORD=1"
RUN echo "SECRET_KEY=in_run_not_env"
USER appuser
"""
    findings = checker.check_dockerfile(dockerfile, "Dockerfile")
    assert not any(f["rule_name"] == "Hardcoded Secret" for f in findings)


def test_docker_large_dockerfile_linear_performance():
    checker = DockerRiskChecker()
    env_lines = "\n".join(f"ENV VAR_{i}=val_{i}" for i in range(10000))
    dockerfile = f"FROM python:3.12-slim\n{env_lines}\nUSER appuser\n"
    t0 = time.perf_counter()
    findings = checker.check_dockerfile(dockerfile, "Dockerfile")
    elapsed = time.perf_counter() - t0
    assert findings == []
    assert elapsed < 1.0
