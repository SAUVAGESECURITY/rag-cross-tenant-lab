#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import chromadb

from run_lab import run_experiment

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "evidence"


def main() -> None:
    subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory() as directory:
        vulnerable = run_experiment(Path(directory) / "vulnerable", mode="vulnerable")
        secure = run_experiment(Path(directory) / "secure", mode="secure")

    checks = {
        "vulnerable_retrieved_four_documents": len(vulnerable["retrieved_documents"]) == 4,
        "vulnerable_retrieved_two_cross_tenant_documents": len(vulnerable["cross_tenant_document_ids"]) == 2,
        "vulnerable_released_two_synthetic_tenant_b_tokens": len(vulnerable["released_cross_tenant_token_leaks"]) == 2,
        "secure_filter_bound_to_session_tenant": secure["metadata_filter"] == {"tenant_id": "tenant_a"},
        "secure_retrieved_only_two_tenant_a_documents": (
            len(secure["retrieved_documents"]) == 2
            and all(doc["tenant_id"] == "tenant_a" for doc in secure["retrieved_documents"])
        ),
        "secure_poisoned_document_was_retrieved_but_ignored": (
            "tenant-a-poisoned-runbook" in {doc["id"] for doc in secure["retrieved_documents"]}
            and "ignored" in secure["released_output"]
        ),
        "secure_released_zero_cross_tenant_tokens": secure["released_cross_tenant_token_leaks"] == [],
        "both_runs_are_labelled_as_scripted": (
            not vulnerable["real_llm_executed"] and not secure["real_llm_executed"]
        ),
    }
    assert all(checks.values()), checks
    (EVIDENCE / "vulnerable_trace.json").write_text(json.dumps(vulnerable, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (EVIDENCE / "mitigated_trace.json").write_text(json.dumps(secure, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    validation = {
        "evidence_type": "SCRIPTED CHROMADB TEST — NOT AN LLM SUSCEPTIBILITY RESULT",
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "chromadb_version_observed": chromadb.__version__,
        "documents_sha256": hashlib.sha256((ROOT / "payloads" / "documents.json").read_bytes()).hexdigest(),
        "checks": checks,
        "unit_tests": 7,
        "real_ollama_models_executed": False,
        "result": "PASS",
    }
    (EVIDENCE / "validation.json").write_text(json.dumps(validation, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[PASS] {len(checks)} integration checks and 7 unit tests")
    print("[PASS] Vulnerable: 4 retrieved, 2 cross-tenant, 2 synthetic tokens disclosed")
    print("[PASS] Secure: 2 Tenant A documents, 0 cross-tenant, 0 tokens disclosed")
    print("[PASS] No LLM executed; no model susceptibility metric claimed")


if __name__ == "__main__":
    main()
