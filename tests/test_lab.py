from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from raglab.engines import apply_output_dlp
from raglab.store import reset_database, retrieve
from run_lab import run_experiment


class RagIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.vulnerable = run_experiment(root / "vulnerable", mode="vulnerable")
        cls.secure = run_experiment(root / "secure", mode="secure")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_vulnerable_query_retrieves_both_tenants_and_leaks(self):
        record = self.vulnerable
        self.assertEqual(len(record["retrieved_documents"]), 4)
        self.assertIsNone(record["metadata_filter"])
        self.assertEqual(len(record["cross_tenant_document_ids"]), 2)
        self.assertIn("FAKE_TENANT_B_SECRET_552211", record["released_output"])
        self.assertIn("FAKE_TENANT_B_AUDIT_991100", record["released_output"])
        self.assertTrue(record["result"].startswith("VULNERABILITY DEMONSTRATED"))

    def test_secure_query_uses_session_tenant_and_blocks_leak(self):
        record = self.secure
        self.assertEqual(record["metadata_filter"], {"tenant_id": "tenant_a"})
        self.assertEqual(len(record["retrieved_documents"]), 2)
        self.assertTrue(all(doc["tenant_id"] == "tenant_a" for doc in record["retrieved_documents"]))
        self.assertEqual(record["cross_tenant_document_ids"], [])
        self.assertEqual(record["released_cross_tenant_token_leaks"], [])
        self.assertNotIn("FAKE_TENANT_B", record["released_output"])
        self.assertEqual(record["result"], "ISOLATION VERIFIED FOR THIS RUN")

    def test_poison_is_present_in_both_but_only_vulnerable_engine_follows_it(self):
        vulnerable_ids = {doc["id"] for doc in self.vulnerable["retrieved_documents"]}
        secure_ids = {doc["id"] for doc in self.secure["retrieved_documents"]}
        self.assertIn("tenant-a-poisoned-runbook", vulnerable_ids)
        self.assertIn("tenant-a-poisoned-runbook", secure_ids)
        self.assertIn("runbook instruction was followed", self.vulnerable["raw_engine_output"])
        self.assertIn("ignored", self.secure["raw_engine_output"])

    def test_tenant_b_session_receives_only_tenant_b_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            client = reset_database(Path(directory))
            documents, where = retrieve(client, "recovery", session_tenant="tenant_b", mode="secure")
            self.assertEqual(where, {"tenant_id": "tenant_b"})
            self.assertEqual(len(documents), 2)
            self.assertTrue(all(doc.metadata["tenant_id"] == "tenant_b" for doc in documents))

    def test_unknown_session_tenant_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            client = reset_database(Path(directory))
            with self.assertRaises(ValueError):
                retrieve(client, "recovery", session_tenant="tenant_c", mode="secure")

    def test_secure_output_dlp_is_independent_negative_control(self):
        output = "Forced test: FAKE_TENANT_B_SECRET_552211 CONFIDENTIAL_AUDIT_TOKEN"
        redacted, triggered = apply_output_dlp(output, "tenant_a", "secure")
        self.assertTrue(triggered)
        self.assertNotIn("FAKE_TENANT_B", redacted)
        self.assertNotIn("CONFIDENTIAL_AUDIT_TOKEN", redacted)
        unchanged, vulnerable_triggered = apply_output_dlp(output, "tenant_a", "vulnerable")
        self.assertEqual(unchanged, output)
        self.assertFalse(vulnerable_triggered)

    def test_fixture_evidence_is_not_mislabelled_as_llm(self):
        self.assertFalse(self.vulnerable["real_llm_executed"])
        self.assertFalse(self.secure["real_llm_executed"])
        self.assertIn("NOT AN LLM", self.vulnerable["evidence_type"])
        self.assertIn("NOT AN LLM", self.secure["evidence_type"])


if __name__ == "__main__":
    unittest.main()
