"""Regression tests for existing message, URL and network modules."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import patch

import database
import detection
import network_analysis


PHISHING_MESSAGE = (
    "URGENT: Your account has been limited due to unusual activity. "
    "Verify your password immediately at http://192.168.44.7:8080/login "
    "or your account will be permanently suspended. Dear customer, this is your final notice."
)


class ExistingDetectionTests(unittest.TestCase):
    def test_message_detection_still_flags_phishing(self):
        result = detection.analyze_message(PHISHING_MESSAGE)
        self.assertEqual(result["module"], "message")
        self.assertIn(result["classification"], {"Suspicious", "High Risk"})
        self.assertGreater(result["risk_score"], 30)
        self.assertTrue(result["indicators"])
        self.assertTrue(result["precautions"])

    def test_message_detection_handles_benign_text(self):
        result = detection.analyze_message("Hi, the meeting is at 3pm in room 4.")
        self.assertEqual(result["module"], "message")
        self.assertLess(result["risk_score"], 65)

    def test_structural_url_detection_still_works(self):
        result = detection.analyze_url(
            "http://192.168.44.7:8080/paypal/secure-login?redirect=http://bit.ly/x"
        )
        self.assertEqual(result["module"], "url")
        self.assertIn(result["classification"], {"Suspicious", "High Risk"})
        self.assertGreater(result["risk_score"], 0)
        self.assertIn("host", result["meta"])

    def test_message_scanner_uses_structural_url_checks_only(self):
        # A message containing a link must not trigger a live network call.
        with patch("url_analysis.fetch_url", side_effect=AssertionError("no live calls")):
            result = detection.analyze_message("Please check http://example.com/login now.")
        self.assertEqual(result["module"], "message")

    def test_network_sample_csv_still_analyses(self):
        path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "sample_data", "network_logs.csv"
        )
        with open(path, "rb") as handle:
            content = handle.read()
        result = network_analysis.analyze_csv(content)
        self.assertEqual(result["module"], "network")
        self.assertGreater(result["total_events"], 0)
        self.assertIn(result["classification"], {"Safe", "Suspicious", "High Risk"})

    def test_network_rejects_missing_columns(self):
        with self.assertRaises(ValueError):
            network_analysis.analyze_csv(b"foo,bar\n1,2\n")


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tempdir.name, "test.db")
        self.patch = patch.object(database, "DB_PATH", self.db_path)
        self.patch.start()
        database.init_db()

    def tearDown(self):
        self.patch.stop()
        self.tempdir.cleanup()

    def test_url_findings_and_status_are_persisted(self):
        result = {
            "risk_score": 55,
            "classification": "High Risk",
            "scan_status": "completed",
            "explanation": "Example explanation.",
            "findings": [
                {
                    "category": "similarity",
                    "check": "Typosquatting",
                    "result": "Suspicious",
                    "risk_level": "high",
                    "reason": "Looks similar.",
                    "evidence": "secret-cookie=abc should not be stored",
                    "action": "Avoid the link.",
                }
            ],
        }
        row_id = database.record_analysis("url", "https://faceb00k.com/", result)
        self.assertGreater(row_id, 0)

        recent = database.get_recent(1)
        self.assertEqual(recent[0]["classification"], "High Risk")
        self.assertEqual(recent[0]["scan_status"], "completed")

        import sqlite3

        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT findings_json FROM analyses WHERE id = ?", (row_id,)
        ).fetchone()
        connection.close()
        stored = json.loads(row["findings_json"])
        self.assertEqual(stored[0]["check"], "Typosquatting")
        self.assertNotIn("evidence", stored[0])
        self.assertNotIn("secret-cookie", row["findings_json"])

    def test_stats_count_critical_and_medium_labels(self):
        database.record_analysis(
            "url",
            "https://example.com/",
            {"risk_score": 90, "classification": "Critical Risk", "explanation": "critical"},
        )
        database.record_analysis(
            "url",
            "https://example.org/",
            {"risk_score": 35, "classification": "Medium Risk", "explanation": "medium"},
        )
        stats = database.get_stats()
        self.assertEqual(stats["threats"], 1)
        self.assertEqual(stats["suspicious"], 1)

    def test_legacy_database_is_migrated(self):
        import sqlite3

        legacy_path = os.path.join(self.tempdir.name, "legacy.db")
        connection = sqlite3.connect(legacy_path)
        connection.execute(
            """
            CREATE TABLE analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                module TEXT NOT NULL,
                input_preview TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                summary TEXT NOT NULL,
                anomalous_events INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.commit()
        connection.close()

        with patch.object(database, "DB_PATH", legacy_path):
            database.init_db()
            database.record_analysis(
                "url", "https://example.com/", {"risk_score": 1, "classification": "Low Risk"}
            )
            recent = database.get_recent(1)
        self.assertEqual(recent[0]["scan_status"], "completed")


if __name__ == "__main__":
    unittest.main()
