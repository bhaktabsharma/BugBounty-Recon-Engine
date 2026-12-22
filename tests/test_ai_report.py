import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ai_report


class AIReportTests(unittest.TestCase):
    class FakeResponse:
        def __init__(self, body):
            self.body = body

        def read(self):
            return self.body

    def test_provider_request_formats_keep_key_in_header(self):
        openrouter_reply = {"choices": [{"message": {"content": "{}"}}]}
        with mock.patch.object(ai_report.urllib.request, "urlopen", return_value=self.FakeResponse(json.dumps(openrouter_reply).encode())) as urlopen:
            self.assertEqual("{}", ai_report.request_openrouter("private-key", "mock/model", "{}"))
            request = urlopen.call_args.args[0]
            self.assertEqual("Bearer private-key", request.get_header("Authorization"))
            self.assertNotIn(b"private-key", request.data)

        gemini_reply = {"candidates": [{"content": {"parts": [{"text": "{}"}]}}]}
        with mock.patch.object(ai_report.urllib.request, "urlopen", return_value=self.FakeResponse(json.dumps(gemini_reply).encode())) as urlopen:
            self.assertEqual("{}", ai_report.request_gemini("private-key", "mock-model", "{}"))
            request = urlopen.call_args.args[0]
            self.assertEqual("private-key", request.get_header("X-goog-api-key"))
            self.assertNotIn(b"private-key", request.data)

    def test_url_query_and_credentials_are_redacted(self):
        value = ai_report.safe_url("https://name:password@example.com/path?token=abc123&view=home")
        self.assertNotIn("password", value)
        self.assertNotIn("abc123", value)
        self.assertIn("token=%5BREDACTED%5D", value)

    def test_report_is_domain_separated_evidence_linked_and_cached(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "subdomains").mkdir()
            (root / "live").mkdir()
            (root / "urls").mkdir()
            (root / "subdomains" / "domains.txt").write_text("example.com\nother.example\n", encoding="utf-8")
            (root / "subdomains" / "all.txt").write_text("app.example.com\napi.other.example\n", encoding="utf-8")
            (root / "live" / "urls.txt").write_text("https://app.example.com/?session=do-not-send\nhttps://api.other.example/\n", encoding="utf-8")
            (root / "urls" / "all.txt").write_text("https://app.example.com/search?q=private-value\n", encoding="utf-8")

            domains, known_refs = ai_report.collect(root, "targets")
            self.assertEqual(["example.com", "other.example"], [item["domain"] for item in domains])
            all_evidence = json.dumps(domains)
            self.assertNotIn("private-value", all_evidence)
            self.assertNotIn("do-not-send", all_evidence)

            response = {
                "domains": [
                    {
                        "domain": domain["domain"],
                        "executive_summary": "Review this evidence manually.",
                        "observations": [
                            {
                                "title": "Candidate for manual review",
                                "category": "exposure",
                                "priority": "P2",
                                "confidence": "low",
                                "evidence_refs": [next(iter(known_refs[domain["domain"]]))],
                                "reasoning": "Evidence suggests follow-up.",
                                "manual_validation": "Verify using an authorized test account.",
                            }
                        ],
                        "manual_test_plan": ["Check the behavior manually."],
                        "coverage_gaps": ["No authenticated browser review."],
                    }
                    for domain in domains
                ],
                "global_notes": [],
            }
            api = mock.Mock(return_value=json.dumps(response))
            with mock.patch.object(ai_report, "request_openrouter", api), mock.patch.dict(
                os.environ, {"OPENROUTER_API_KEY": "mock-key"}, clear=False
            ), mock.patch.object(sys, "argv", ["ai_report.py", "--recon-dir", str(root), "--target", "targets", "--provider", "openrouter", "--model", "mock/model"]):
                self.assertEqual(0, ai_report.main())
                self.assertTrue((root / "ai" / "domains" / "example.com.json").is_file())
                self.assertTrue((root / "ai" / "domains" / "other.example.md").is_file())
                self.assertEqual(0, ai_report.main())
            api.assert_called_once()


if __name__ == "__main__":
    unittest.main()
