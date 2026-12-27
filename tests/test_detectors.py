import unittest

from detectors import analyze_observed_response, normalize_findings, risk_score


class DetectorTests(unittest.TestCase):
    def test_missing_headers_are_reported(self):
        findings = analyze_observed_response(
            "https://example.test/", "HTTP/1.1 200 OK\nContent-Type: text/html\n", ""
        )
        self.assertTrue(any("Content-Security-Policy" in f["name"] for f in findings))

    def test_cookie_flags_are_reviewed(self):
        findings = analyze_observed_response(
            "https://example.test/", "HTTP/1.1 200 OK\nSet-Cookie: session=abc; Path=/\n", ""
        )
        cookie = next(f for f in findings if f["category"] == "Cookie security")
        self.assertIn("secure", cookie["evidence"])
        self.assertIn("httponly", cookie["evidence"])

    def test_post_form_without_recognized_token_is_low_confidence(self):
        body = '<html><form method="post"><input name="email"></form></html>'
        findings = analyze_observed_response(
            "https://example.test/login", "HTTP/1.1 200 OK\nContent-Type: text/html\n", body
        )
        csrf = next(f for f in findings if f["category"] == "CSRF review")
        self.assertEqual(csrf["confidence"], "Low")
        self.assertFalse(csrf["verified"])

    def test_deduplication_and_score(self):
        a = {"name": "A", "url": "https://example.test/", "risk": "Low", "confidence": "Low", "fingerprint": "same"}
        b = {"name": "A", "url": "https://example.test/", "risk": "Medium", "confidence": "High", "fingerprint": "same"}
        result = normalize_findings([a, b])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["risk"], "Medium")
        self.assertEqual(risk_score(result), 12)


if __name__ == "__main__":
    unittest.main()
