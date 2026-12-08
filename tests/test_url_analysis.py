"""Tests for the SSRF-safe URL analysis module."""

from __future__ import annotations

import os
import socket
import ssl
import unittest
from unittest.mock import patch
from urllib.error import URLError

import url_analysis as ua


PUBLIC_DNS = {
    "status": "resolved",
    "a": ["93.184.216.34"],
    "aaaa": ["2606:2800:220:1:248:1893:25c8:1946"],
    "chosen": "93.184.216.34",
    "family": socket.AF_INET,
}


def _fake_response(status=200, headers=None, body=b"", cert=None, tls_version=None):
    return {
        "http_status": status,
        "reason": "OK" if status == 200 else "Error",
        "headers": headers or {},
        "header_pairs": [],
        "body": body,
        "body_truncated": False,
        "certificate": cert,
        "tls_version": tls_version,
        "cipher": "TLS_AES_128_GCM_SHA256",
        "elapsed_ms": 12.0,
    }


def _fake_fetch(status="ok", http_status=200, headers=None, body=b"", **extra):
    data = {
        "status": status,
        "http_status": http_status,
        "reason": "OK" if http_status == 200 else "Error",
        "headers": headers or {},
        "header_pairs": [],
        "body": body,
        "body_truncated": False,
        "certificate": None,
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_128_GCM_SHA256",
        "dns": PUBLIC_DNS,
        "error": None,
        "final_url": "https://example.com/",
        "redirects": [],
        "elapsed_ms": 20.0,
    }
    data.update(extra)
    return data


class NormalizeUrlTests(unittest.TestCase):
    def test_adds_scheme_and_normalises_host(self):
        info = ua.normalize_url("Example.COM")
        self.assertEqual(info["scheme"], "http")
        self.assertEqual(info["host"], "example.com")
        self.assertEqual(info["url"], "http://example.com/")
        self.assertFalse(info["scheme_supplied"])

    def test_removes_default_port_and_fragment(self):
        info = ua.normalize_url("https://Example.com:443/a?b=1#frag")
        self.assertEqual(info["port"], 443)
        self.assertEqual(info["url"], "https://example.com/a?b=1")

    def test_keeps_non_default_port(self):
        info = ua.normalize_url("http://example.com:8080/x")
        self.assertEqual(info["port"], 8080)
        self.assertEqual(info["url"], "http://example.com:8080/x")

    def test_idna_host(self):
        info = ua.normalize_url("https://bücher.de/")
        self.assertEqual(info["host"], "xn--bcher-kva.de")

    def test_ipv6_is_bracketed(self):
        info = ua.normalize_url("http://[2606:4700::1111]/")
        self.assertEqual(info["host"], "2606:4700::1111")
        self.assertEqual(info["url"], "http://[2606:4700::1111]/")

    def test_rejects_malformed_and_unsupported_urls(self):
        bad = [
            "",
            "ftp://example.com/file",
            "javascript:alert(1)",
            "http://",
            "http://exa mple.com",
            "http://-bad.com",
            "http://example..com",
            "http://example.com:99999",
            "http://exa_mple.com",
        ]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                ua.normalize_url(value)


class PublicAddressTests(unittest.TestCase):
    def test_blocks_private_and_internal_ranges(self):
        blocked = [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ]
        for value in blocked:
            with self.subTest(value=value):
                self.assertFalse(ua.is_public_ip(value))

    def test_allows_public_addresses(self):
        self.assertTrue(ua.is_public_ip("8.8.8.8"))
        self.assertTrue(ua.is_public_ip("93.184.216.34"))
        self.assertTrue(ua.is_public_ip("2606:4700:4700::1111"))


class ResolveAndBlockTests(unittest.TestCase):
    def test_private_dns_answer_is_blocked(self):
        with patch.object(
            ua.socket,
            "getaddrinfo",
            return_value=[(socket.AF_INET, None, None, None, ("10.0.0.5", 80))],
        ):
            with self.assertRaises(ua.BlockedDestination):
                ua.resolve_host("internal.example", 80)

    def test_mixed_public_and_private_answers_are_blocked(self):
        with patch.object(
            ua.socket,
            "getaddrinfo",
            return_value=[
                (socket.AF_INET, None, None, None, ("93.184.216.34", 80)),
                (socket.AF_INET, None, None, None, ("127.0.0.1", 80)),
            ],
        ):
            with self.assertRaises(ua.BlockedDestination):
                ua.resolve_host("mixed.example", 80)

    def test_dns_failure_is_reported(self):
        with patch.object(
            ua.socket,
            "getaddrinfo",
            side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
        ):
            with self.assertRaises(ua.DnsFailure):
                ua.resolve_host("does-not-exist.example", 80)

    def test_loopback_fetch_is_blocked_without_connecting(self):
        info = ua.normalize_url("http://127.0.0.1/")
        with patch.object(ua, "_request_once", side_effect=AssertionError("must not connect")):
            result = ua.fetch_url(info)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["dns"]["status"], "blocked")

    def test_localhost_url_is_blocked_without_connecting(self):
        info = ua.normalize_url("http://localhost:5000/")
        with patch.object(ua, "_request_once", side_effect=AssertionError("must not connect")):
            result = ua.fetch_url(info)
        self.assertEqual(result["status"], "blocked")


class RedirectTests(unittest.TestCase):
    def test_redirect_to_internal_address_is_not_followed(self):
        info = ua.normalize_url("http://start.example.com/")

        def fake_resolve(host, port, is_ip=False):
            if host == "start.example.com":
                return PUBLIC_DNS
            if not ua.is_public_ip(host):
                raise ua.BlockedDestination("internal")
            return PUBLIC_DNS

        calls = []

        def fake_request(target, path, method="GET"):
            calls.append((target["host"], path))
            return _fake_response(
                status=302,
                headers={"location": ["http://127.0.0.1/admin"]},
            )

        with patch.object(ua, "resolve_host", side_effect=fake_resolve), patch.object(
            ua, "_request_once", side_effect=fake_request
        ):
            result = ua.fetch_url(info)

        self.assertEqual(result["status"], "blocked")
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(result["redirects"]), 1)
        self.assertIn("127.0.0.1", result["redirects"][0]["to"])

    def test_safe_redirect_is_followed_with_validation(self):
        info = ua.normalize_url("http://start.example.com/")

        def fake_resolve(host, port, is_ip=False):
            return PUBLIC_DNS

        calls = []

        def fake_request(target, path, method="GET"):
            calls.append((target["scheme"], target["host"], path))
            if len(calls) == 1:
                return _fake_response(
                    status=301,
                    headers={"location": ["https://end.example.com/final"]},
                )
            return _fake_response(status=200, headers={}, body=b"<html><title>Done</title></html>")

        with patch.object(ua, "resolve_host", side_effect=fake_resolve), patch.object(
            ua, "_request_once", side_effect=fake_request
        ):
            result = ua.fetch_url(info)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["final_url"], "https://end.example.com/final")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1], "end.example.com")


class SimilarityTests(unittest.TestCase):
    def _analyse(self, url):
        section, findings = ua._similarity_analysis(ua.normalize_url(url))
        return section, findings

    def test_official_domain_is_recognised(self):
        section, findings = self._analyse("https://www.facebook.com/login")
        self.assertTrue(section["is_official"])
        self.assertFalse(any(f["risk_level"] in {"high", "critical"} for f in findings))

    def test_duplicated_character_typosquat(self):
        section, findings = self._analyse("http://faceboook.com/")
        kinds = [candidate["kind"] for candidate in section["candidates"]]
        self.assertIn("typosquat", kinds)
        self.assertTrue(any(f["risk_level"] == "high" for f in findings))
        self.assertTrue(any("additional" in f["reason"] for f in findings))

    def test_leetspeak_typosquat(self):
        section, findings = self._analyse("http://faceb00k.com/")
        kinds = [candidate["kind"] for candidate in section["candidates"]]
        self.assertIn("leetspeak", kinds)
        self.assertTrue(any(f["risk_level"] == "high" for f in findings))

    def test_brand_in_unrelated_subdomain(self):
        section, findings = self._analyse("http://facebook.example.com/")
        kinds = [candidate["kind"] for candidate in section["candidates"]]
        self.assertIn("brand_in_subdomain", kinds)
        self.assertTrue(any(f["risk_level"] == "high" for f in findings))

    def test_brand_inside_registrable_domain(self):
        section, findings = self._analyse("http://paypal-secure-login.com/")
        kinds = [candidate["kind"] for candidate in section["candidates"]]
        self.assertIn("brand_in_domain", kinds)
        self.assertTrue(any(f["risk_level"] == "high" for f in findings))

    def test_ordinary_domain_is_not_flagged_as_typosquat(self):
        section, findings = self._analyse("https://example.com/")
        self.assertFalse(section["is_official"])
        self.assertEqual(section["candidates"], [])
        self.assertFalse(any(f["risk_level"] in {"high", "critical"} for f in findings))


class AnalysisIntegrationTests(unittest.TestCase):
    def test_offline_analysis_reports_limited_scan(self):
        with patch.dict(os.environ, {"SENTINEL_DISABLE_LIVE_SCAN": "1"}):
            result = ua.analyze_url("http://faceb00k.com/login")
        self.assertEqual(result["classification"], "High Risk")
        self.assertEqual(result["scan_status"], "limited")
        self.assertFalse(result["meta"]["live_inspection"])
        self.assertTrue(result["sections"]["dns"]["status"] == "not_checked")

    def test_blocked_private_ip_is_not_called_malicious(self):
        with patch.dict(os.environ, {"SENTINEL_DISABLE_LIVE_SCAN": "0"}):
            result = ua.analyze_url(
                "http://127.0.0.1/admin", perform_live=True, check_reputation_flag=False
            )
        self.assertEqual(result["sections"]["dns"]["status"], "blocked")
        self.assertEqual(result["classification"], "Unknown")
        self.assertEqual(result["scan_status"], "blocked")

    def test_404_is_reachable_and_not_malicious(self):
        with patch.object(
            ua,
            "fetch_url",
            return_value=_fake_fetch(
                status="http_error", http_status=404, final_url="https://example.com/missing"
            ),
        ):
            result = ua.analyze_url(
                "https://example.com/missing",
                perform_live=True,
                check_reputation_flag=False,
            )
        self.assertEqual(result["sections"]["reachability"]["status"], "http_error")
        self.assertEqual(result["sections"]["reachability"]["http_status"], 404)
        self.assertNotIn(result["classification"], {"High Risk", "Critical Risk"})
        self.assertTrue(
            any("404" in f["result"] for f in result["findings"])
        )

    def test_unreachable_site_is_unknown_not_malicious(self):
        with patch.object(
            ua,
            "fetch_url",
            return_value={
                "status": "timeout",
                "http_status": None,
                "headers": {},
                "body": b"",
                "dns": PUBLIC_DNS,
                "error": "The connection timed out.",
                "final_url": None,
                "redirects": [],
                "elapsed_ms": 5000.0,
            },
        ):
            result = ua.analyze_url(
                "https://example.com/",
                perform_live=True,
                check_reputation_flag=False,
            )
        self.assertEqual(result["classification"], "Unknown")
        self.assertEqual(result["sections"]["reachability"]["status"], "timeout")
        self.assertNotIn(result["classification"], {"High Risk", "Critical Risk"})

    def test_dns_failure_is_unknown_not_malicious(self):
        with patch.object(
            ua,
            "fetch_url",
            return_value={
                "status": "dns_failure",
                "http_status": None,
                "headers": {},
                "body": b"",
                "dns": {"status": "failed", "a": [], "aaaa": [], "error": "DNS lookup failed"},
                "error": "DNS lookup failed",
                "final_url": None,
                "redirects": [],
                "elapsed_ms": 3.0,
            },
        ):
            result = ua.analyze_url(
                "https://does-not-exist.com/",
                perform_live=True,
                check_reputation_flag=False,
            )
        self.assertEqual(result["classification"], "Unknown")
        self.assertEqual(result["sections"]["dns"]["status"], "failed")

    def test_invalid_certificate_is_high_risk(self):
        with patch.object(
            ua,
            "fetch_url",
            return_value={
                "status": "tls_error",
                "http_status": None,
                "headers": {},
                "body": b"",
                "dns": PUBLIC_DNS,
                "error": "TLS certificate verification failed: certificate has expired.",
                "certificate": {"valid": False, "error": "certificate has expired"},
                "final_url": None,
                "redirects": [],
                "elapsed_ms": 100.0,
            },
        ):
            result = ua.analyze_url(
                "https://example.com/",
                perform_live=True,
                check_reputation_flag=False,
            )
        self.assertEqual(result["sections"]["certificate"]["valid"], False)
        self.assertIn(result["classification"], {"High Risk", "Critical Risk"})


class HeaderAndContentTests(unittest.TestCase):
    def test_missing_headers_are_explained(self):
        section, findings = ua._inspect_security_headers({}, True)
        self.assertTrue(section["available"])
        results = {finding["result"] for finding in findings}
        self.assertIn("Strict-Transport-Security missing", results)
        self.assertIn("CSP missing", results)
        self.assertIn("X-Content-Type-Options missing", results)
        self.assertIn("Framing protection missing", results)
        self.assertIn("Referrer-Policy missing", results)

    def test_present_headers_pass(self):
        headers = {
            "strict-transport-security": ["max-age=31536000"],
            "content-security-policy": ["default-src 'self'; frame-ancestors 'none'"],
            "x-content-type-options": ["nosniff"],
            "x-frame-options": ["DENY"],
            "referrer-policy": ["no-referrer"],
        }
        section, findings = ua._inspect_security_headers(headers, True)
        self.assertTrue(section["headers"]["strict_transport_security"]["present"])
        missing = [f for f in findings if "missing" in f["check"].lower()]
        self.assertEqual(missing, [])

    def test_cookie_flags_are_checked_without_values(self):
        headers = {
            "set-cookie": [
                "session=abc; Secure; HttpOnly; SameSite=Lax",
                "tracker=xyz",
            ]
        }
        section, findings = ua._analyze_cookies(headers)
        self.assertEqual(section["observed"], 2)
        self.assertEqual(section["secure"], 1)
        self.assertEqual(section["httponly"], 1)
        self.assertTrue(any("without Secure" in f["result"] for f in findings))
        self.assertTrue(any("without HttpOnly" in f["result"] for f in findings))
        rendered = " ".join(f["evidence"] for f in findings)
        self.assertNotIn("abc", rendered)
        self.assertNotIn("xyz", rendered)

    def test_password_form_and_brand_mismatch(self):
        html = b"""
        <html><head><title>Facebook Login</title>
        <meta name="description" content="Sign in to Facebook">
        </head><body>
        <form action="https://evil.example/collect">
          <input type="text" name="email">
          <input type="password" name="password">
        </form>
        </body></html>
        """
        info = ua.normalize_url("http://faceb00k.com/login")
        section, findings = ua.inspect_page(
            html, {"content-type": ["text/html; charset=utf-8"]}, "http://faceb00k.com/login", info
        )
        self.assertTrue(section["login_form"])
        self.assertTrue(section["external_form"])
        risks = {finding["result"]: finding["risk_level"] for finding in findings}
        self.assertEqual(
            risks.get("Credential page mentions a brand on an unrelated domain"), "high"
        )
        self.assertEqual(risks.get("Password form over HTTP"), "high")
        self.assertEqual(risks.get("Form submits to another host"), "medium")


class _FakeUrlOpen:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self._body = body

    def read(self, _limit=None):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class ReputationTests(unittest.TestCase):
    def test_missing_key_is_not_a_clean_result(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": ""}):
            section, findings = ua.check_reputation("https://example.com/")
        self.assertEqual(section["status"], "not_configured")
        self.assertFalse(section["checked"])
        self.assertTrue(any("not configured" in f["result"].lower() for f in findings))

    def test_provider_error_is_unavailable(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "test-key"}), patch.object(
            ua, "urlopen", side_effect=URLError("boom")
        ):
            section, findings = ua.check_reputation("https://example.com/")
        self.assertEqual(section["status"], "unavailable")
        self.assertFalse(section["checked"])
        self.assertTrue(any("unavailable" in f["result"].lower() for f in findings))

    def test_provider_timeout_is_unavailable(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "test-key"}), patch.object(
            ua, "urlopen", side_effect=socket.timeout("timed out")
        ):
            section, _findings = ua.check_reputation("https://example.com/")
        self.assertEqual(section["status"], "unavailable")

    def test_clean_response(self):
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "test-key"}), patch.object(
            ua, "urlopen", return_value=_FakeUrlOpen(200, b"{}")
        ):
            section, findings = ua.check_reputation("https://example.com/")
        self.assertEqual(section["status"], "clean")
        self.assertTrue(section["checked"])
        self.assertTrue(any(f["risk_level"] == "info" for f in findings))

    def test_malicious_response(self):
        body = (
            b'{"matches":[{"threatType":"SOCIAL_ENGINEERING",'
            b'"platformType":"ANY_PLATFORM",'
            b'"threat":{"url":"https://example.com/"}}]}'
        )
        with patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "test-key"}), patch.object(
            ua, "urlopen", return_value=_FakeUrlOpen(200, body)
        ):
            section, findings = ua.check_reputation("https://example.com/")
        self.assertEqual(section["status"], "malicious")
        self.assertTrue(any(f["risk_level"] == "critical" for f in findings))


if __name__ == "__main__":
    unittest.main()


class TokenAndExecutableTests(unittest.TestCase):
    def test_brand_token_does_not_match_inside_unrelated_word(self):
        self.assertFalse(ua._contains_brand_token("pineapple", "apple"))
        self.assertTrue(ua._contains_brand_token("paypal-secure", "paypal"))
        self.assertTrue(ua._contains_brand_token("faceb00k", "facebook"))

    def test_executable_responses_are_detected(self):
        self.assertTrue(
            ua._is_executable_response("/setup.exe", {"content-type": ["application/octet-stream"]})
        )
        self.assertTrue(
            ua._is_executable_response(
                "/download",
                {"content-disposition": ['attachment; filename="setup.apk"']},
            )
        )
        self.assertFalse(
            ua._is_executable_response("/index.html", {"content-type": ["text/html"]})
        )
