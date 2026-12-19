#!/usr/bin/env python3
"""Unit tests for check_chatgpt_cookies.py."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_chatgpt_cookies as ccc  # noqa: E402
from proxy_pool import ProxyPool  # noqa: E402


class TestCookieParsing(unittest.TestCase):
    def test_parse_json_list(self) -> None:
        raw = json.dumps(
            [
                {
                    "domain": ".chatgpt.com",
                    "name": "__Secure-next-auth.session-token",
                    "value": "abc123",
                    "expirationDate": 9999999999,
                },
                {
                    "domain": ".example.com",
                    "name": "other",
                    "value": "ignored",
                },
            ]
        )
        cookies, expired = ccc.load_cookies_from_text(raw)
        self.assertEqual(cookies, {"__Secure-next-auth.session-token": "abc123"})
        self.assertFalse(expired)

    def test_parse_json_dict(self) -> None:
        raw = json.dumps({"__Secure-next-auth.session-token": "tok", "oai-did": "123"})
        cookies, expired = ccc.load_cookies_from_text(raw)
        self.assertEqual(
            cookies,
            {"__Secure-next-auth.session-token": "tok", "oai-did": "123"},
        )
        self.assertFalse(expired)

    def test_parse_netscape(self) -> None:
        raw = (
            "# Netscape HTTP Cookie File\n"
            "#HttpOnly_.chatgpt.com\tTRUE\t/\tTRUE\t1000\t__Secure-next-auth.session-token\tval1\n"
            ".openai.com\tTRUE\t/\tTRUE\t9999999999\toai-did\tval2\n"
            ".google.com\tTRUE\t/\tTRUE\t9999999999\tNID\tignored\n"
        )
        cookies, expired = ccc.load_cookies_from_text(raw)
        self.assertEqual(
            cookies,
            {"__Secure-next-auth.session-token": "val1", "oai-did": "val2"},
        )
        self.assertTrue(expired)

    def test_parse_header_string(self) -> None:
        raw = "Cookie: __Secure-next-auth.session-token=tok123; cf_clearance=cf456"
        cookies, expired = ccc.load_cookies_from_text(raw)
        self.assertEqual(
            cookies,
            {"__Secure-next-auth.session-token": "tok123", "cf_clearance": "cf456"},
        )
        self.assertFalse(expired)


class TestSessionCheck(unittest.TestCase):
    @patch("check_chatgpt_cookies._get_session")
    def test_valid_session(self, mock_get_session: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {}
        mock_resp.json.return_value = {
            "user": {"email": "user@example.com", "name": "Test User"},
            "expires": "2027-01-01T00:00:00.000Z",
            "accessToken": "eyJ...",
            "authProvider": "auth0",
        }
        accounts_resp = MagicMock()
        accounts_resp.status_code = 200
        accounts_resp.json.return_value = {
            "accounts": {"a": {"account": {"plan_type": "free"}}}
        }
        mock_session = MagicMock()
        mock_session.get.side_effect = [mock_resp, accounts_resp]
        mock_get_session.return_value = mock_session

        res = ccc.check_cookie_session(
            {"__Secure-next-auth.session-token": "tok"},
            "cookies.txt",
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.status, "valid")
        self.assertEqual(res.email, "user@example.com")

    @patch("check_chatgpt_cookies._get_session")
    def test_empty_session_invalid(self, mock_get_session: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {}
        mock_resp.json.return_value = {}
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp
        mock_get_session.return_value = mock_session

        res = ccc.check_cookie_session(
            {"__Secure-next-auth.session-token": "expired"},
            "cookies.txt",
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.status, "expired_or_invalid")

    @patch("check_chatgpt_cookies._get_session")
    def test_cloudflare_challenge(self, mock_get_session: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 403
        mock_resp.headers = {"cf-mitigated": "challenge"}
        mock_resp.text = "Just a moment..."
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp
        mock_get_session.return_value = mock_session

        res = ccc.check_cookie_session(
            {"__Secure-next-auth.session-token": "tok"},
            "cookies.txt",
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.status, "cloudflare_blocked")

    @patch("check_chatgpt_cookies._get_session")
    def test_parallel_batch_check(self, mock_get_session: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {}
        mock_resp.json.return_value = {
            "user": {"email": "batch@example.com"},
            "account": {"planType": "plus"},
            "accounts": {"default": {"account": {"plan_type": "plus"}}},
            "accessToken": "eyJ...",
            "expires": "2027-01-01T00:00:00.000Z",
        }
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp
        mock_get_session.return_value = mock_session

        with tempfile.TemporaryDirectory() as tmp:
            files = []
            for i in range(5):
                p = Path(tmp) / f"cookie_{i}.json"
                p.write_text(
                    json.dumps({"__Secure-next-auth.session-token": f"tok_{i}"}),
                    encoding="utf-8",
                )
                files.append(p)

            seen_progress: list[tuple[int, int]] = []
            results = ccc.check_files_parallel(
                files,
                workers=4,
                on_result=lambda _res, done, total: seen_progress.append((done, total)),
            )
            self.assertEqual(len(results), 5)
            self.assertTrue(all(r.valid for r in results))
            self.assertEqual(len(seen_progress), 5)

    @patch("check_chatgpt_cookies._get_session")
    def test_plan_detection_and_sorting(self, mock_get_session: MagicMock) -> None:
        session_resp = MagicMock()
        session_resp.status_code = 200
        session_resp.headers = {}
        session_resp.json.return_value = {
            "user": {"email": "plus@example.com"},
            "expires": "2027-01-01T00:00:00.000Z",
            "accessToken": "eyJ...",
        }
        accounts_resp = MagicMock()
        accounts_resp.status_code = 200
        accounts_resp.json.return_value = {
            "accounts": {
                "acc1": {"account": {"plan_type": "free"}},
                "acc2": {"account": {"plan_type": "plus"}},
            }
        }
        mock_session = MagicMock()
        mock_session.get.side_effect = [session_resp, accounts_resp]
        mock_get_session.return_value = mock_session

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plus_file = tmp_path / "plus_cookie.txt"
            dead_file = tmp_path / "dead_cookie.txt"
            plus_file.write_text("{}", encoding="utf-8")
            dead_file.write_text("{}", encoding="utf-8")

            active_res = ccc.check_cookie_session(
                {"__Secure-next-auth.session-token": "tok"},
                str(plus_file),
            )
            self.assertTrue(active_res.valid)
            self.assertEqual(active_res.plan, "chatgpt_plus")

            dead_res = ccc.CheckResult(
                source=str(dead_file),
                valid=False,
                status="expired_or_invalid",
                error="No active user",
            )

            results_dir = tmp_path / "results"
            counts = ccc.save_sorted_results([active_res, dead_res], results_dir)
            self.assertEqual(counts, {"chatgpt_plus": 1})
            self.assertTrue((results_dir / "active" / "chatgpt_plus" / "plus_cookie.txt").is_file())
            self.assertTrue((results_dir / "dead" / "dead_cookie.txt").is_file())
            self.assertTrue((results_dir / "active_accounts.txt").is_file())
            self.assertTrue((results_dir / "dead_accounts.txt").is_file())

    def test_normalize_plan_names(self) -> None:
        self.assertEqual(ccc.normalize_plan_name("free"), "chatgpt_free")
        self.assertEqual(ccc.normalize_plan_name("go"), "chatgpt_go")
        self.assertEqual(ccc.normalize_plan_name("chatgptplusplan"), "chatgpt_plus")
        self.assertEqual(ccc.normalize_plan_name("pro"), "chatgpt_pro")
        self.assertEqual(ccc.normalize_plan_name("team"), "chatgpt_team")
        self.assertEqual(ccc.normalize_plan_name("enterprise"), "chatgpt_enterprise")
        self.assertEqual(ccc.normalize_plan_name(None), "unknown")

    @patch("check_chatgpt_cookies._get_session")
    def test_streaming_results_dir_during_parallel_run(
        self, mock_get_session: MagicMock
    ) -> None:
        session_resp = MagicMock()
        session_resp.status_code = 200
        session_resp.headers = {}
        session_resp.json.return_value = {
            "user": {"email": "team@example.com"},
            "expires": "2027-01-01T00:00:00.000Z",
            "accessToken": "eyJ...",
        }
        accounts_resp = MagicMock()
        accounts_resp.status_code = 200
        accounts_resp.json.return_value = {
            "accounts": {"a": {"account": {"plan_type": "team"}}}
        }
        mock_session = MagicMock()
        mock_session.get.side_effect = [session_resp, accounts_resp] * 2
        mock_get_session.return_value = mock_session

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            f1 = tmp_path / "t1.json"
            f2 = tmp_path / "t2.json"
            f1.write_text(json.dumps({"__Secure-next-auth.session-token": "a"}), encoding="utf-8")
            f2.write_text(json.dumps({"__Secure-next-auth.session-token": "b"}), encoding="utf-8")
            results_dir = tmp_path / "results"

            observed_during_run: list[bool] = []

            def on_res(_res: ccc.CheckResult, _done: int, _total: int) -> None:
                observed_during_run.append((results_dir / "active").is_dir())

            results = ccc.check_files_parallel(
                [f1, f2],
                workers=2,
                results_dir=results_dir,
                on_result=on_res,
            )
            self.assertEqual(len(results), 2)
            self.assertTrue(all(observed_during_run))
            self.assertTrue((results_dir / "active" / "chatgpt_team" / "t1.json").is_file())
            self.assertTrue((results_dir / "active" / "chatgpt_team" / "t2.json").is_file())

    def test_proxy_pool_rotation_and_eviction(self) -> None:
        pool = ProxyPool(["http://1.1.1.1:8080", "http://2.2.2.2:8080"])
        self.assertEqual(pool.size(), 2)
        p1 = pool.get()
        p2 = pool.get()
        self.assertNotEqual(p1, p2)
        pool.report_bad(p1)
        self.assertEqual(pool.size(), 1)
        self.assertEqual(pool.get(), p2)

    @patch("check_chatgpt_cookies._get_session")
    def test_token_revoked_marked_dead(
        self, mock_get_session: MagicMock
    ) -> None:
        session_resp = MagicMock()
        session_resp.status_code = 200
        session_resp.headers = {}
        session_resp.json.return_value = {
            "user": {"email": "revoked@example.com"},
            "account": {"planType": "free"},
            "expires": "2027-01-01T00:00:00.000Z",
            "accessToken": "eyJ...",
        }
        accounts_resp = MagicMock()
        accounts_resp.status_code = 401
        accounts_resp.json.return_value = {
            "error": {
                "message": "Encountered invalidated oauth token for user, failing request",
                "code": "token_revoked",
            }
        }
        mock_session = MagicMock()
        mock_session.get.side_effect = [session_resp, accounts_resp]
        mock_get_session.return_value = mock_session

        res = ccc.check_cookie_session(
            {"__Secure-next-auth.session-token": "tok"},
            "revoked_cookie.txt",
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.status, "token_revoked")
        self.assertEqual(mock_session.get.call_count, 2)

    @patch("check_chatgpt_cookies._get_session")
    def test_backend_200_falls_back_to_session_plan(
        self, mock_get_session: MagicMock
    ) -> None:
        session_resp = MagicMock()
        session_resp.status_code = 200
        session_resp.headers = {}
        session_resp.json.return_value = {
            "user": {"email": "go@example.com"},
            "account": {"planType": "go"},
            "expires": "2027-01-01T00:00:00.000Z",
            "accessToken": "eyJ...",
        }
        accounts_resp = MagicMock()
        accounts_resp.status_code = 200
        accounts_resp.json.return_value = {"accounts": {"default": {"account": {}}}}
        mock_session = MagicMock()
        mock_session.get.side_effect = [session_resp, accounts_resp]
        mock_get_session.return_value = mock_session

        res = ccc.check_cookie_session(
            {"__Secure-next-auth.session-token": "tok"},
            "go_cookie.txt",
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.plan, "chatgpt_go")
        self.assertEqual(mock_session.get.call_count, 2)

    def test_missing_session_token_not_loginable(self) -> None:
        res = ccc.check_cookie_session({"oai-did": "123"}, "no_token.txt")
        self.assertFalse(res.valid)
        self.assertEqual(res.status, "missing_session_token")

    @patch("check_chatgpt_cookies._get_session")
    def test_empty_backend_accounts_not_loginable(
        self, mock_get_session: MagicMock
    ) -> None:
        session_resp = MagicMock()
        session_resp.status_code = 200
        session_resp.headers = {}
        session_resp.json.return_value = {
            "user": {"email": "dead@example.com"},
            "expires": "2027-01-01T00:00:00.000Z",
            "accessToken": "eyJ...",
        }
        accounts_resp = MagicMock()
        accounts_resp.status_code = 200
        accounts_resp.json.return_value = {"accounts": {}}
        mock_session = MagicMock()
        mock_session.get.side_effect = [session_resp, accounts_resp]
        mock_get_session.return_value = mock_session

        res = ccc.check_cookie_session(
            {"__Secure-next-auth.session-token": "tok"},
            "empty_acc.txt",
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.status, "not_loginable")

    def test_oai_sc_and_usc_recognized_as_session_tokens(self) -> None:
        self.assertTrue(ccc._has_session_token({"oai-sc": "abc"}))
        self.assertTrue(ccc._has_session_token({"usc_12345": "xyz"}))
        self.assertFalse(ccc._has_session_token({"oai-did": "123", "cf_clearance": "c"}))


if __name__ == "__main__":
    unittest.main()
