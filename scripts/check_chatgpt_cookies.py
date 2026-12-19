#!/usr/bin/env python3
"""Fast, multi-threaded ChatGPT cookie parser and session validator."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import requests
from requests.adapters import HTTPAdapter

from proxy_pool import ProxyPool, build_free_proxy_pool

SESSION_URL = "https://chatgpt.com/api/auth/session"
ACCOUNTS_CHECK_URL = "https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
CHATGPT_DOMAINS = ("chatgpt.com", "openai.com")
PLAN_PRIORITY = {
    "chatgpt_enterprise": 7,
    "chatgpt_edu": 6,
    "chatgpt_team": 5,
    "chatgpt_pro": 4,
    "chatgpt_plus": 3,
    "chatgpt_go": 2,
    "chatgpt_free": 1,
}

_thread_local = threading.local()


@dataclass
class CheckResult:
    """Result of checking a single cookie source."""

    source: str
    valid: bool
    status: str
    http_status: int | None = None
    email: str | None = None
    name: str | None = None
    plan: str | None = None
    expires: str | None = None
    has_session_token: bool = False
    expired_locally: bool = False
    error: str | None = None
    elapsed_ms: int = 0
    details: dict[str, Any] = field(default_factory=dict)


def _get_session(pool_size: int = 32) -> requests.Session:
    """Return a thread-local requests.Session with connection pooling."""
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        session.headers.update(
            {
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "application/json",
                "Accept-Language": "en-US,en;q=0.9",
                "Referer": "https://chatgpt.com/",
                "Origin": "https://chatgpt.com",
            }
        )
        _thread_local.session = session
    return session


def _is_chatgpt_domain(domain: str) -> bool:
    cleaned = domain.strip().lstrip(".").lower()
    if not cleaned:
        return True
    return any(
        cleaned == allowed or cleaned.endswith(f".{allowed}")
        for allowed in CHATGPT_DOMAINS
    )


def _is_session_cookie_name(key: str) -> bool:
    return (
        key == "__Secure-next-auth.session-token"
        or key.startswith("__Secure-next-auth.session-token.")
        or key == "oai-sc"
        or key.startswith("usc_")
        or key == "unified_session_manifest"
    )


def _has_session_token(cookies: dict[str, str]) -> bool:
    return any(_is_session_cookie_name(key) for key in cookies)


def parse_json_cookies(raw: str) -> tuple[dict[str, str], bool]:
    """Parse cookies from JSON (browser extension list or key-value dict)."""
    data = json.loads(raw)
    cookies: dict[str, str] = {}
    now = time.time()
    expired_session = False

    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(k, str) and v is not None:
                cookies[k] = str(v)
        return cookies, False

    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            domain = str(item.get("domain", ""))
            if domain and not _is_chatgpt_domain(domain):
                continue
            name = item.get("name")
            value = item.get("value")
            if not name or value is None:
                continue
            exp = item.get("expirationDate") or item.get("expires")
            if isinstance(exp, (int, float)) and 0 < exp < now:
                if str(name).startswith("__Secure-next-auth.session-token"):
                    expired_session = True
            cookies[str(name)] = str(value)
        return cookies, expired_session

    raise ValueError("Unsupported JSON cookie structure.")


def parse_netscape_cookies(raw: str) -> tuple[dict[str, str], bool]:
    """Parse cookies from Netscape HTTP Cookie File format."""
    cookies: dict[str, str] = {}
    now = time.time()
    expired_session = False

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#HttpOnly_"):
            stripped = stripped[len("#HttpOnly_") :]
        elif stripped.startswith("#"):
            continue

        parts = stripped.split("\t")
        if len(parts) < 7:
            continue

        domain, _flag, _path, _secure, exp_str, name, value = parts[:7]
        if not _is_chatgpt_domain(domain):
            continue

        try:
            exp = float(exp_str)
        except ValueError:
            exp = 0.0

        if 0 < exp < now and name.startswith("__Secure-next-auth.session-token"):
            expired_session = True

        cookies[name] = value

    return cookies, expired_session


def parse_header_cookies(raw: str) -> dict[str, str]:
    """Parse cookies from a raw 'Cookie:' header string."""
    text = raw.strip()
    if text.lower().startswith("cookie:"):
        text = text.split(":", 1)[1].strip()

    cookies: dict[str, str] = {}
    for pair in text.split(";"):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        cookies[name.strip()] = value.strip()
    return cookies


def load_cookies_from_text(raw: str) -> tuple[dict[str, str], bool]:
    """Auto-detect cookie format and return (cookies_dict, expired_locally)."""
    stripped = raw.strip()
    if not stripped:
        raise ValueError("Cookie input is empty.")

    if stripped.startswith("{") or stripped.startswith("["):
        return parse_json_cookies(stripped)

    if "\t" in stripped:
        cookies, expired = parse_netscape_cookies(stripped)
        if cookies:
            return cookies, expired

    cookies = parse_header_cookies(stripped)
    if not cookies:
        raise ValueError("Could not parse any cookies from input.")
    return cookies, False


def load_cookies_from_file(path: Path) -> tuple[dict[str, str], bool]:
    """Read and parse cookies from a file."""
    content = path.read_text(encoding="utf-8", errors="replace")
    return load_cookies_from_text(content)


def _request_session_endpoint(
    session: requests.Session,
    cookies: dict[str, str],
    proxy: str | None,
    timeout: float,
) -> requests.Response:
    proxies = {"http": proxy, "https": proxy} if proxy else None
    connect_timeout = min(5.0, timeout)
    return session.get(
        SESSION_URL,
        cookies=cookies,
        proxies=proxies,
        timeout=(connect_timeout, timeout),
    )


def check_cookie_session(
    cookies: dict[str, str],
    source: str,
    *,
    timeout: float = 15.0,
    proxy: str | None = None,
    proxy_pool: ProxyPool | None = None,
    expired_locally: bool = False,
    pool_size: int = 32,
) -> CheckResult:
    """Validate ChatGPT cookies by querying chatgpt.com/api/auth/session."""
    start = time.perf_counter()
    has_token = _has_session_token(cookies)
    if not cookies:
        return CheckResult(
            source=source,
            valid=False,
            status="empty",
            has_session_token=False,
            expired_locally=expired_locally,
            error="No ChatGPT/OpenAI cookies found.",
        )

    if not has_token:
        return CheckResult(
            source=source,
            valid=False,
            status="missing_session_token",
            has_session_token=False,
            expired_locally=expired_locally,
            error="Missing __Secure-next-auth.session-token (not loginable).",
        )

    session = _get_session(pool_size=pool_size)
    active_proxy = proxy or (proxy_pool.get() if proxy_pool else None)
    proxies = {"http": active_proxy, "https": active_proxy} if active_proxy else None

    resp: requests.Response | None = None
    last_exc: requests.RequestException | None = None

    for attempt in range(2):
        try:
            resp = _request_session_endpoint(session, cookies, active_proxy, timeout)
            last_exc = None
            if (
                attempt == 0
                and proxy_pool is not None
                and proxy is None
                and resp.status_code in (403, 429)
            ):
                proxy_pool.report_bad(active_proxy)
                active_proxy = proxy_pool.get()
                proxies = (
                    {"http": active_proxy, "https": active_proxy}
                    if active_proxy
                    else None
                )
                continue
            break
        except requests.RequestException as exc:
            last_exc = exc
            if attempt == 0 and proxy_pool is not None and proxy is None:
                proxy_pool.report_bad(active_proxy)
                active_proxy = proxy_pool.get()
                proxies = (
                    {"http": active_proxy, "https": active_proxy}
                    if active_proxy
                    else None
                )
                continue
            break

    if last_exc is not None or resp is None:
        return CheckResult(
            source=source,
            valid=False,
            status="network_error",
            has_session_token=has_token,
            expired_locally=expired_locally,
            error=str(last_exc or "Request failed"),
            elapsed_ms=int((time.perf_counter() - start) * 1000),
        )

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    cf_mitigated = resp.headers.get("cf-mitigated", "").lower() == "challenge"
    if resp.status_code == 403 and (
        cf_mitigated or "just a moment" in resp.text.lower()
    ):
        return CheckResult(
            source=source,
            valid=False,
            status="cloudflare_blocked",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="Blocked by Cloudflare challenge (missing/expired cf_clearance or TLS fingerprint).",
            elapsed_ms=elapsed_ms,
        )

    if resp.status_code == 429:
        return CheckResult(
            source=source,
            valid=False,
            status="rate_limited",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="Rate limited (HTTP 429).",
            elapsed_ms=elapsed_ms,
        )

    if resp.status_code in (401, 403):
        return CheckResult(
            source=source,
            valid=False,
            status="unauthorized",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error=f"HTTP {resp.status_code} returned by session endpoint.",
            elapsed_ms=elapsed_ms,
        )

    if resp.status_code != 200:
        return CheckResult(
            source=source,
            valid=False,
            status="unexpected_status",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error=f"Unexpected HTTP {resp.status_code}.",
            elapsed_ms=elapsed_ms,
        )

    try:
        payload = resp.json()
    except ValueError:
        return CheckResult(
            source=source,
            valid=False,
            status="invalid_json",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="Response was not valid JSON.",
            elapsed_ms=elapsed_ms,
        )

    if not isinstance(payload, dict) or not payload.get("user"):
        return CheckResult(
            source=source,
            valid=False,
            status="expired_or_invalid",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="Session endpoint returned no active user.",
            elapsed_ms=elapsed_ms,
        )

    user = payload.get("user") or {}
    account = payload.get("account") if isinstance(payload.get("account"), dict) else {}
    raw_session_plan = account.get("planType") or account.get("plan_type")
    fallback_plan = (
        normalize_plan_name(raw_session_plan)
        if isinstance(raw_session_plan, str) and raw_session_plan.strip()
        else "unknown"
    )
    access_token = payload.get("accessToken")

    backend_ok, backend_status, backend_http, backend_err, detected_plan = (
        _verify_backend_and_plan(
            session,
            cookies=cookies,
            access_token=access_token,
            proxies=proxies,
            timeout=timeout,
        )
    )
    elapsed_ms = int((time.perf_counter() - start) * 1000)

    if not backend_ok:
        return CheckResult(
            source=source,
            valid=False,
            status=backend_status,
            http_status=backend_http,
            email=user.get("email"),
            name=user.get("name"),
            has_session_token=has_token,
            expired_locally=expired_locally,
            error=backend_err,
            elapsed_ms=elapsed_ms,
        )

    plan = detected_plan if detected_plan and detected_plan != "unknown" else fallback_plan

    return CheckResult(
        source=source,
        valid=True,
        status="valid",
        http_status=resp.status_code,
        email=user.get("email"),
        name=user.get("name"),
        plan=plan,
        expires=payload.get("expires"),
        has_session_token=has_token,
        expired_locally=expired_locally,
        elapsed_ms=elapsed_ms,
        details={
            "has_access_token": bool(access_token),
            "auth_provider": payload.get("authProvider"),
        },
    )


def normalize_plan_name(raw_plan: str | None) -> str:
    """Normalize ChatGPT plan identifiers into clean folder names."""
    if not raw_plan:
        return "unknown"
    cleaned = raw_plan.strip().lower()
    mapping = {
        "free": "chatgpt_free",
        "chatgptfreeplan": "chatgpt_free",
        "go": "chatgpt_go",
        "chatgptgoplan": "chatgpt_go",
        "plus": "chatgpt_plus",
        "chatgptplusplan": "chatgpt_plus",
        "pro": "chatgpt_pro",
        "chatgptproplan": "chatgpt_pro",
        "team": "chatgpt_team",
        "chatgptteamplan": "chatgpt_team",
        "enterprise": "chatgpt_enterprise",
        "chatgptenterpriseplan": "chatgpt_enterprise",
        "edu": "chatgpt_edu",
        "chatgpteduplan": "chatgpt_edu",
    }
    if cleaned in mapping:
        return mapping[cleaned]
    slug = re.sub(r"[^a-z0-9]+", "_", cleaned).strip("_")
    if not slug:
        return "unknown"
    return slug if slug.startswith("chatgpt_") else f"chatgpt_{slug}"


def extract_best_plan(accounts_payload: dict[str, Any]) -> str | None:
    """Pick the highest-tier ChatGPT plan from /backend-api/accounts/check payload."""
    accounts = accounts_payload.get("accounts")
    if not isinstance(accounts, dict):
        return None

    candidates: list[str] = []
    for account_entry in accounts.values():
        if not isinstance(account_entry, dict):
            continue
        account_info = account_entry.get("account") or {}
        entitlement = account_entry.get("entitlement") or {}
        for raw in (
            account_info.get("plan_type"),
            entitlement.get("subscription_plan"),
        ):
            if isinstance(raw, str) and raw.strip():
                candidates.append(normalize_plan_name(raw))

    if not candidates:
        return None

    return max(candidates, key=lambda p: PLAN_PRIORITY.get(p, 0))


def _verify_backend_and_plan(
    session: requests.Session,
    *,
    cookies: dict[str, str],
    access_token: str | None,
    proxies: dict[str, str] | None,
    timeout: float,
) -> tuple[bool, str, int | None, str | None, str | None]:
    """Verify OAuth token against backend-api and extract subscription plan."""
    if not access_token:
        return (
            False,
            "missing_access_token",
            None,
            "Session returned no accessToken (cannot access backend/chat).",
            None,
        )
    try:
        resp = session.get(
            ACCOUNTS_CHECK_URL,
            cookies=cookies,
            headers={"Authorization": f"Bearer {access_token}"},
            proxies=proxies,
            timeout=(min(5.0, timeout), timeout),
        )
    except requests.RequestException as exc:
        return False, "network_error", None, str(exc), None

    if resp.status_code == 200:
        try:
            data = resp.json()
        except ValueError:
            return (
                False,
                "not_loginable",
                200,
                "Backend returned non-JSON response (not loginable).",
                None,
            )
        if not isinstance(data, dict) or not isinstance(data.get("accounts"), dict) or not data["accounts"]:
            return (
                False,
                "not_loginable",
                200,
                "Backend returned no active accounts (not loginable).",
                None,
            )
        active_accounts = [
            entry
            for entry in data["accounts"].values()
            if isinstance(entry, dict)
            and not (entry.get("account") or {}).get("is_deactivated", False)
        ]
        if not active_accounts:
            return (
                False,
                "account_deactivated",
                200,
                "All accounts on this session are deactivated.",
                None,
            )
        plan = extract_best_plan(data)
        return True, "valid", 200, None, plan or "unknown"

    if resp.status_code == 401:
        err_code = "token_revoked"
        err_msg = "OAuth token revoked/invalidated (redirects to /auth/login)."
        try:
            err_data = resp.json()
            err_obj = err_data.get("error") if isinstance(err_data, dict) else None
            if isinstance(err_obj, dict):
                err_code = str(err_obj.get("code") or err_code)
                err_msg = str(err_obj.get("message") or err_msg)
        except ValueError:
            pass
        return False, err_code, 401, err_msg, None

    if resp.status_code == 429:
        return False, "rate_limited", 429, "Rate limited by backend-api (HTTP 429).", None

    if resp.status_code == 403:
        cf_mitigated = resp.headers.get("cf-mitigated", "").lower() == "challenge"
        if cf_mitigated or "just a moment" in resp.text.lower():
            return False, "cloudflare_blocked", 403, "Blocked by Cloudflare challenge.", None
        return False, "backend_unauthorized", 403, "Backend returned HTTP 403.", None

    return False, "unexpected_status", resp.status_code, f"Backend returned HTTP {resp.status_code}.", None


def check_file(
    target: Path,
    *,
    timeout: float = 15.0,
    proxy: str | None = None,
    proxy_pool: ProxyPool | None = None,
    pool_size: int = 32,
) -> CheckResult:
    """Load and check a single cookie file."""
    try:
        if not target.exists():
            return CheckResult(
                source=str(target),
                valid=False,
                status="file_not_found",
                error="File does not exist.",
            )

        try:
            cookies, expired_locally = load_cookies_from_file(target)
        except Exception as exc:
            return CheckResult(
                source=str(target),
                valid=False,
                status="parse_error",
                error=str(exc),
            )

        return check_cookie_session(
            cookies,
            str(target),
            timeout=timeout,
            proxy=proxy,
            proxy_pool=proxy_pool,
            expired_locally=expired_locally,
            pool_size=pool_size,
        )
    except Exception as exc:
        return CheckResult(
            source=str(target),
            valid=False,
            status="unexpected_error",
            error=str(exc),
        )


def check_files_parallel(
    targets: list[Path],
    *,
    workers: int = 16,
    timeout: float = 15.0,
    proxy: str | None = None,
    proxy_pool: ProxyPool | None = None,
    results_dir: Path | None = None,
    on_result: Callable[[CheckResult, int, int], None] | None = None,
) -> list[CheckResult]:
    """Check multiple cookie files concurrently using a bounded thread pool."""
    total = len(targets)
    if total == 0:
        return []

    effective_workers = max(1, min(workers, total))
    max_in_flight = effective_workers * 4
    indexed_results: dict[int, CheckResult] = {}
    completed = 0

    writer = StreamingResultWriter(results_dir) if results_dir is not None else None
    try:
        with ThreadPoolExecutor(max_workers=effective_workers) as executor:
            target_iter = iter(enumerate(targets))
            in_flight: dict[Any, int] = {}

            for _ in range(min(max_in_flight, total)):
                idx, target = next(target_iter)
                fut = executor.submit(
                    check_file,
                    target,
                    timeout=timeout,
                    proxy=proxy,
                    proxy_pool=proxy_pool,
                    pool_size=effective_workers,
                )
                in_flight[fut] = idx

            while in_flight:
                done_futs, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                for fut in done_futs:
                    idx = in_flight.pop(fut)
                    try:
                        result = fut.result()
                    except Exception as exc:
                        result = CheckResult(
                            source=str(targets[idx]),
                            valid=False,
                            status="unexpected_error",
                            error=str(exc),
                        )
                    indexed_results[idx] = result
                    completed += 1

                    if writer is not None:
                        writer.write(result)
                    if on_result is not None:
                        on_result(result, completed, total)

                    try:
                        next_idx, next_target = next(target_iter)
                        next_fut = executor.submit(
                            check_file,
                            next_target,
                            timeout=timeout,
                            proxy=proxy,
                            proxy_pool=proxy_pool,
                            pool_size=effective_workers,
                        )
                        in_flight[next_fut] = next_idx
                    except StopIteration:
                        pass
    finally:
        if writer is not None:
            writer.close()

    return [indexed_results[i] for i in range(total)]


def collect_targets(paths: list[str]) -> list[Path]:
    """Expand file and directory paths into a sorted list of cookie files."""
    files: list[Path] = []
    for raw_path in paths:
        p = Path(raw_path)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and not child.name.startswith("."):
                    files.append(child)
        else:
            files.append(p)
    return files


def _unique_dest(directory: Path, filename: str) -> Path:
    """Return a non-colliding destination path inside directory."""
    candidate = directory / filename
    if not candidate.exists():
        return candidate
    stem = Path(filename).stem
    suffix = Path(filename).suffix
    counter = 1
    while True:
        candidate = directory / f"{stem}_{counter}{suffix}"
        if not candidate.exists():
            return candidate
        counter += 1


class StreamingResultWriter:
    """Thread-safe writer that sorts checked cookies into results/ in real time."""

    def __init__(self, results_dir: Path) -> None:
        self.results_dir = results_dir
        self.active_dir = results_dir / "active"
        self.dead_dir = results_dir / "dead"
        self.active_dir.mkdir(parents=True, exist_ok=True)
        self.dead_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self.plan_counts: dict[str, int] = {}
        self._active_fp = (results_dir / "active_accounts.txt").open(
            "a", encoding="utf-8"
        )
        self._dead_fp = (results_dir / "dead_accounts.txt").open(
            "a", encoding="utf-8"
        )

    def write(self, res: CheckResult) -> None:
        src = Path(res.source)
        is_file = res.source != "<cookie-string>" and src.is_file()

        with self._lock:
            if res.valid:
                plan_folder = normalize_plan_name(res.plan)
                self.plan_counts[plan_folder] = self.plan_counts.get(plan_folder, 0) + 1
                dest_dir = self.active_dir / plan_folder
                dest_dir.mkdir(parents=True, exist_ok=True)
                if is_file:
                    shutil.copy2(src, _unique_dest(dest_dir, src.name))
                self._active_fp.write(
                    f"{res.source} | plan={plan_folder} | email={res.email or 'N/A'} | expires={res.expires or 'N/A'}\n"
                )
                self._active_fp.flush()
            else:
                if is_file:
                    shutil.copy2(src, _unique_dest(self.dead_dir, src.name))
                self._dead_fp.write(
                    f"{res.source} | status={res.status} | reason={res.error or 'N/A'}\n"
                )
                self._dead_fp.flush()

    def close(self) -> None:
        with self._lock:
            self._active_fp.close()
            self._dead_fp.close()


def save_sorted_results(results: list[CheckResult], results_dir: Path) -> dict[str, int]:
    """Sort checked cookie files into results/active/<plan>/ and results/dead/."""
    writer = StreamingResultWriter(results_dir)
    try:
        for res in results:
            writer.write(res)
        return dict(writer.plan_counts)
    finally:
        writer.close()


def format_human(result: CheckResult) -> str:
    """Format a CheckResult for human-readable terminal output."""
    badge = "[VALID]" if result.valid else "[INVALID]"
    parts = [f"{badge} {result.source} ({result.status})"]
    if result.plan:
        parts.append(f"plan={result.plan}")
    if result.email:
        parts.append(f"email={result.email}")
    if result.expires:
        parts.append(f"expires={result.expires}")
    if result.error:
        parts.append(f"reason={result.error}")
    return " | ".join(parts)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fast multi-threaded ChatGPT cookie checker."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Cookie file(s) or directory of cookie files to check.",
    )
    parser.add_argument(
        "-c",
        "--cookie-string",
        help="Raw Cookie header string to check directly.",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=16,
        help="Number of concurrent worker threads (default: 16).",
    )
    parser.add_argument(
        "--proxy",
        help="Optional HTTP/HTTPS/SOCKS proxy URL (e.g. http://127.0.0.1:8080).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Request timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print results as JSON.",
    )
    parser.add_argument(
        "--valid-out",
        help="Optional file path to write paths/sources of valid cookies (one per line).",
    )
    parser.add_argument(
        "--results-dir",
        help="Optional directory to sort results into active/<plan>/ and dead/.",
    )
    parser.add_argument(
        "--free-proxies",
        action="store_true",
        help="Fetch and rotate free open-source GitHub proxies when checking.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.paths and not args.cookie_string:
        parser.error("Provide at least one cookie file/directory or --cookie-string.")

    results: list[CheckResult] = []

    if args.cookie_string:
        try:
            cookies, expired_locally = load_cookies_from_text(args.cookie_string)
            results.append(
                check_cookie_session(
                    cookies,
                    "<cookie-string>",
                    timeout=args.timeout,
                    proxy=args.proxy,
                    expired_locally=expired_locally,
                )
            )
        except Exception as exc:
            results.append(
                CheckResult(
                    source="<cookie-string>",
                    valid=False,
                    status="parse_error",
                    error=str(exc),
                )
            )

    proxy_pool = build_free_proxy_pool() if args.free_proxies else None
    results_dir = Path(args.results_dir) if args.results_dir else None

    targets = collect_targets(args.paths)
    if targets:
        results.extend(
            check_files_parallel(
                targets,
                workers=args.workers,
                timeout=args.timeout,
                proxy=args.proxy,
                proxy_pool=proxy_pool,
                results_dir=results_dir,
            )
        )

    if args.valid_out:
        valid_sources = [r.source for r in results if r.valid]
        Path(args.valid_out).write_text(
            "\n".join(valid_sources) + ("\n" if valid_sources else ""),
            encoding="utf-8",
        )

    if results_dir and args.cookie_string and not targets:
        save_sorted_results(results, results_dir)

    if args.json_output:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for res in results:
            print(format_human(res))

    return 0 if results and all(r.valid for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
