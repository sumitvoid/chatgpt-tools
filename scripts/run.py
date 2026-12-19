#!/usr/bin/env python3
"""Interactive Terminal UI for ChatGPT Tools (multi-threaded cookie checker)."""

from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
DEFAULT_COOKIES_DIR = ROOT_DIR / "cookies"
DEFAULT_RESULTS_DIR = ROOT_DIR / "results"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_chatgpt_cookies import (  # noqa: E402
    CheckResult,
    check_cookie_session,
    check_files_parallel,
    collect_targets,
    load_cookies_from_text,
    normalize_plan_name,
)
from proxy_pool import ProxyPool, build_free_proxy_pool  # noqa: E402

# Truecolor ANSI palette (ChatGPT Emerald #10A37F)
EMERALD = "\033[38;2;16;163;127m"
GREEN = "\033[38;2;0;230;118m"
RED = "\033[38;2;255;82;82m"
YELLOW = "\033[38;2;255;210;50m"
CYAN = "\033[38;2;56;189;248m"
WHITE = "\033[1;97m"
GRAY = "\033[90m"
BOLD = "\033[1m"
RESET = "\033[0m"

SPINNER_FRAMES = ("⢀", "⢠", "⢰", "⢸", "⢹", "⢻", "⢿", "⣿", "⣷", "⣧", "⣇", "⡇")


def _is_tty() -> bool:
    return sys.stdout.isatty()


def clear_screen() -> None:
    if _is_tty():
        sys.stdout.write("\033[3J\033[2J\033[H")
        sys.stdout.flush()


def print_banner(workers: int, timeout: float, proxy: str | None) -> None:
    clear_screen()
    print()
    print(f"  {EMERALD}{BOLD} ██████╗██╗  ██╗ █████╗ ████████╗ ██████╗ ██████╗ ████████╗{RESET}")
    print(f"  {EMERALD}{BOLD}██╔════╝██║  ██║██╔══██╗╚══██╔══╝██╔════╝ ██╔══██╗╚══██╔══╝{RESET}")
    print(f"  {EMERALD}{BOLD}██║     ███████║███████║   ██║   ██║  ███╗██████╔╝   ██║   {RESET}")
    print(f"  {EMERALD}{BOLD}██║     ██╔══██║██╔══██║   ██║   ██║   ██║██╔═══╝    ██║   {RESET}")
    print(f"  {EMERALD}{BOLD}╚██████╗██║  ██║██║  ██║   ██║   ╚██████╔╝██║        ██║   {RESET}")
    print(f"  {EMERALD}{BOLD} ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝        ╚═╝   {RESET}")
    print()
    proxy_label = proxy if proxy else "None"
    print(
        f"  {WHITE}ChatGPT Tools{RESET} {GRAY}(Multi-Threaded Cookie Checker){RESET}"
    )
    print(
        f"  {GRAY}Workers: {WHITE}{workers}{GRAY}  |  Timeout: {WHITE}{timeout}s"
        f"{GRAY}  |  Proxy: {WHITE}{proxy_label}{RESET}"
    )
    print(f"  {GRAY}{'─' * 60}{RESET}\n")


PLAN_DISPLAY_ORDER = (
    ("chatgpt_free", "ChatGPT Free"),
    ("chatgpt_go", "ChatGPT Go"),
    ("chatgpt_plus", "ChatGPT Plus"),
    ("chatgpt_pro", "ChatGPT Pro"),
    ("chatgpt_team", "ChatGPT Team"),
    ("chatgpt_enterprise", "ChatGPT Enterprise"),
    ("chatgpt_edu", "ChatGPT Edu"),
    ("unknown", "Unknown"),
)


def _build_active_summary_box(
    active_total: int,
    plan_counts: dict[str, int],
) -> list[str]:
    """Build a line-by-line box showing only active cookies and per-plan counts."""
    inner_width = 48
    title = " Active Cookies Summary "
    top = f"  {EMERALD}┌─{WHITE}{title}{EMERALD}{'─' * (inner_width - len(title) - 1)}┐{RESET}"
    divider = f"  {EMERALD}│{GRAY} {'─' * (inner_width - 2)} {EMERALD}│{RESET}"
    bottom = f"  {EMERALD}└{'─' * inner_width}┘{RESET}"

    def _box_line(plain_text: str, colored_text: str) -> str:
        pad = max(0, inner_width - 2 - len(plain_text))
        return f"  {EMERALD}│{RESET} {colored_text}{' ' * pad} {EMERALD}│{RESET}"

    lines = [
        top,
        _box_line(
            f"{'Total Active':<18} : {active_total}",
            f"{WHITE}{'Total Active':<18}{RESET} : {GREEN}{BOLD}{active_total}{RESET}",
        ),
        divider,
    ]

    ordered_keys = [k for k, _ in PLAN_DISPLAY_ORDER]
    extra_keys = sorted(k for k in plan_counts if k not in ordered_keys)
    items: list[tuple[str, int]] = [
        (label, plan_counts.get(key, 0)) for key, label in PLAN_DISPLAY_ORDER
    ]
    for key in extra_keys:
        items.append((f"ChatGPT {key.removeprefix('chatgpt_').title()}", plan_counts[key]))

    for label, count in items:
        plain_row = f"{label:<18} : {count}"
        count_color = GREEN if count > 0 else GRAY
        colored_row = f"{WHITE if count > 0 else GRAY}{label:<18}{RESET} : {count_color}{count}{RESET}"
        lines.append(_box_line(plain_row, colored_row))

    lines.append(bottom)
    return lines


def _render_live_ui(
    done: int,
    total: int,
    active_count: int,
    plan_counts: dict[str, int],
    started_at: float,
    frame_idx: int,
    prev_lines: int,
) -> int:
    elapsed = max(0.001, time.perf_counter() - started_at)
    rate = done / elapsed
    pct = int((done / total) * 100) if total else 100
    bar_width = 24
    filled = int((done / total) * bar_width) if total else bar_width
    bar = f"{EMERALD}{'█' * filled}{GRAY}{'░' * (bar_width - filled)}{RESET}"
    spinner = SPINNER_FRAMES[frame_idx % len(SPINNER_FRAMES)]

    progress_line = (
        f"  {EMERALD}{BOLD}{spinner}{RESET} [{bar}] "
        f"{WHITE}{done}/{total}{RESET} ({pct}%) "
        f"{GRAY}|{RESET} {GREEN}Active: {active_count}{RESET} "
        f"{GRAY}|{RESET} {CYAN}{rate:.1f}/s{RESET}"
    )
    box_lines = _build_active_summary_box(active_count, plan_counts)
    all_lines = [progress_line, "", *box_lines]

    if prev_lines > 0:
        sys.stdout.write(f"\033[{prev_lines}A")
    sys.stdout.write("\r\033[J" + "\n".join(all_lines) + "\n")
    sys.stdout.flush()
    return len(all_lines)


def _print_result_line(res: CheckResult) -> None:
    name = Path(res.source).name if res.source != "<cookie-string>" else res.source
    if res.valid:
        badge = f"{GREEN}{BOLD}[✓ ACTIVE]{RESET}"
        plan_tag = f"{EMERALD}[{res.plan or 'unknown'}]{RESET}"
        info = f"{WHITE}{res.email or 'active session'}{RESET} {plan_tag}"
        if res.expires:
            info += f" {GRAY}(exp: {res.expires[:10]}){RESET}"
        print(f"  {badge}  {name:<28} {info} {GRAY}{res.elapsed_ms}ms{RESET}")
    elif res.status in ("cloudflare_blocked", "rate_limited"):
        badge = f"{YELLOW}{BOLD}[! BLOCKED]{RESET}"
        print(
            f"  {badge} {name:<28} {YELLOW}{res.status}{RESET} "
            f"{GRAY}- {res.error or ''}{RESET}"
        )
    else:
        badge = f"{RED}{BOLD}[✗ DEAD]{RESET}"
        print(
            f"  {badge}    {name:<28} {GRAY}{res.status}"
            f"{f' - {res.error}' if res.error else ''}{RESET}"
        )


def _maybe_build_proxy_pool(use_free_proxies: bool) -> ProxyPool | None:
    if not use_free_proxies:
        return None
    print(f"  {EMERALD}[*]{RESET} Fetching & testing free GitHub proxies...")
    pool = build_free_proxy_pool()
    if pool.size() > 0:
        print(f"  {GREEN}[✓]{RESET} Loaded {WHITE}{pool.size()}{RESET} working free proxies\n")
        return pool
    print(f"  {YELLOW}[!]{RESET} No working free proxies found; continuing direct.\n")
    return None


def run_batch_check(
    targets: list[Path],
    *,
    workers: int,
    timeout: float,
    proxy: str | None,
    use_free_proxies: bool = False,
) -> list[CheckResult]:
    if not targets:
        print(f"  {YELLOW}[!] No cookie files found to check.{RESET}\n")
        return []

    proxy_pool = _maybe_build_proxy_pool(use_free_proxies) if not proxy else None

    # Ensure results/active and results/dead exist immediately when checking starts
    (DEFAULT_RESULTS_DIR / "active").mkdir(parents=True, exist_ok=True)
    (DEFAULT_RESULTS_DIR / "dead").mkdir(parents=True, exist_ok=True)

    total = len(targets)
    print(
        f"  {EMERALD}[*]{RESET} Checking {WHITE}{total}{RESET} cookie file(s) "
        f"with {WHITE}{min(workers, total)}{RESET} worker thread(s) "
        f"{GRAY}(streaming to results/){RESET}...\n"
    )

    lock = threading.Lock()
    stats: dict[str, int] = {"valid": 0, "frame": 0, "prev_lines": 0}
    plan_counts: dict[str, int] = {}
    started_at = time.perf_counter()
    last_draw = [0.0]

    def on_result(res: CheckResult, done: int, total_count: int) -> None:
        with lock:
            if res.valid:
                stats["valid"] += 1
                plan_key = normalize_plan_name(res.plan)
                plan_counts[plan_key] = plan_counts.get(plan_key, 0) + 1
            stats["frame"] += 1
            now = time.perf_counter()
            if _is_tty() and (done == total_count or now - last_draw[0] >= 0.08):
                last_draw[0] = now
                stats["prev_lines"] = _render_live_ui(
                    done,
                    total_count,
                    stats["valid"],
                    plan_counts,
                    started_at,
                    stats["frame"],
                    stats["prev_lines"],
                )

    results = check_files_parallel(
        targets,
        workers=workers,
        timeout=timeout,
        proxy=proxy,
        proxy_pool=proxy_pool,
        results_dir=DEFAULT_RESULTS_DIR,
        on_result=on_result,
    )
    elapsed = time.perf_counter() - started_at

    if _is_tty() and stats["prev_lines"] > 0:
        sys.stdout.write(f"\033[{stats['prev_lines']}A\r\033[J")
        sys.stdout.flush()

    valid_count = sum(1 for r in results if r.valid)
    rate = len(results) / max(0.001, elapsed)

    print()
    for line in _build_active_summary_box(valid_count, plan_counts):
        print(line)
    print(
        f"  {CYAN}Completed {len(results)} in {elapsed:.2f}s ({rate:.1f}/s){RESET}"
    )
    print(
        f"  {GREEN}[✓]{RESET} Sorted into "
        f"{WHITE}{DEFAULT_RESULTS_DIR / 'active'}{RESET} & "
        f"{WHITE}{DEFAULT_RESULTS_DIR / 'dead'}{RESET}"
    )
    print()
    return results


def interactive_loop(
    workers: int,
    timeout: float,
    proxy: str | None,
    use_free_proxies: bool = False,
) -> int:
    DEFAULT_COOKIES_DIR.mkdir(parents=True, exist_ok=True)

    while True:
        proxy_display = proxy or ("Free GitHub Proxies" if use_free_proxies else None)
        print_banner(workers, timeout, proxy_display)
        cookie_count = len(collect_targets([str(DEFAULT_COOKIES_DIR)]))

        print(
            f"  {EMERALD}[1]{RESET} Check all cookies in {WHITE}cookies/{RESET} "
            f"{GRAY}({cookie_count} file{'s' if cookie_count != 1 else ''} found){RESET}"
        )
        print(f"  {EMERALD}[2]{RESET} Check a specific file or folder")
        print(f"  {EMERALD}[3]{RESET} Check a raw Cookie string")
        print(f"  {EMERALD}[4]{RESET} Settings (workers / timeout / proxy / free proxies)")
        print(f"  {GRAY}[0]{RESET} Exit\n")

        try:
            choice = input(f"  {EMERALD}>{RESET} Select option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n")
            return 0

        print()
        if choice == "1":
            targets = collect_targets([str(DEFAULT_COOKIES_DIR)])
            run_batch_check(
                targets,
                workers=workers,
                timeout=timeout,
                proxy=proxy,
                use_free_proxies=use_free_proxies,
            )
            input(f"  {GRAY}Press Enter to continue...{RESET}")
        elif choice == "2":
            raw_path = input(f"  {EMERALD}>{RESET} Enter file or folder path: ").strip()
            if raw_path:
                targets = collect_targets([raw_path])
                run_batch_check(
                    targets,
                    workers=workers,
                    timeout=timeout,
                    proxy=proxy,
                    use_free_proxies=use_free_proxies,
                )
            input(f"  {GRAY}Press Enter to continue...{RESET}")
        elif choice == "3":
            raw_cookie = input(f"  {EMERALD}>{RESET} Paste Cookie string: ").strip()
            if raw_cookie:
                try:
                    cookies, expired_locally = load_cookies_from_text(raw_cookie)
                    res = check_cookie_session(
                        cookies,
                        "<cookie-string>",
                        timeout=timeout,
                        proxy=proxy,
                        expired_locally=expired_locally,
                    )
                    _print_result_line(res)
                except Exception as exc:
                    print(f"  {RED}[✗] Parse error:{RESET} {exc}")
            print()
            input(f"  {GRAY}Press Enter to continue...{RESET}")
        elif choice == "4":
            w_in = input(f"  Workers [{workers}]: ").strip()
            if w_in.isdigit() and int(w_in) > 0:
                workers = int(w_in)
            t_in = input(f"  Timeout seconds [{timeout}]: ").strip()
            if t_in:
                try:
                    val = float(t_in)
                    if val > 0:
                        timeout = val
                except ValueError:
                    pass
            p_in = input(
                f"  Proxy URL (or 'none' to clear) [{proxy or 'none'}]: "
            ).strip()
            if p_in.lower() == "none":
                proxy = None
            elif p_in:
                proxy = p_in
            fp_in = input(
                f"  Use free GitHub proxies? (y/n) [{'y' if use_free_proxies else 'n'}]: "
            ).strip().lower()
            if fp_in in ("y", "yes"):
                use_free_proxies = True
            elif fp_in in ("n", "no"):
                use_free_proxies = False
        elif choice == "0":
            return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ChatGPT Tools - Fast multi-threaded cookie checker UI."
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Immediately check all files in chatgpt-tools/cookies/ and exit.",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=16,
        help="Number of concurrent worker threads (default: 16).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Request timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--proxy",
        help="Optional HTTP/HTTPS/SOCKS proxy URL.",
    )
    parser.add_argument(
        "--free-proxies",
        action="store_true",
        help="Fetch and rotate free open-source GitHub proxies.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.auto:
        proxy_display = args.proxy or ("Free GitHub Proxies" if args.free_proxies else None)
        print_banner(args.workers, args.timeout, proxy_display)
        targets = collect_targets([str(DEFAULT_COOKIES_DIR)])
        results = run_batch_check(
            targets,
            workers=args.workers,
            timeout=args.timeout,
            proxy=args.proxy,
            use_free_proxies=args.free_proxies,
        )
        return 0 if results and all(r.valid for r in results) else 1

    return interactive_loop(
        args.workers,
        args.timeout,
        args.proxy,
        use_free_proxies=args.free_proxies,
    )


if __name__ == "__main__":
    sys.exit(main())
