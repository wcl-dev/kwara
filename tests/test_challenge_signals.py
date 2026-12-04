"""An interstitial the capture does not recognise is saved as if it were the page.

On 2026-12-02 two sites in one case answered a headless capture with an
origin-side JavaScript check written in Simplified Chinese: the title read
"请稍候…" and the body "正在验证您的请求，请稍候…". `_CF_SIGNALS` only knew the
Traditional "請稍候", so the worker neither waited for the check to clear nor
retried it. Both rows were recorded with capture_status "ok" while their
page.html held nothing but the interstitial, and every tracking ID on the real
page was missing from the case. Opened by hand, the same check clears by itself
within a few seconds, which is exactly what the wait loop is for.

The page puts its only early marker in <title>; the body sentence sits after a
long <style> block, past the 5000 bytes `_is_cf_blocked` reads. The title is
anchored on purpose: a bare "请稍候" also appears in ordinary loading text on
Simplified Chinese news pages, and a false positive costs a real capture.
"""
from __future__ import annotations

import os
import sys

from kwara import snapshots

WORKER_DIR = os.path.dirname(os.path.abspath(snapshots.__file__))
sys.path.insert(0, WORKER_DIR)
import _snapshot_worker as worker  # noqa: E402


def _page(title: str, body: str, style_bytes: int = 6000) -> str:
    style = "body{margin:0}" + " " * style_bytes
    return (f"<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{title}</title><style>{style}</style></head>"
            f"<body>{body}</body></html>")


def test_a_simplified_chinese_check_is_recognised_by_its_title():
    html = _page("请稍候…", "<p>正在验证您的请求，请稍候…</p>")
    assert html.find("正在验证您的请求") > 5000, "fixture must mirror the real layout"
    assert worker._is_cf_blocked(html)


def test_the_body_sentence_is_recognised_when_it_comes_early():
    html = _page("安全检查", "<p>正在验证您的请求，请稍候…</p>", style_bytes=0)
    assert worker._is_cf_blocked(html)


def test_loading_text_on_an_ordinary_page_is_not_a_challenge():
    html = _page("新闻首页 - 示例站", "<div class='loading'>加载中，请稍候…</div>",
                 style_bytes=0)
    assert not worker._is_cf_blocked(html)


def test_the_traditional_chinese_signal_still_matches():
    html = _page("請稍候...", "<p>正在執行安全驗證</p>", style_bytes=0)
    assert worker._is_cf_blocked(html)


# ---------------------------------------------------------------------------
# A firewall denial is not a challenge, and is not a capture of the site
# ---------------------------------------------------------------------------

def _denial() -> str:
    return ("<!DOCTYPE html><html lang='en-US'><head>"
            "<title>Attention Required! | Cloudflare</title></head><body>"
            "<h1>Sorry, you have been blocked</h1>"
            "<h2>You are unable to access blocked-site.example</h2>"
            "<p>This website is using a security service to protect itself "
            "from online attacks.</p></body></html>")


def test_a_denial_page_is_recognised():
    assert worker._is_cf_denied(_denial())
    assert worker._is_cf_denied(
        "<html><head><title>Access denied</title></head><body>"
        "The owner of this website has banned your access. "
        "blocked-site.example used Cloudflare to restrict access</body></html>")


def test_a_denial_is_not_a_challenge():
    """Challenges drive waits, a backoff and a headed retry. None of them can
    get past a refusal, so a denial must not look like one."""
    assert not worker._is_cf_blocked(_denial())


def test_an_ordinary_page_is_not_a_denial():
    html = _page("Site news", "<p>Attention required: road closed.</p>"
                              "<p>The account has been blocked by its owner.</p>")
    assert not worker._is_cf_denied(html)
    assert not worker._is_cf_denied(_page("请稍候…", "<p>正在验证您的请求，请稍候…</p>"))


def test_a_denial_with_files_on_disk_is_not_recorded_as_ok():
    """The page renders, so a screenshot and HTML exist. That used to be
    enough for `ok` — a capture of a site nobody had seen."""
    status, detail = snapshots._derive_capture_status(
        worker.CF_DENIED_NOTE, ss_ok=True, html_ok=True, used_wayback=False)
    assert status == snapshots.CAPTURE_CF
    assert detail == worker.CF_DENIED_NOTE
    assert "cf_blocked" in worker.CF_DENIED_NOTE   # also what the archive fallback keys on
