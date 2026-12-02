"""kwara MCP server — the agent-facing surface.

A deliberately thin wrapper: every tool builds an argparse-style namespace and
calls the matching `cmd_*` function in cli.py. There is no analysis logic
here, so the MCP tools and the CLI cannot drift apart — fix a bug once and
both surfaces get it.

Run it:
    python -m kwara.mcp_server

Register it with Claude Code:
    claude mcp add kwara -- /path/to/.venv/bin/python -m kwara.mcp_server

Some CLI commands are deliberately NOT exposed, and `_WITHHELD` below is the
list. It is enforced: test_mcp_dispatch asserts every `cmd_*` in cli.py is
either wrapped here or named there with a reason. Until 2026-08-11 this prose
claimed three exclusions while eleven commands were actually missing — the
"cannot drift" contract had drifted, silently, which is the only way it can.

  • **Deleting a case.** It destroys evidence files irreversibly. An agent
    should never be one tool call away from that; use the CLI.
  • **Unbounded snapshot capture.** Playwright captures take minutes and can
    hit dozens of live scam sites. `capture_snapshots` requires an explicit
    limit so a single tool call can't turn into an hour-long crawl.
  • **Unbounded candidate screening.** `screen_candidates` contacts every
    candidate directly, and a sweep list runs to five figures. Same reasoning
    as snapshots: it is capped per call so an agent cannot start a ten-thousand
    site sweep unattended. Larger runs belong in the CLI, with a human there.
  • **Writing recovered captures into the database.** `reconcile_evidence`
    reports and dry-runs; `--apply` is CLI-only. It writes rows into an
    evidence database on the strength of what a directory looks like, and that
    is a judgement a person signs for.
  • **The individual passes inside `run attribute`.** scan, ads.txt, cloaking
    and intel are steps of one pass that is exposed whole. Driving them
    separately produces half-attributed scan_runs that read as complete.
  • **Third-party corroboration.** `run corroborate` sends the URL under
    investigation to Wayback and urlscan, which publishes the fact that it is
    being investigated. That belongs to a human who has decided to disclose.
  • **Rewriting stored evidence.** `scan_investigator_ip` reports where the
    analyst's own address sits in old captures; `--redact` is CLI-only. The
    rewrite is benign — the address is never evidence — but it changes bytes
    a timestamp may already bind, and a person decides that.
"""
import argparse
import importlib.metadata
import os
import sys
from collections.abc import Callable
from typing import Any


from . import cli

# CLI command → why an agent does not get it. Enforced by test_mcp_dispatch.
_WITHHELD = {
    "cmd_case_delete": "destroys evidence files irreversibly",
    "cmd_run_scan": "a step inside run attribute, which is exposed whole",
    "cmd_run_adstxt": "a step inside run attribute, which is exposed whole",
    "cmd_run_cloaking": "a step inside run attribute, which is exposed whole",
    "cmd_run_intel": "a step inside run attribute, which is exposed whole",
    "cmd_run_corroborate": "discloses the investigation to third parties",
    "cmd_discover_publicwww": "discloses which fingerprint is being hunted to a third party",
    "cmd_evidence_net_ids": "one-off backfill for captures predating the column; "
                            "new captures derive it at capture time",
}

# The 26 tools below are collected here and handed to the SDK only when the
# server is actually built. Importing this module therefore works without the
# optional [agent] extra, which matters because the previous import-time
# SystemExit took down pytest's entire collection -- including the 750-odd
# tests that never touch MCP -- and SystemExit derives from BaseException, so
# it surfaced as INTERNALERROR rather than as a failing test.
_TOOL_FUNCTIONS: list[Callable[..., Any]] = []


def _tool() -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Collect a tool. Returns the function untouched, so every tool stays an
    ordinary callable for the CLI-parity tests and for `inspect.getsource`."""
    def register(fn: Callable[..., Any]) -> Callable[..., Any]:
        _TOOL_FUNCTIONS.append(fn)
        return fn
    return register


class _MCPUnavailable(RuntimeError):
    """The SDK could not be loaded. Raised where a caller can still react."""


def _mcp_diagnostic(exc: ImportError) -> str:
    """Say which of the three situations this is, rather than assuming one.

    The guard this replaces reported every ImportError as the 2.0 rename, so
    a broken transitive dependency inside a perfectly correct 2.x install was
    described as a version conflict and sent its owner to reinstall the SDK.
    """
    try:
        version = importlib.metadata.version("mcp")
    except importlib.metadata.PackageNotFoundError:
        version = None

    if version is None:
        return ("The MCP SDK is not installed. Run:\n"
                "    python -m pip install -r requirements-agent.txt")
    if version.split(".", 1)[0] != "2":
        return (f"kwara needs mcp 2.x, and mcp {version} is installed: "
                "MCPServer was called FastMCP before 2.0. Run:\n"
                "    python -m pip install -r requirements-agent.txt\n"
                "or install 'mcp>=2,<3' directly.")
    return (f"mcp {version} is installed and is the right major version, but "
            f"MCPServer could not be imported: {exc}. The MCP install is "
            "probably incomplete -- reinstall it.")


def _build_server() -> Any:
    """Import the SDK and register every collected tool. Raises
    _MCPUnavailable rather than exiting, so importers keep control."""
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError as exc:
        raise _MCPUnavailable(_mcp_diagnostic(exc)) from exc

    server = MCPServer("kwara")
    for fn in _TOOL_FUNCTIONS:
        server.add_tool(fn)
    return server


def _call(fn, **kwargs):
    """Invoke a cli.cmd_* function with a synthesised argument namespace."""
    ns = argparse.Namespace(**{**cli._GLOBAL_DEFAULTS, **kwargs})
    return fn(ns)


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

@_tool()
def list_cases(db: str | None = None) -> list[dict]:
    """List every investigation case with its URL and scan counts."""
    return _call(cli.cmd_case_list, db=db)


@_tool()
def create_case(
    title: str,
    description: str = "",
    locale_preset: str | None = None,
    db: str | None = None,
) -> dict:
    """Open a new case.

    `locale_preset` (tw/us/uk/jp/kr/de) sets the browser locale and timezone
    used for screenshots, so captures show what a victim in that region
    actually saw rather than what the analyst's machine renders. Set it when
    the victim's region is known — geo-cloaked pages serve different content
    per region and getting this wrong makes the evidence misleading.
    """
    return _call(cli.cmd_case_new, title=title, description=description,
                 locale_preset=locale_preset, locale=None, timezone=None, db=db)


@_tool()
def case_status(case: int, db: str | None = None) -> dict:
    """Case detail plus progress counts: URLs, scanned, unscanned, pending snapshots."""
    return _call(cli.cmd_case_show, case=case, db=db)


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

@_tool()
def ingest_urls(
    case: int,
    urls: list[str],
    platform: str = "",
    permalink: str = "",
    actor: str = "",
    posted_at: str = "",
    message: str | None = None,
    db: str | None = None,
) -> dict:
    """Add suspicious URLs to a case.

    Pass `message` instead of `urls` to ingest a whole post body — URLs are
    extracted from it, and the original text is retained as provenance.
    """
    return _call(cli.cmd_ingest_url, case=case, urls=urls, message=message,
                 platform=platform, permalink=permalink, actor=actor,
                 posted_at=posted_at, db=db)


@_tool()
def run_attribution(case: int, force: bool = False, db: str | None = None) -> dict:
    """Cheap attribution pass over every un-scanned URL in the case.

    Follows redirect chains, fetches static HTML for embedded tracking IDs,
    pulls ads.txt, and enriches WHOIS/ASN — no browser, so it takes seconds
    per URL rather than minutes. This is the right first step: it populates
    the operator-clustering signals so groups and the relationship graph
    appear without the heavy capture step.

    Caveat worth passing on to the user: only STATIC, HTML-embedded tracking
    IDs are visible here. IDs injected by JavaScript (e.g. GA4 loaded through
    GTM) need capture_snapshots. Finding few or zero groups after this does
    NOT prove the domains are unrelated.
    """
    return _call(cli.cmd_run_attribute, case=case, force=force, db=db, quiet=True)


@_tool()
def capture_snapshots(case: int, limit: int = 5, db: str | None = None) -> dict:
    """Capture full evidence for pending URLs: screenshot, HTML, and HAR.

    Slow (Playwright, roughly a minute per URL) and it visits live sites, so
    `limit` is required and defaults to 5. Call it repeatedly to work through
    a backlog rather than asking for a large batch in one go. Uses the case's
    victim locale automatically.
    """
    limit = max(1, min(int(limit), 25))
    return _call(cli.cmd_run_snapshot, case=case, scan_run=None,
                 limit=limit, db=db, quiet=True)


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

@_tool()
def insights(case: int, lang: str = "en", db: str | None = None) -> dict:
    """Rule-based case summary: headline, findings, risk flags, and evidence gaps."""
    _set_lang(lang)
    return _call(cli.cmd_analyze_insights, case=case, db=db)


@_tool()
def clusters(case: int, db: str | None = None) -> dict:
    """Operator groups and the shared signals linking domains together.

    Groups are formed from hard signals — the same tracking ID, TLS
    certificate, or ads.txt account across domains. Weak links are reported
    separately and should not be presented as proof of common control.
    """
    return _call(cli.cmd_analyze_clusters, case=case, db=db)


@_tool()
def narrative(case: int, db: str | None = None) -> dict:
    """Plain-prose verdict with the reasoning behind it. Output is Traditional Chinese."""
    return _call(cli.cmd_analyze_narrative, case=case, db=db)


@_tool()
def relationship_graph(
    case: int,
    out: str,
    group: int | None = None,
    fmt: str = "svg",
    db: str | None = None,
) -> dict:
    """Write the operator relationship graph to a file and return its path.

    `fmt` svg/png/pdf needs the graphviz `dot` binary installed; `dot` writes
    the raw DOT source and always works. An empty graph is a real finding
    ("these sites share nothing"), not an error — check the `note` field.
    """
    return _call(cli.cmd_analyze_graph, case=case, group=group, out=out,
                 format=fmt, include_dot=False, db=db)


# ---------------------------------------------------------------------------
# Cross-case index
# ---------------------------------------------------------------------------

@_tool()
def index_case(case: int, db: str | None = None, index_db: str | None = None) -> dict:
    """Add this case's signals to the central cross-case index."""
    return _call(cli.cmd_index_build, case=case, db=db, index_db=index_db)


@_tool()
def lookup_signal(
    value: str,
    signal_type: str | None = None,
    index_db: str | None = None,
) -> dict:
    """Find every indexed case a signal value appears in — a tracking ID, cert serial, ASN, ads.txt account."""
    return _call(cli.cmd_index_lookup, value=value, type=signal_type, index_db=index_db)


@_tool()
def operator_cross_links(index_db: str | None = None) -> dict:
    """Third-party endpoints that are THEMSELVES investigated landing domains.

    The sharpest read on endpoint data and the only one needing no threshold.
    Most endpoints are ad-tech a page happened to load, and rarity cannot
    separate that from operator infrastructure — in an all-suspect corpus a DSP
    one page called looks as rare as a private asset host. This asks a
    yes/no question instead: does this host also appear as a domain under
    investigation? If a landing page fetches resources from one that does, the
    two are wired together whatever their ads.txt says.
    """
    return _call(cli.cmd_index_crosslinks, index_db=index_db)


@_tool()
def recurring_signals(min_cases: int = 2, index_db: str | None = None) -> dict:
    """Signals that resurface across separate investigations — the same operator showing up again."""
    return _call(cli.cmd_index_recurring, min_cases=min_cases, index_db=index_db)


@_tool()
def cross_case_clusters(
    cases: list[int] | None = None,
    db: str | None = None,
    index_db: str | None = None,
) -> dict:
    """Operator groups across several cases, read from the cross-case index.

    Same rules as `clusters` for one case: a shared tracking ID, certificate
    or verified ads.txt file BINDS domains into a group; a shared hosting
    address or network, GTM container, header value or ads.txt account only
    LINKS them (相關未證實) and never merges groups. `cases` are case ids in
    `db`; omit them to cover every indexed case. A case not yet indexed is
    listed under scope.missing_cases — run `index_case` for it first.
    """
    return _call(cli.cmd_index_clusters, case=cases, db=db, index_db=index_db)


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@_tool()
def list_evidence(case: int | None = None, domain: str | None = None,
                  db: str | None = None) -> dict:
    """Where a domain's captured evidence sits on disk, with existence checks.

    The capture store is keyed by scan_run_id — `data/snapshots/7/2026…_9fd1/`
    — so the filesystem alone cannot say which domain a directory holds. Pass
    `domain` to find every capture for a site across all cases, or `case` for
    one investigation; at least one is required, because without a filter the
    answer is the whole store.

    `missing_screenshot_files` counts rows whose file the database references
    but which are no longer on disk — a chain-of-custody gap worth raising.
    """
    return _call(cli.cmd_evidence_list, case=case, domain=domain, db=db)


@_tool()
def scan_investigator_ip(case: int | None = None, domain: str | None = None,
                         ip: list[str] | None = None, db: str | None = None) -> dict:
    """Find the analyst's own IP address echoed into stored captures.

    Third-party ad responses send the visitor's address back — `cip`,
    `x-client-ip`, `x-forwarded-for`, `custom-connecting-ip`, `auip=` — and the
    HAR records every one of them, so a store captured before capture-time
    redaction existed carries the address on most pages that showed an ad (582
    files across 19 cases on one live store). Captures made now are scanned
    and cleaned as they are recorded; this tool is for the backlog.

    It discovers addresses from the echo positions, then re-scans every byte
    of each file for the discovered values, so an address that also landed in
    a body or a query string is counted. `ip` adds addresses you already know
    are the analyst's. `screenshots_to_check` lists captures whose page body
    printed an address: pixels cannot be scanned, so look at those by eye.

    This tool only reports. Removing the address is
    `kwara evidence ip-scan --redact` at the CLI, which keeps the original
    bytes beside each file so an existing timestamp still verifies.
    """
    return _call(cli.cmd_evidence_ip_scan, case=case, domain=domain,
                 ip=list(ip or []), redact=False, no_backup=False, db=db)


@_tool()
def reconcile_evidence(attach: bool = False, include_partial: bool = False,
                       also_db: list[str] | None = None, limit: int = 20,
                       db: str | None = None) -> dict:
    """Find captures on disk that no database knows about, and optionally
    reconstruct their rows.

    This is the only check that runs disk → database. Everything else starts
    from a row and asks whether its file survived, so nothing else can see a
    capture the database has forgotten — on one live store that was 12,873
    directories holding 1.2 GB of real evidence from open cases.

    Read `safe` first. It is false when a database that might own these
    captures could not be read, and then every "orphan" here is provisional —
    do not act on the list, and never propose deleting anything from it.

    `attach` is always a DRY RUN from this tool: it reports what would be
    reconstructed and why the rest was refused. Writing needs
    `kwara evidence reconcile --attach --apply` at the CLI, because attaching
    binds a directory to a scan_run on circumstantial grounds and a person
    signs for that.

    `include_partial` also considers directories holding only a page body (no
    screenshot, no HAR). Those are real evidence when the browser-free pass
    wrote them and test debris when a test did, so the default declines to
    guess.
    """
    return _call(cli.cmd_evidence_reconcile, attach=attach, apply=False,
                 force=False, include_partial=include_partial,
                 also_db=list(also_db or []), limit=limit, db=db)


@_tool()
def describe_evidence(case: int | None = None, db: str | None = None) -> dict:
    """Write a capture.json caption into each capture directory.

    The store is keyed by scan_run_id, so a directory alone does not say which
    domain, case or URL it belongs to. This backfills that from the database
    so the evidence remains readable by someone who only has the files.
    """
    return _call(cli.cmd_evidence_describe, case=case, dry_run=False, db=db)


@_tool()
def browse_evidence(out: str, case: int | None = None,
                    domain: str | None = None, db: str | None = None) -> dict:
    """Build a domain-keyed symlink tree over the capture store at `out`.

    Nothing is copied and the tree can be rebuilt at will; it exists so a file
    manager can walk the evidence by domain instead of by scan_run id.
    """
    return _call(cli.cmd_evidence_browse, out=out, case=case, domain=domain,
                 db=db)


@_tool()
def ingest_csv(case: int, file: str, db: str | None = None) -> dict:
    """Ingest a CSV of messages/URLs into a case, one scan target per row."""
    return _call(cli.cmd_ingest_csv, case=case, file=file, db=db)


@_tool()
def set_case_locale(case: int, locale_preset: str | None = None,
                    locale: str | None = None, timezone: str | None = None,
                    db: str | None = None) -> dict:
    """Set the browser locale and timezone a case's captures render under.

    Captures must reproduce what the victim would have seen; a geo-cloaked
    page shows something else entirely to an analyst's default locale, and the
    screenshot then supports a claim nobody made.
    """
    return _call(cli.cmd_case_locale, case=case, locale_preset=locale_preset,
                 locale=locale, timezone=timezone, db=db)


@_tool()
def export_case(case: int, db: str | None = None) -> dict:
    """Export the case as a ZIP evidence pack: CSVs, screenshots, HTML, HAR, audit log, SHA-256 manifest."""
    return _call(cli.cmd_export_case, case=case, db=db)



# ---------------------------------------------------------------------------
# Discovery — finding candidates rather than working a known case
# ---------------------------------------------------------------------------

@_tool()
def extract_candidates(
    sellers_json: list[str],
    out: str | None = None,
    exclude_scanned: bool = False,
    db: str | None = None,
) -> dict:
    """Publisher domains listed in SSPs' sellers.json files — a sweep's candidates.

    sellers.json is the mirror of ads.txt: it sits on the ad exchange and names
    the publishers it works with, so one public file yields thousands of
    candidates without crawling. Offline — it only reads files you already have.

    Pick the SSPs deliberately. Large exchanges serve mainstream publishers
    alongside the targets and dilute the pool; a small regional SSP is far
    denser. `exclude_scanned` drops domains this case DB has already seen.
    """
    return _call(cli.cmd_discover_candidates, sellers_json=sellers_json,
                 out=out, exclude_scanned=exclude_scanned, db=db)


@_tool()
def normalize_domains(
    file: str,
    out: str | None = None,
    no_apex: bool = False,
) -> dict:
    """Fold any domain list into apexes ready for screen_candidates.

    Local, no network: reads a file in whatever shape a candidate list arrives
    — plain, a hosts file (`0.0.0.0 bad.example`), adblock rules
    (`||bad.example^`), or PublicWWW's CSV — and emits the registrable domains.
    Lets a blocklist enter the same funnel as sellers.json candidates.
    """
    return _call(cli.cmd_discover_normalize, file=file, out=out,
                 no_apex=no_apex)


@_tool()
def screen_candidates(
    domains: str,
    limit: int = 100,
    bank: str | None = None,
    db: str | None = None,
    index_db: str | None = None,
) -> dict:
    """Fetch each candidate's /ads.txt and match it against known templates.

    OUTBOUND: contacts every candidate directly, one small request each. Capped
    per call (default 100, max 500) — run it repeatedly to work through a list
    rather than asking for a whole sweep in one go.

    A byte-identical ads.txt means the same deployer, which is the one ads.txt
    signal strong enough to bind an operator group. A miss is reported as
    `no_match`, never as clean: this stage can promote a candidate, never
    exonerate one.

    Pass `bank` to keep the parsed observations — they are the input to
    `cluster_observations` and `build_prevalence_table`, and re-fetching them
    later means hitting every site again.
    """
    limit = max(1, min(int(limit), 500))
    return _call(cli.cmd_discover_screen, domains=domains, limit=limit,
                 bank=bank, workers=None, db=db, index_db=index_db, quiet=True)


@_tool()
def cluster_observations(observations: str, portfolio_only: bool = False) -> dict:
    """Group banked observations that serve a byte-identical ads.txt as each other.

    Offline. Unlike screening, this needs no prior knowledge of any domain — it
    asks which candidates share a file with one another, so it finds operators
    the index has never seen. `portfolio_only` drops templates carrying
    hundreds of accounts, which are a monetisation platform emitting one file
    for its clients rather than one operator's own estate.

    Clusters found here are leads, not evidence. Ingest them into a case and
    run attribution: tracking IDs cross template clusters and templates do not,
    so ads.txt alone understates how far an operator reaches.
    """
    return _call(cli.cmd_discover_cluster, observations=observations,
                 portfolio_only=portfolio_only)


@_tool()
def build_prevalence_table(
    observations: str,
    out: str,
    source: str | None = None,
) -> dict:
    """Build the reference table that tells common ad accounts from rare ones.

    Offline. Every domain in an investigation is a suspect, so rarity measured
    inside a case measures nothing — accounts that read as strong evidence turn
    out to sit on a third of all ordinary publishers. This counts how many
    sites in an OUTSIDE population carry each account, and the tier logic reads
    it to demote the commodity ones.

    Feed it a sweep of ordinary publishers, not your own case domains: doing
    the latter rebuilds the exact bias the table exists to remove. Record what
    was swept in `source`.
    """
    return _call(cli.cmd_discover_prevalence, observations=observations,
                 out=out, source=source)


def _set_lang(lang: str) -> None:
    from .i18n import set_lang
    if lang in ("en", "zh-TW"):
        set_lang(lang)


def main() -> None:
    try:
        server = _build_server()
    except _MCPUnavailable as exc:
        raise SystemExit(str(exc)) from None
    server.run()


if __name__ == "__main__":
    main()
