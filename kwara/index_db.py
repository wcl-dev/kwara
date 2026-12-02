"""Cross-case signal index (Phase 5.1).

A central SQLite DB (default ``~/.kwara/index.db``) that accumulates strong
operator-attribution signals across every case the analyst indexes — even
cases that live in *different* kwara DB files. It answers the question a
per-case tool cannot: **"have I seen this GA4 ID / cert serial / registrar /
ASN / domain before, and in which case?"**

This is the payoff for kwara's single-user-local-SQLite bet: an analyst's
accumulated history is something no multi-tenant SaaS can build, because it
requires *being* that analyst across every investigation.

Design notes
------------
* The index is a SEPARATE DB from any case DB, so it spans multiple case
  files. Provenance (``source_db`` path + ``case_id`` + ``scan_run_id``)
  points back to the originating evidence.
* Even SINGLETON signals are indexed — a value seen once in case A and once
  in case B is exactly the cross-case match we want. We do NOT pre-cluster.
* Indexing a case is a FULL REFRESH for that (source_db, case_id): prior
  rows are deleted then re-inserted, so re-indexing an updated case is
  idempotent and drops signals that no longer appear.
* Read-only on the case DB; only the index DB is written.

Known limitation — surveys indexed as investigations
----------------------------------------------------
The index assumes every case is an investigation: a set of URLs with a
provenance chain back to where a victim would have met them. It has no notion
of a SURVEY — a domain list swept for characterisation, with no source post
and no deep link. Case 5 in the QSH DB is one (45 bare homepages, zero
permalinks), and because its domains overlap the investigations it was built
from, the same observation lands under two case_ids and `recurring_signals`
reports it as a cross-case recurrence. Measured 2026-08-05: 99 of 119
recurring ads.txt accounts sat on a single domain that way, and cert_serial
showed 12 where only 2 were real.

Read `domain_count` to tell them apart — a signal on 2+ distinct domains has
genuinely resurfaced. Adding a case type would fix it properly, but this is a
stock problem rather than a flow one: since 2026-08-06 that kind of sweep runs
through `kwara discover`, which characterises a domain list without writing
into the case DB or this index at all.

Public surface:
  get_index_conn(path)                 connect + init the central index DB
  extract_case_signals(conn, case_id, source_db, case_title)
                                       pure extraction — list[signal dict]
  index_case(index_conn, case_conn, source_db, case_id, case_title)
                                       full-refresh upsert; returns row count
  lookup(index_conn, value, signal_type=None)
                                       every occurrence of a value
  recurring_signals(index_conn, min_cases=2)
                                       signals spanning >= min_cases cases
  host_address(ip, asn, exclude)       the indexable form of a host address
  host_prefix(ip)                      the /24 or /48 around it

Grouping domains across cases from this index lives in index_clusters.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

from .config import (ADS_TXT_COMMODITY_PREVALENCE,
                    ADS_TXT_INDEX_MAX_CARRIER_ACCOUNTS, ADS_TXT_MANAGER_BREADTH,
                    ADS_TXT_MANAGER_MIN_APEXES, HEADER_VALUE_MIN_LENGTH,
                    HEADER_VALUE_STANDARD_NOISE, HOST_IP_PROXY_ASNS,
                    HOST_PREFIX_V4, HOST_PREFIX_V6)
from . import acquisition as _acq
from . import ip_exposure as _ip_exposure
from . import prevalence as _prevalence
from .clustering_infra import (MAJOR_AD_EXCHANGES, _account_apex_footprint,
                              _is_noise_endpoint, shared_ad_accounts)
from .utils.domain import extract_domain_from_url
from .sql import LATEST_DONE_SCAN_RUN, usable_snapshots

# Signal type tags. Stable strings — stored in the DB and matched on lookup.
SIGNAL_TRACKING_ID     = "tracking_id"
SIGNAL_CERT_SERIAL     = "cert_serial"
SIGNAL_REGISTRAR       = "registrar"
SIGNAL_ASN             = "asn"
SIGNAL_FINAL_DOMAIN    = "final_domain"
SIGNAL_ADS_TXT_SELLER  = "ads_txt_seller"    # DIRECT account, operator-tier only
SIGNAL_ADS_TXT_TEMPLATE = "ads_txt_template"  # raw ads.txt sha256
SIGNAL_ADS_TXT_OWNER   = "ads_txt_owner"     # OWNERDOMAIN — declared site owner
SIGNAL_ADS_TXT_MANAGER = "ads_txt_manager"   # MANAGERDOMAIN — declared monetiser
SIGNAL_HAR_ENDPOINT    = "har_endpoint"      # third party a landing page called
SIGNAL_HEADER_VALUE    = "header_value"      # a response header that identifies a deployment
# A GTM container is a tracking ID, but recurrence wording for `tracking_id`
# reads as "the same operator resurfaced", and a container does not establish
# that — an agency or CMS vendor can run one across unrelated clients. Kept as
# its own type so it stays indexed as a LEAD without inheriting that sentence.
# See clusters.GTM_PLATFORM for the full reasoning and the measurement.
SIGNAL_GTM_CONTAINER   = "gtm_container"     # GTM-XXXXXXX — correlated, not binding
# A Google tag ID (G-, GT-, GTM-, UA-) seen only in the requests a page sent,
# never in its HTML. A HAR does not say which frame fired a request, so an ad
# creative's tag reads like the operator's own: a lead, never a link. IDs the
# HTML also carried are already indexed above and are not repeated here.
SIGNAL_NETWORK_TAG_ID  = "network_tag_id"    # from HAR request URLs — lead only
# The address the landing domain resolved to, and the /24 (IPv4) or /48 (IPv6)
# around it. Sites on one dedicated server, or in one small block a single
# customer rents, share these; sites on one ISP share only the ASN. Neither
# proves one operator — a web agency hosting its clients on its own line looks
# the same — so both are non-binding: they link, they never merge a group.
# Reverse-proxy networks (config.HOST_IP_PROXY_ASNS) are not indexed at all,
# because there the address is the proxy's, not the host's.
SIGNAL_HOST_IP         = "host_ip"
SIGNAL_HOST_PREFIX     = "host_prefix"

# Every type this module emits. Kept complete because `index lookup --type`
# validates against it — a typo there used to return an empty result set that
# was indistinguishable from "never seen", which is the wrong answer to a
# question about whether evidence exists.
ALL_SIGNAL_TYPES = frozenset({
    SIGNAL_TRACKING_ID,
    SIGNAL_GTM_CONTAINER,
    SIGNAL_NETWORK_TAG_ID,
    SIGNAL_CERT_SERIAL,
    SIGNAL_REGISTRAR,
    SIGNAL_ASN,
    SIGNAL_FINAL_DOMAIN,
    SIGNAL_ADS_TXT_SELLER,
    SIGNAL_ADS_TXT_TEMPLATE,
    SIGNAL_ADS_TXT_OWNER,
    SIGNAL_ADS_TXT_MANAGER,
    SIGNAL_HAR_ENDPOINT,
    SIGNAL_HEADER_VALUE,
    SIGNAL_HOST_IP,
    SIGNAL_HOST_PREFIX,
})


def _now() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# Index DB connection + schema
# ---------------------------------------------------------------------------

def get_index_conn(db_path: str) -> sqlite3.Connection:
    """Open (creating if needed) the central index DB and ensure its schema."""
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    _init_index(conn)
    return conn


def _init_index(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS signals (
        signal_type   TEXT NOT NULL,
        signal_value  TEXT NOT NULL,
        platform      TEXT,            -- sub-type / context (GA4 / cert issuer / as_org)
        source_db     TEXT NOT NULL,   -- absolute path of the originating kwara DB
        case_id       INTEGER NOT NULL,
        case_title    TEXT,
        scan_run_id   INTEGER NOT NULL,
        final_domain  TEXT,            -- which landing this signal was seen on
        observed_at   TEXT,            -- when the evidence was captured (scan run_at)
        indexed_at    TEXT NOT NULL,
        PRIMARY KEY (signal_type, signal_value, source_db, case_id, scan_run_id)
    );
    CREATE INDEX IF NOT EXISTS idx_signal_lookup
        ON signals(signal_type, signal_value);
    CREATE INDEX IF NOT EXISTS idx_signal_value
        ON signals(signal_value);
    CREATE INDEX IF NOT EXISTS idx_signal_case
        ON signals(source_db, case_id);
    """)
    conn.commit()
    _retype_legacy_gtm(conn)


def _retype_legacy_gtm(conn: sqlite3.Connection) -> None:
    """Move GTM containers out of `tracking_id` into `gtm_container`.

    Rows written before 2026-08-13 filed containers under `tracking_id`, whose
    recurrence wording reads as "the same operator resurfaced" — a sentence a
    shared container does not support. Retyped in place rather than requiring
    the analyst to rebuild, because an index that silently mixes the two makes
    every later lookup ambiguous, and a rebuild they have to remember is a
    rebuild that does not happen.

    Identified by `platform`, which extraction has always set from the
    fingerprint table, so this is a rename of the type and nothing else: the
    value, provenance, scan_run, domain and timestamp are untouched. Only rows
    whose platform actually says Tag Manager move, and running it twice
    changes nothing.
    """
    try:
        conn.execute(
            "UPDATE signals SET signal_type = ? "
            " WHERE signal_type = ? AND LOWER(platform) LIKE '%tag manager%'",
            (SIGNAL_GTM_CONTAINER, SIGNAL_TRACKING_ID))
        conn.commit()
    except sqlite3.Error:
        # An index from a future version, or one being written by another
        # process. Reading it is still safe; the retype can wait.
        pass


# ---------------------------------------------------------------------------
# Extraction (pure read over a case DB — testable without the index)
# ---------------------------------------------------------------------------

def extract_case_signals(
    conn: sqlite3.Connection,
    case_id: int,
    source_db: str,
    case_title: str = "",
) -> list[dict]:
    """Extract every indexable signal for a case from its kwara DB.

    Returns a list of signal dicts ready for insertion. Singletons included —
    cross-case matching is the whole point. Pure read; no index DB involved.
    """
    out: list[dict] = []
    indexed_at = _now()

    def _emit(stype, value, *, platform, scan_run_id, final_domain, observed_at):
        value = (value or "").strip()
        if not value:
            return
        out.append({
            "signal_type":  stype,
            "signal_value": value,
            "platform":     (platform or "").strip() or None,
            "source_db":    source_db,
            "case_id":      case_id,
            "case_title":   case_title,
            "scan_run_id":  scan_run_id,
            "final_domain": (final_domain or "").strip() or None,
            "observed_at":  observed_at,
            "indexed_at":   indexed_at,
        })

    # ── scan_run-level signals: cert serial, registrar, ASN, final domain ──
    scan_rows = conn.execute(
        f"""SELECT sr.id AS scan_run_id, sr.run_at, sr.final_url,
                   sr.tls_info_json, sr.whois_registrar, sr.asn, sr.as_org,
                   sr.ip_address
            FROM url_artifacts ua
            JOIN scan_runs sr ON sr.id = {LATEST_DONE_SCAN_RUN}
            WHERE ua.case_id = ?""",
        (case_id,),
    ).fetchall()

    # Addresses that are the analyst's own. A resolved landing address should
    # never be one, but the index is the one store that outlives a case and
    # is queried across all of them, so it is the wrong place to find out.
    own_ips = _investigator_ips(conn)

    for r in scan_rows:
        domain = (urlparse(r["final_url"] or "").hostname or "").lower()
        observed = r["run_at"]
        srid = r["scan_run_id"]

        # final domain
        _emit(SIGNAL_FINAL_DOMAIN, domain, platform=None,
              scan_run_id=srid, final_domain=domain, observed_at=observed)

        # registrar
        _emit(SIGNAL_REGISTRAR, r["whois_registrar"], platform=None,
              scan_run_id=srid, final_domain=domain, observed_at=observed)

        # ASN (platform = AS org for display)
        _emit(SIGNAL_ASN, r["asn"], platform=r["as_org"],
              scan_run_id=srid, final_domain=domain, observed_at=observed)

        # hosting address + the network around it (platform = "AS<n> <org>")
        addr = host_address(r["ip_address"], r["asn"], exclude=own_ips)
        if addr:
            label = _as_label(r["asn"], r["as_org"])
            _emit(SIGNAL_HOST_IP, addr, platform=label,
                  scan_run_id=srid, final_domain=domain, observed_at=observed)
            _emit(SIGNAL_HOST_PREFIX, host_prefix(addr), platform=label,
                  scan_run_id=srid, final_domain=domain, observed_at=observed)

        # cert serial (platform = issuer)
        if r["tls_info_json"]:
            try:
                tls = json.loads(r["tls_info_json"])
            except (ValueError, TypeError):
                tls = None
            if isinstance(tls, dict):
                serial = (tls.get("serialNumber") or "").strip()
                issuer = _issuer_text(tls.get("issuer"))
                _emit(SIGNAL_CERT_SERIAL, serial, platform=issuer,
                      scan_run_id=srid, final_domain=domain, observed_at=observed)

    # ── snapshot-level signals: tracking IDs (latest usable snapshot) ──────
    pixel_rows = conn.execute(
        f"""SELECT sr.id AS scan_run_id, sr.run_at,
                   s.tracking_ids_json,
                   COALESCE(s.final_domain, '') AS final_domain
            FROM url_artifacts ua
            JOIN scan_runs sr ON sr.id = {LATEST_DONE_SCAN_RUN}
            JOIN snapshots s ON s.id IN {usable_snapshots("tracking_ids_json")}
            WHERE ua.case_id = ?""",
        (case_id,),
    ).fetchall()

    for r in pixel_rows:
        try:
            ids_by_platform = json.loads(r["tracking_ids_json"])
        except (ValueError, TypeError):
            continue
        if not isinstance(ids_by_platform, dict):
            continue
        domain = (r["final_domain"] or "").lower()
        for platform, ids in ids_by_platform.items():
            if not isinstance(ids, list):
                continue
            stype = (SIGNAL_GTM_CONTAINER
                     if "tag manager" in (platform or "").lower()
                     else SIGNAL_TRACKING_ID)
            for ident in ids:
                _emit(stype, ident, platform=platform,
                      scan_run_id=r["scan_run_id"], final_domain=domain,
                      observed_at=r["run_at"])

    # ── snapshot-level leads: Google tag IDs only the network layer saw ────
    # Keyed by scan_run, like the HTML pass above, so an ID the HTML of the
    # same scan_run carried is skipped rather than indexed twice.
    in_html: set[tuple[int, str]] = set()
    for r in pixel_rows:
        try:
            parsed = json.loads(r["tracking_ids_json"])
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, dict):
            for ids in parsed.values():
                if isinstance(ids, list):
                    in_html.update((r["scan_run_id"], i) for i in ids)
    try:
        net_rows = conn.execute(
            f"""SELECT sr.id AS scan_run_id, sr.run_at,
                       s.network_tag_ids_json,
                       COALESCE(s.final_domain, '') AS final_domain
                FROM url_artifacts ua
                JOIN scan_runs sr ON sr.id = {LATEST_DONE_SCAN_RUN}
                JOIN snapshots s ON s.id IN {usable_snapshots("network_tag_ids_json")}
                WHERE ua.case_id = ?""",
            (case_id,),
        ).fetchall()
    except sqlite3.OperationalError:
        # A database not yet migrated has no such column. The leads are
        # optional; the rest of the index must still build.
        net_rows = []
    for r in net_rows:
        try:
            ids_by_platform = json.loads(r["network_tag_ids_json"])
        except (ValueError, TypeError):
            continue
        if not isinstance(ids_by_platform, dict):
            continue
        domain = (r["final_domain"] or "").lower()
        for platform, ids in ids_by_platform.items():
            if not isinstance(ids, list):
                continue
            for ident in ids:
                if (r["scan_run_id"], ident) in in_html:
                    continue
                _emit(SIGNAL_NETWORK_TAG_ID, ident, platform=platform,
                      scan_run_id=r["scan_run_id"], final_domain=domain,
                      observed_at=r["run_at"])

    # ── scan_run-level signals: ads.txt monetisation (Phase 8) ─────────────
    # Two signal kinds:
    #   ads_txt_seller   — DIRECT seller account, but ONLY operator-tier ones.
    #                      A handful of accounts shared by *every* domain is a
    #                      shared monetisation manager; indexing those would
    #                      flood recurring_signals with manager-wide noise.
    #                      Rare accounts (incl. case-singletons) ARE indexed —
    #                      cross-case recurrence of a rare money account is
    #                      exactly the operator signal we want — but only when
    #                      their CARRIER is not itself running a full
    #                      programmatic stack (floor D below). A singleton is
    #                      invisible to the tier machinery, so without that
    #                      floor a large publisher's whole supply chain enters
    #                      the index as "rare".
    #   ads_txt_template — the raw ads.txt sha256, one per domain. Cross-case
    #                      identical templates = operator reused the same file.
    #   ads_txt_owner    — OWNERDOMAIN, ads.txt's own declaration of who owns
    #   ads_txt_manager  — MANAGERDOMAIN, and of who monetises the inventory.
    #                      Both are hubs in the same sense a tracking ID is:
    #                      one value spanning many domains, stable across
    #                      cases, and stated by a first party. Ungated —
    #                      a site declares at most one of each and only ~14%
    #                      declare any, so there is no flood to guard against,
    #                      unlike the accounts above.
    # ── response headers that identify a deployment ────────────────────────
    # The design doc rates a shared server template alongside a shared GA4 ID,
    # yet until 2026-08-06 the GA4 ID was indexed and the header was not, so
    # `x-server-hosted: Malaysia Cloud Pte Ltd` — an origin leaking out from
    # behind Cloudflare — vanished the moment a case was closed.
    #
    # ONE signal type, not three. per_domain_constants is the raw observation
    # ("this domain always sends this"); cross_domain_shared_template is a
    # within-case derivation over it, and cross-case sharing is what
    # recurring_signals already answers — the index does not pre-cluster.
    # detect_fake_versions judges a value it does not produce, and that value
    # is indexed here regardless, so a fabricated Apache 2.5.1 is remembered
    # whether or not the fake-version rule fired in that case.
    from .header_analysis import per_domain_constants
    from .clusters import _is_generic_weak
    domain_scan: dict[str, tuple] = {}
    for r in conn.execute(
        f"""SELECT sr.id AS scan_run_id, sr.run_at, sr.final_url
              FROM url_artifacts ua
              JOIN scan_runs sr ON sr.id = {LATEST_DONE_SCAN_RUN}
             WHERE ua.case_id = ?""", (case_id,),
    ).fetchall():
        host = (urlparse(r["final_url"] or "").hostname or "").lower()
        if host:
            domain_scan.setdefault(host, (r["scan_run_id"], r["run_at"]))
    for domain, headers in per_domain_constants(conn, case_id).items():
        srid_at = domain_scan.get((domain or "").lower())
        if not srid_at:
            continue
        for header, value in (headers or {}).items():
            h = (header or "").strip().lower()
            if not (h.startswith("x-") or h == "server"):
                continue                       # protocol furniture
            if h in HEADER_VALUE_STANDARD_NOISE:
                continue                       # fixed-vocabulary security headers
            v = (value or "").strip()
            # breadth 0.0 — the universal-token floor is what applies here;
            # per-domain constants carry no within-case breadth of their own.
            if not v or _is_generic_weak(v, 0.0):
                continue
            # Distinctiveness: "MISS" or "0" would link any two Drupal sites.
            if "/" not in v and len(v) < HEADER_VALUE_MIN_LENGTH:
                continue
            _emit(SIGNAL_HEADER_VALUE, v, platform=h,
                  scan_run_id=srid_at[0], final_domain=domain,
                  observed_at=srid_at[1])

    # ── snapshot-level signals: third-party endpoints from HAR ─────────────
    # A hostname a landing page called is an IDENTIFIER, so unlike a cloaking
    # verdict or an OPSEC level it can match across cases at all. Stored as the
    # REGISTRABLE domain, not the hostname: SSPs and CDNs hand out per-request
    # subdomains (UUID-prefixed `t.ssp.*`, `rr2---sn-*.googlevideo.com`), which
    # are rare by construction and meaningless. Normalising collapsed 402
    # hostnames to 180 apexes on the 2026-08-06 corpus and removed that noise
    # class entirely.
    #
    # HONEST LIMIT: most of what this records is ad-tech a page happened to
    # load, not operator-run infrastructure. Rarity does not separate the two —
    # an investigation corpus is all suspects, and the endpoints that look rare
    # here are simply DSPs only one landing page happened to call. The index
    # remembers; judging is the analyst's, at query time, with domain_count.
    # Invariant 6: take the latest USABLE snapshot, not every snapshot ever
    # taken. Joining them all preserved endpoints from failed or superseded
    # captures, so a re-scan that no longer contacts a host could not remove
    # it — and a full refresh could not either, because extraction reread the
    # whole history every time.
    for r in conn.execute(
        f"""SELECT s.final_domain, s.request_domains_json, sr.id AS scan_run_id,
                   sr.run_at
              FROM url_artifacts ua
              JOIN scan_runs sr ON sr.id = {LATEST_DONE_SCAN_RUN}
              JOIN snapshots s ON s.id IN {usable_snapshots("request_domains_json")}
             WHERE ua.case_id = ?""",
        (case_id,),
    ).fetchall():
        landing = (r["final_domain"] or "").lower()
        landing_apex = extract_domain_from_url(landing)
        if not landing_apex:
            continue
        try:
            hosts = json.loads(r["request_domains_json"])
        except (ValueError, TypeError):
            continue
        if not isinstance(hosts, list):
            continue
        for raw in hosts:
            host = (raw or "").strip().lower()
            if not host or _is_noise_endpoint(host):
                continue
            ep = extract_domain_from_url(host)
            # Self-reference by APEX — the hostname test in shared_endpoints
            # misses statics.hub-site.example when the landing is www.hub-site.example.
            if not ep or ep == landing_apex:
                continue
            _emit(SIGNAL_HAR_ENDPOINT, ep, platform=None,
                  scan_run_id=r["scan_run_id"], final_domain=landing,
                  observed_at=r["run_at"])

    ads_rows = conn.execute(
        f"""SELECT sr.id AS scan_run_id, sr.run_at, sr.final_url, sr.ads_txt_json
            FROM url_artifacts ua
            JOIN scan_runs sr ON sr.id = {LATEST_DONE_SCAN_RUN}
            WHERE ua.case_id = ?
              AND sr.ads_txt_json IS NOT NULL
              AND TRIM(sr.ads_txt_json) != ''""",
        (case_id,),
    ).fetchall()

    # First pass: per-account domain breadth across the case.
    parsed_ads: list[tuple] = []  # (scan_run_id, run_at, domain, ads_dict)
    case_ads_domains: set[str] = set()
    account_domains: dict[tuple[str, str], set] = defaultdict(set)
    domain_accounts: dict[str, set] = defaultdict(set)   # carrier breadth
    for r in ads_rows:
        try:
            ads = json.loads(r["ads_txt_json"])
        except (ValueError, TypeError):
            continue
        if not isinstance(ads, dict):
            continue
        domain = (urlparse(r["final_url"] or "").hostname or "").lower()
        if not domain:
            continue
        parsed_ads.append((r["scan_run_id"], r["run_at"], domain, ads))
        records = ads.get("records") or []
        if ads.get("status") == "ok" and records:
            case_ads_domains.add(domain)
        for rec in records:
            if (rec.get("relationship") or "").upper() != "DIRECT":
                continue
            adsystem = (rec.get("adsystem") or "").lower()
            seller_id = (rec.get("seller_id") or "").strip()
            if adsystem and seller_id:
                account_domains[(adsystem, seller_id)].add(domain)
                domain_accounts[domain].add((adsystem, seller_id))

    denom = len(case_ads_domains) or 1

    # Operator-tier filter — defer to shared_ad_accounts (single source of
    # truth: breadth + major-exchange floor + template-overlap demotion). Any
    # multi-domain account it did NOT call operator is excluded here too, so
    # the index never recurs MFA/reseller noise (criteo/openx/…) across cases.
    _ads_clusters = shared_ad_accounts(conn, case_id)
    _demoted_multi = {(a["adsystem"], a["seller_id"])
                      for a in _ads_clusters["by_account"]
                      if a["tier"] != "operator"}
    # shared_ad_accounts only ever sees accounts carried by 2+ domains in THIS
    # case, so a singleton reached the index having faced none of the measures
    # that decide the tier. An account on 30% of ordinary publishers, appearing
    # once in case A and once in case B, was indexed twice and then reported by
    # recurring_signals as a cross-case operator recurrence. The two objective
    # tests are cheap and case-independent, so apply them here directly.
    _ref = _prevalence.load()
    _global_apexes = _account_apex_footprint(conn)

    # Second pass: emit, applying the operator-tier filter to accounts.
    for srid, run_at, domain, ads in parsed_ads:
        sha = (ads.get("raw_sha256") or "").strip()
        if sha and ads.get("status") == "ok" and (ads.get("records") or []):
            # The template index is the discovery funnel's knowledge base: a
            # hash here screens future candidates and promotes matches. A hash
            # nobody can check against retained bytes must not seed that — an
            # unverifiable claim would propagate into every later sweep, and
            # the promotion it produced would inherit the same weakness.
            aid = ads.get("acquisition_id")
            usable = aid is not None and _acq.verify(
                conn, aid, expect_kind=_acq.KIND_ADS_TXT,
                expect_scan_run_id=srid, expect_sha256=sha) == _acq.VERIFIED
            if usable:
                _emit(SIGNAL_ADS_TXT_TEMPLATE, sha, platform=None,
                      scan_run_id=srid, final_domain=domain, observed_at=run_at)
        for stype, key in ((SIGNAL_ADS_TXT_OWNER, "owner_domain"),
                           (SIGNAL_ADS_TXT_MANAGER, "manager_domain")):
            declared = (ads.get(key) or "").strip().lower()
            if declared and ads.get("status") == "ok":
                _emit(stype, declared, platform=None, scan_run_id=srid,
                      final_domain=domain, observed_at=run_at)
        # Floor D — carrier breadth. A domain declaring hundreds of DIRECT
        # accounts runs a full programmatic stack, so none of them singles out
        # an operator. Gates the ACCOUNT signals only (the template hash above
        # is already emitted): without it, case-singletons bypass every tier
        # demotion and two large publishers supplied 83% of the index's
        # seller values.
        if len(domain_accounts[domain]) >= ADS_TXT_INDEX_MAX_CARRIER_ACCOUNTS:
            continue
        seen_accounts: set[tuple[str, str]] = set()
        for rec in ads.get("records") or []:
            if (rec.get("relationship") or "").upper() != "DIRECT":
                continue
            adsystem = (rec.get("adsystem") or "").lower()
            seller_id = (rec.get("seller_id") or "").strip()
            if not adsystem or not seller_id:
                continue
            key = (adsystem, seller_id)
            if key in seen_accounts:
                continue
            seen_accounts.add(key)
            # Floor A — major exchange (also catches case-singletons that
            # shared_ad_accounts can't see). _demoted_multi — anything it
            # demoted (breadth / template). breadth — belt for singletons.
            if adsystem in MAJOR_AD_EXCHANGES:
                continue
            if key in _demoted_multi:
                continue
            if len(_global_apexes.get(key, ())) >= ADS_TXT_MANAGER_MIN_APEXES:
                continue          # broad DB-wide footprint, however this case looks
            _ratio = _ref.ratio(adsystem, seller_id) if _ref else None
            if _ratio is not None and _ratio >= ADS_TXT_COMMODITY_PREVALENCE:
                continue          # measured commodity among ordinary publishers
            breadth = len(account_domains[key]) / denom
            if breadth >= ADS_TXT_MANAGER_BREADTH:
                continue  # manager-wide account — don't pollute the index
            _emit(SIGNAL_ADS_TXT_SELLER, seller_id, platform=adsystem,
                  scan_run_id=srid, final_domain=domain, observed_at=run_at)

    return out



def operator_cross_links(index_conn: sqlite3.Connection) -> list[dict]:
    """Third-party endpoints that are THEMSELVES landing domains in the index.

    The sharpest read available on HAR endpoints, and the only one that needs
    no threshold. Most of what the endpoint index records is ad-tech a page
    happened to load, and rarity cannot separate that from operator-run
    infrastructure — an investigation corpus is all suspects, so a DSP only one
    landing page called looks exactly as rare as a private asset host. This cut
    sidesteps the question: if a landing page fetches resources from a host
    that is itself a domain under investigation, the two are wired together,
    whatever either one's ads.txt says.

    Found on the first run, from captures taken in May 2026: hub-site.example,
    satellite-site.example and satellite2-site.example (QSH) all load from statics.private-cdn.example and
    s1.private-cdn2.example — the 01-family cluster's private CDN. That link had been in
    the HAR for three months and contradicted a conclusion drawn from ads.txt
    account overlap, which was correct about the account layer and wrong to be
    read as "no link at all".

    Returns one row per endpoint, with who calls it and where it appears as a
    landing itself, so both sides of the link are visible.
    """
    landing_apex: dict[str, set] = defaultdict(set)
    for r in index_conn.execute(
        "SELECT DISTINCT signal_value, case_id, case_title FROM signals "
        "WHERE signal_type = ?", (SIGNAL_FINAL_DOMAIN,),
    ):
        apex = extract_domain_from_url(r["signal_value"] or "")
        if apex:
            landing_apex[apex].add((r["case_id"], r["case_title"] or ""))

    out: list[dict] = []
    for r in index_conn.execute(
        """SELECT signal_value,
                  COUNT(DISTINCT final_domain) AS caller_count,
                  COUNT(DISTINCT case_id) AS case_count
             FROM signals WHERE signal_type = ?
            GROUP BY signal_value""", (SIGNAL_HAR_ENDPOINT,),
    ).fetchall():
        endpoint = r["signal_value"]
        if endpoint not in landing_apex:
            continue
        callers = [c["final_domain"] for c in index_conn.execute(
            "SELECT DISTINCT final_domain FROM signals "
            "WHERE signal_type = ? AND signal_value = ? AND final_domain IS NOT NULL "
            "ORDER BY final_domain", (SIGNAL_HAR_ENDPOINT, endpoint))]
        # A domain loading its own apex's assets is not a cross-link.
        callers = [c for c in callers
                   if extract_domain_from_url(c or "") != endpoint]
        if not callers:
            continue
        out.append({
            "endpoint":      endpoint,
            "called_by":     callers,
            "caller_count":  len(callers),
            "case_count":    r["case_count"],
            "investigated_as_landing_in": sorted(
                [{"case_id": cid, "case_title": title}
                 for cid, title in landing_apex[endpoint]],
                key=lambda x: x["case_id"]),
        })
    out.sort(key=lambda x: (-x["caller_count"], x["endpoint"]))
    return out


def _issuer_text(issuer) -> str:
    """Best-effort short issuer label from a cert issuer DN dict."""
    if not isinstance(issuer, dict):
        return ""
    for key in ("organizationName", "commonName"):
        v = issuer.get(key)
        if isinstance(v, list):
            v = v[0] if v else ""
        if v:
            return str(v)
    return ""


def _asn_number(asn) -> str:
    """'AS13335', '13335' and 13335 all read as '13335'."""
    return str(asn or "").strip().upper().removeprefix("AS")


def _as_label(asn, as_org) -> str | None:
    """Display context for an address: 'AS3462 HINET - …'. None if unknown."""
    num = _asn_number(asn)
    org = (as_org or "").strip()
    if num and org:
        return f"AS{num} {org}"
    return f"AS{num}" if num else (org or None)


def host_address(ip, asn, *, exclude=frozenset()) -> str | None:
    """The canonical form of a landing domain's address, or None if it must
    not be indexed.

    Not indexed: anything that does not parse, private / loopback / reserved
    space (a resolver artefact, never a host), an address on a reverse-proxy
    network (it is the proxy's), and anything in `exclude` — the analyst's
    own addresses. Documentation ranges pass, as they do in ip_exposure, so
    tests never need a real address.
    """
    raw = (ip or "").strip()
    if not raw:
        return None
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return None
    text = str(addr)
    if not _ip_exposure._is_public(text):
        return None
    if _asn_number(asn) in HOST_IP_PROXY_ASNS:
        return None
    if text in exclude:
        return None
    return text


def host_prefix(ip: str) -> str:
    """The network around an address: /24 for IPv4, /48 for IPv6 (config)."""
    addr = ipaddress.ip_address(ip)
    length = HOST_PREFIX_V4 if addr.version == 4 else HOST_PREFIX_V6
    return str(ipaddress.ip_network(f"{addr}/{length}", strict=False))


def _investigator_ips(conn: sqlite3.Connection) -> frozenset[str]:
    """Every address recorded anywhere in this DB as the analyst's own, plus
    the ones declared in KWARA_INVESTIGATOR_IPS, in canonical form.

    Read over the whole DB rather than the case: the analyst's address is a
    property of the analyst, and one seen echoed in any capture is theirs in
    every case.
    """
    found: set[str] = set(_ip_exposure.configured_ips())
    try:
        rows = conn.execute(
            "SELECT investigator_ip_json FROM snapshots "
            " WHERE investigator_ip_json IS NOT NULL "
            "   AND TRIM(investigator_ip_json) != ''").fetchall()
    except sqlite3.OperationalError:
        rows = []          # a DB from before the column existed
    for r in rows:
        try:
            info = json.loads(r[0])
        except (ValueError, TypeError):
            continue
        if isinstance(info, dict):
            found.update(str(x) for x in (info.get("ips") or []) if x)
    canonical: set[str] = set()
    for ip in found:
        try:
            canonical.add(str(ipaddress.ip_address(ip.strip())))
        except ValueError:
            continue
    return frozenset(canonical)


# ---------------------------------------------------------------------------
# Indexing (write to the central index)
# ---------------------------------------------------------------------------

def index_case(
    index_conn: sqlite3.Connection,
    case_conn: sqlite3.Connection,
    source_db: str,
    case_id: int,
    case_title: str = "",
) -> int:
    """Full-refresh the index for one (source_db, case_id).

    Deletes any prior rows for this case then inserts freshly-extracted
    signals — idempotent, and drops signals that no longer appear. Returns
    the number of signal rows written.
    """
    signals = extract_case_signals(case_conn, case_id, source_db, case_title)

    index_conn.execute(
        "DELETE FROM signals WHERE source_db = ? AND case_id = ?",
        (source_db, case_id),
    )
    index_conn.executemany(
        """INSERT OR REPLACE INTO signals
           (signal_type, signal_value, platform, source_db, case_id,
            case_title, scan_run_id, final_domain, observed_at, indexed_at)
           VALUES
           (:signal_type, :signal_value, :platform, :source_db, :case_id,
            :case_title, :scan_run_id, :final_domain, :observed_at, :indexed_at)""",
        signals,
    )
    index_conn.commit()
    return len(signals)


# ---------------------------------------------------------------------------
# Query
# ---------------------------------------------------------------------------

def lookup(
    index_conn: sqlite3.Connection,
    value: str,
    signal_type: str | None = None,
) -> list[dict]:
    """Every indexed occurrence of `value` (optionally constrained to a type).

    Returns rows sorted newest-observed first. Each row carries full
    provenance so the analyst can jump back to the originating case/scan.
    """
    value = (value or "").strip()
    if not value:
        return []
    sql = "SELECT * FROM signals WHERE signal_value = ?"
    params: list = [value]
    if signal_type:
        sql += " AND signal_type = ?"
        params.append(signal_type)
    sql += " ORDER BY observed_at DESC, source_db, case_id"
    return [dict(r) for r in index_conn.execute(sql, params).fetchall()]


def recurring_signals(
    index_conn: sqlite3.Connection,
    min_cases: int = 2,
    min_domains: int = 1,
) -> list[dict]:
    """Signals that appear across >= `min_cases` distinct cases.

    This is the headline cross-case report: the same operator account /
    cert / registrar / ASN / domain resurfacing across separate
    investigations. Returns one row per (signal_type, signal_value) with the
    distinct-case count and the list of cases it spans.

    READ `domain_count` BEFORE BELIEVING `case_count`. Cases overlap — an
    analyst who loads a consolidated case alongside the narrower ones it was
    built from has every signal in both, and `case_count` alone then reports
    the same single observation as a cross-case recurrence. Measured on the
    2026-08-05 index: 99 of 119 recurring ads.txt accounts sat on ONE domain
    and merely spanned overlapping cases; only 20 crossed domains. A signal on
    2+ distinct domains has genuinely resurfaced; one on a single domain has
    only been indexed twice.

    `min_domains` filters on that directly. It defaults to 1 because the test
    is not meaningful for every signal type — `final_domain` is by definition
    one domain, and the same site turning up in two investigations is exactly
    what that signal is for. Rows are ordered by domain_count first, so real
    recurrences rank above bookkeeping ones whatever the filter.
    """
    rows = index_conn.execute(
        """SELECT signal_type, signal_value,
                  COUNT(DISTINCT source_db || '|' || case_id) AS case_count,
                  COUNT(DISTINCT final_domain) AS domain_count,
                  COUNT(*) AS hit_count
           FROM signals
           GROUP BY signal_type, signal_value
           HAVING case_count >= ? AND domain_count >= ?
           ORDER BY domain_count DESC, case_count DESC, hit_count DESC""",
        (min_cases, min_domains),
    ).fetchall()

    out: list[dict] = []
    for r in rows:
        cases = index_conn.execute(
            """SELECT DISTINCT source_db, case_id, case_title, platform
               FROM signals
               WHERE signal_type = ? AND signal_value = ?
               ORDER BY source_db, case_id""",
            (r["signal_type"], r["signal_value"]),
        ).fetchall()
        out.append({
            "signal_type":  r["signal_type"],
            "signal_value": r["signal_value"],
            "case_count":   r["case_count"],
            "domain_count": r["domain_count"],
            "hit_count":    r["hit_count"],
            "platform":     next((c["platform"] for c in cases if c["platform"]), None),
            "cases":        [
                {"source_db": c["source_db"], "case_id": c["case_id"],
                 "case_title": c["case_title"]}
                for c in cases
            ],
        })
    return out
