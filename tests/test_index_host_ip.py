"""Hosting addresses in the cross-case index, and grouping across cases.

Two things are under test. The index now remembers the address each landing
domain resolved to (host_ip) and the network around it (host_prefix), except
where that address is not the host's: a reverse proxy, private space, or the
analyst's own connection. And `cross_case_clusters` groups domains from
several cases — several DB files, even — with the same rule `analyze
clusters` uses inside one: binding signals form groups, hosting and the other
related signals only link them.

Addresses come from the documentation ranges (RFC 5737 / RFC 3849) and
domains from `.example`, so nothing here is anyone's real infrastructure.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone

import pytest

from kwara import index_clusters
from kwara.clusters import TIER_CONFIRMED, TIER_RELATED
from kwara.db import get_conn, init_db, migrate_db
from kwara.index_db import (
    SIGNAL_ASN,
    SIGNAL_HOST_IP,
    SIGNAL_HOST_PREFIX,
    extract_case_signals,
    get_index_conn,
    host_address,
    host_prefix,
    index_case,
)
from kwara.index_clusters import cross_case_clusters


def _now():
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _case_db():
    path = os.path.join(tempfile.mkdtemp(), "case.db")
    conn = get_conn(path)
    init_db(conn)
    migrate_db(conn)
    return conn, path


def _index():
    return get_index_conn(os.path.join(tempfile.mkdtemp(), "index.db"))


def _case(conn, title="t") -> int:
    return conn.execute(
        "INSERT INTO cases (title, description, created_at, updated_at) "
        "VALUES (?, '', ?, ?)", (title, _now(), _now())).lastrowid


def _site(conn, case_id, domain, *, ip=None, asn="64500",
          as_org="Example Hosting", tracking=None, investigator_ips=None,
          path="/"):
    """message → url_artifact → done scan_run (with address) → ok snapshot."""
    url = f"https://{domain}{path}"
    mid = conn.execute(
        "INSERT INTO message_evidence (case_id, platform, permalink, actor_label,"
        " posted_at, message_text, screenshot_path, ingested_at)"
        " VALUES (?, '', '', '', '', '', '', ?)", (case_id, _now())).lastrowid
    ua = conn.execute(
        "INSERT INTO url_artifacts (message_id, case_id, original_url, domain,"
        " url_order, created_at) VALUES (?, ?, ?, '', 0, ?)",
        (mid, case_id, url, _now())).lastrowid
    sr = conn.execute(
        "INSERT INTO scan_runs (url_artifact_id, run_at, final_url, hop_count,"
        " status, asn, as_org, ip_address) VALUES (?, ?, ?, 0, 'done', ?, ?, ?)",
        (ua, _now(), url, asn, as_org, ip)).lastrowid
    conn.execute(
        "INSERT INTO snapshots (scan_run_id, final_url, final_domain,"
        " capture_status, tracking_ids_json, captured_at, investigator_ip_json)"
        " VALUES (?, ?, ?, 'ok', ?, ?, ?)",
        (sr, url, domain,
         json.dumps(tracking) if tracking else None, _now(),
         json.dumps({"ips": investigator_ips}) if investigator_ips else None))
    conn.commit()


def _host_signals(conn, path, case_id):
    return {(s["signal_type"], s["signal_value"])
            for s in extract_case_signals(conn, case_id, path)
            if s["signal_type"] in (SIGNAL_HOST_IP, SIGNAL_HOST_PREFIX)}


# ── what is indexed ───────────────────────────────────────────────────────

def test_address_and_its_network_are_indexed():
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="198.51.100.10")
    sigs = extract_case_signals(conn, cid, path)
    ip = next(s for s in sigs if s["signal_type"] == SIGNAL_HOST_IP)
    assert ip["signal_value"] == "198.51.100.10"
    assert ip["platform"] == "AS64500 Example Hosting"
    assert ip["final_domain"] == "alpha.example"
    assert (SIGNAL_HOST_PREFIX, "198.51.100.0/24") in _host_signals(conn, path, cid)


@pytest.mark.parametrize("asn", ["13335", "AS13335", "as13335"])
def test_reverse_proxy_address_is_not_the_host(asn):
    """Behind a proxy the address is the proxy's: two unrelated sites behind
    it share it by design. The ASN itself is still indexed."""
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="192.0.2.10", asn=asn)
    assert _host_signals(conn, path, cid) == set()
    assert SIGNAL_ASN in {s["signal_type"]
                          for s in extract_case_signals(conn, cid, path)}


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "0.0.0.0",
                                "not-an-address", "", None])
def test_unroutable_or_unparseable_addresses_are_not_indexed(ip):
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip=ip)
    assert _host_signals(conn, path, cid) == set()


def test_declared_investigator_address_is_never_indexed(monkeypatch):
    monkeypatch.setenv("KWARA_INVESTIGATOR_IPS", "203.0.113.7")
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="203.0.113.7")
    assert _host_signals(conn, path, cid) == set()


def test_investigator_address_seen_in_any_capture_is_never_indexed(monkeypatch):
    """Recorded on a different site's capture, in a different case: the
    analyst's address is theirs everywhere."""
    monkeypatch.delenv("KWARA_INVESTIGATOR_IPS", raising=False)
    conn, path = _case_db()
    other = _case(conn, "other")
    _site(conn, other, "echo.example", ip="192.0.2.99",
          investigator_ips=["203.0.113.8"])
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="203.0.113.8")
    assert _host_signals(conn, path, cid) == set()


def test_ipv6_network_is_a_48():
    assert host_prefix("2001:db8:1:2::5") == "2001:db8:1::/48"
    assert host_address("2001:DB8:1:2:0:0:0:5", "64500") == "2001:db8:1:2::5"


# ── grouping across cases ─────────────────────────────────────────────────

def _indexed(*cases):
    """Index each (conn, path, case_id) into one fresh index."""
    idx = _index()
    for conn, path, cid in cases:
        index_case(idx, conn, path, cid, f"case-{cid}")
    return idx


def test_tracking_id_binds_domains_from_two_db_files():
    c1, p1 = _case_db()
    c2, p2 = _case_db()
    a, b = _case(c1), _case(c2)
    _site(c1, a, "alpha.example", tracking={"Google Analytics 4": ["G-TEST000001"]})
    _site(c2, b, "beta.example", tracking={"Google Analytics 4": ["G-TEST000001"]})
    out = cross_case_clusters(_indexed((c1, p1, a), (c2, p2, b)))
    assert len(out["groups"]) == 1
    g = out["groups"][0]
    assert g["tier"] == TIER_CONFIRMED
    assert g["domains"] == ["alpha.example", "beta.example"]
    assert {c["source_db"] for c in g["cases"]} == {p1, p2}


def test_shared_host_links_across_cases_but_never_forms_a_group():
    c1, p1 = _case_db()
    c2, p2 = _case_db()
    a, b = _case(c1), _case(c2)
    _site(c1, a, "alpha.example", ip="192.0.2.10")
    _site(c2, b, "beta.example", ip="192.0.2.10")
    out = cross_case_clusters(_indexed((c1, p1, a), (c2, p2, b)))
    assert out["groups"] == []
    [link] = out["related"]
    assert link["type"] == SIGNAL_HOST_IP
    assert link["tier"] == TIER_RELATED
    assert link["domains"] == ["alpha.example", "beta.example"]
    assert [v["value"] for v in link["values"]] == ["192.0.2.10"]
    assert len(link["cases"]) == 2
    assert len(link["readings"]) == 2      # both readings travel with it
    assert link["spans_groups"] == []


def test_host_link_between_two_groups_does_not_merge_them():
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha1.example", ip="192.0.2.1",
          tracking={"Google Analytics 4": ["G-GROUPA0001"]})
    _site(conn, cid, "alpha2.example", ip="198.51.100.2",
          tracking={"Google Analytics 4": ["G-GROUPA0001"]})
    _site(conn, cid, "beta1.example", ip="192.0.2.1",
          tracking={"Google Analytics 4": ["G-GROUPB0001"]})
    _site(conn, cid, "beta2.example", ip="203.0.113.2",
          tracking={"Google Analytics 4": ["G-GROUPB0001"]})
    out = cross_case_clusters(_indexed((conn, path, cid)))
    assert len(out["groups"]) == 2
    [link] = [l for l in out["related"] if l["type"] == SIGNAL_HOST_IP]
    assert link["domains"] == ["alpha1.example", "beta1.example"]
    assert link["spans_groups"] == [1, 2]


def test_link_inside_one_group_is_corroboration_not_a_related_link():
    conn, path = _case_db()
    cid = _case(conn)
    for d in ("alpha1.example", "alpha2.example"):
        _site(conn, cid, d, ip="192.0.2.5",
              tracking={"Google Analytics 4": ["G-GROUPA0001"]})
    out = cross_case_clusters(_indexed((conn, path, cid)))
    assert out["related"] == []
    [g] = out["groups"]
    assert [c["type"] for c in g["corroborating"]] == [SIGNAL_HOST_IP]


def test_network_link_is_dropped_when_the_exact_address_says_it_all():
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="192.0.2.5")
    _site(conn, cid, "beta.example", ip="192.0.2.5")
    _site(conn, cid, "gamma.example", ip="198.51.100.5")
    _site(conn, cid, "delta.example", ip="198.51.100.6")
    out = cross_case_clusters(_indexed((conn, path, cid)))
    by_type = {}
    for l in out["related"]:
        by_type.setdefault(l["type"], []).append(l["domains"])
    assert by_type[SIGNAL_HOST_IP] == [["alpha.example", "beta.example"]]
    # Same /24, different machines: only the network links them.
    assert by_type[SIGNAL_HOST_PREFIX] == [["delta.example", "gamma.example"]]


def test_widespread_network_is_suppressed_but_a_crowded_address_is_reported(monkeypatch):
    """A /24 that half the index sits in is a hosting provider. One address
    carrying many sites may be one operator's server — the finding — so its
    footprint is reported, never used to drop it."""
    monkeypatch.setattr(index_clusters, "CROSS_CASE_GENERIC_MIN_APEXES", 3)
    conn, path = _case_db()
    cid = _case(conn)
    for i in range(3):
        _site(conn, cid, f"net{i}.example", ip=f"198.51.100.{10 + i}")
        _site(conn, cid, f"box{i}.example", ip="192.0.2.50")
    out = cross_case_clusters(_indexed((conn, path, cid)))
    assert out["suppressed"]["by_type"] == {SIGNAL_HOST_PREFIX: 1}
    [link] = out["related"]
    assert link["type"] == SIGNAL_HOST_IP
    assert link["index_apex_count"] == 3


def test_values_shared_by_the_same_domains_travel_as_one_link():
    conn, path = _case_db()
    cid = _case(conn)
    for d in ("alpha.example", "beta.example"):
        _site(conn, cid, d, ip="192.0.2.5", path="/a")
        _site(conn, cid, d, ip="192.0.2.6", path="/b")
    out = cross_case_clusters(_indexed((conn, path, cid)))
    [link] = [l for l in out["related"] if l["type"] == SIGNAL_HOST_IP]
    assert link["value_count"] == 2
    assert [v["value"] for v in link["values"]] == ["192.0.2.5", "192.0.2.6"]


def test_bare_and_www_forms_are_one_site():
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="192.0.2.5")
    _site(conn, cid, "www.alpha.example", ip="192.0.2.5", path="/x")
    out = cross_case_clusters(_indexed((conn, path, cid)))
    assert out["related"] == []
    assert out["scope"]["domain_count"] == 1


def test_scope_lists_cases_and_names_the_ones_not_indexed():
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="192.0.2.5")
    other = _case(conn, "never indexed")
    idx = _indexed((conn, path, cid))
    out = cross_case_clusters(idx, cases=[(path, cid), (path, other)])
    assert [c["case_id"] for c in out["scope"]["cases"]] == [cid]
    assert out["scope"]["missing_cases"] == [{"source_db": path, "case_id": other}]


def test_scope_limits_the_view_but_not_the_footprint(monkeypatch):
    """Prevalence is read over the whole index: a narrow view must not make a
    widespread value look rare."""
    monkeypatch.setattr(index_clusters, "CROSS_CASE_GENERIC_MIN_APEXES", 3)
    conn, path = _case_db()
    seen, elsewhere = _case(conn, "seen"), _case(conn, "elsewhere")
    _site(conn, seen, "alpha.example", ip="198.51.100.1")
    _site(conn, seen, "beta.example", ip="198.51.100.2")
    _site(conn, elsewhere, "gamma.example", ip="198.51.100.3")
    idx = _indexed((conn, path, seen), (conn, path, elsewhere))
    out = cross_case_clusters(idx, cases=[(path, seen)])
    assert out["related"] == []
    assert out["suppressed"]["by_type"] == {SIGNAL_HOST_PREFIX: 1}


def test_a_case_indexed_before_hosting_addresses_is_named():
    """An index built by an older version has ASNs but no addresses; reading
    "no shared hosting" off it would report a check that never ran."""
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="192.0.2.5")
    idx = _indexed((conn, path, cid))
    assert cross_case_clusters(idx)["scope"]["reindex_for_hosting"] == []
    idx.execute("DELETE FROM signals WHERE signal_type = ?", (SIGNAL_HOST_IP,))
    stale = cross_case_clusters(idx)["scope"]["reindex_for_hosting"]
    assert [c["case_id"] for c in stale] == [cid]


def test_a_case_entirely_behind_a_proxy_is_not_called_stale():
    conn, path = _case_db()
    cid = _case(conn)
    _site(conn, cid, "alpha.example", ip="192.0.2.5", asn="13335")
    idx = _indexed((conn, path, cid))
    assert cross_case_clusters(idx)["scope"]["reindex_for_hosting"] == []
