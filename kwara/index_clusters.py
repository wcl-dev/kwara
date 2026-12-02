"""Group landing domains across cases, reading only the cross-case index.

`analyze clusters` partitions ONE case into operator groups. This does the
same over several cases — or every case in the index — and because it reads
the index rather than a case DB, cases filed in different DB files can be
grouped together. It is the answer to "these sites were investigated in
three separate cases; are they one estate?"

The model is clusters.py's, deliberately, so a group means the same thing
whichever view produced it:

  • BINDING — a shared tracking ID (GA, AdSense, Meta… but not GTM), a shared
    TLS certificate, a byte-identical ads.txt file (the index stores only
    files whose bytes were verified). Connected components over these are the
    groups, tier 確證同群.
  • RELATED, never merging (相關未證實) — a GTM container, the hosting address
    and the network around it, a response-header value, an operator-tier
    ads.txt account, an ads.txt OWNERDOMAIN / MANAGERDOMAIN, a tag ID seen only
    in network traffic. Each is shown with the domains it links and the
    groups those sit in; none of them can join two groups.
  • Not used — final_domain (identity, not a link), registrar and ASN (shared
    by whole industries), third-party endpoints (mostly ad tech; `index
    crosslinks` is the cut of them that means something).

Prevalence is measured over the WHOLE index, not the cases in view: a narrow
view hides how far a value spreads. A related value carried by
CROSS_CASE_GENERIC_MIN_APEXES or more registrable domains is shared
infrastructure and is left out, with a count of what was left out. That rule
is NOT applied to the exact host address or to a GTM container — one operator
putting thirty sites on one server is the finding, not noise — so for those
the footprint is reported and the reader weighs it, as clusters.py does for
GTM.

Domains are compared as hostnames with a leading "www." dropped, so the bare
and www forms of one site are one node, while two subdomains of one apex stay
two sites (a link between them is flagged `same_apex`).

Pure read of the index DB.
"""
from __future__ import annotations

import sqlite3
from collections import defaultdict

from .clusters import GTM_READINGS, TIER_CONFIRMED, TIER_RELATED, _UF
from .config import CROSS_CASE_GENERIC_MIN_APEXES, HOST_IP_PROXY_ASNS
from .index_db import (
    SIGNAL_ADS_TXT_MANAGER,
    SIGNAL_ASN,
    SIGNAL_ADS_TXT_OWNER,
    SIGNAL_ADS_TXT_SELLER,
    SIGNAL_ADS_TXT_TEMPLATE,
    SIGNAL_CERT_SERIAL,
    SIGNAL_FINAL_DOMAIN,
    SIGNAL_GTM_CONTAINER,
    SIGNAL_HEADER_VALUE,
    SIGNAL_HOST_IP,
    SIGNAL_HOST_PREFIX,
    SIGNAL_NETWORK_TAG_ID,
    SIGNAL_TRACKING_ID,
)
from .utils.domain import extract_domain_from_url

BINDING_TYPES: tuple[str, ...] = (
    SIGNAL_TRACKING_ID,
    SIGNAL_CERT_SERIAL,
    SIGNAL_ADS_TXT_TEMPLATE,
)
# Order is the reading order of the output: the most specific links first.
RELATED_TYPES: tuple[str, ...] = (
    SIGNAL_HOST_IP,
    SIGNAL_GTM_CONTAINER,
    SIGNAL_HOST_PREFIX,
    SIGNAL_ADS_TXT_SELLER,
    SIGNAL_ADS_TXT_OWNER,
    SIGNAL_ADS_TXT_MANAGER,
    SIGNAL_HEADER_VALUE,
    SIGNAL_NETWORK_TAG_ID,
)
# Footprint reported, never used to drop the link (see module docstring).
FOOTPRINT_REPORTED_ONLY = frozenset({SIGNAL_HOST_IP, SIGNAL_GTM_CONTAINER})

# Both readings travel with every hosting link, as GTM_READINGS do with a
# container: the data cannot tell them apart, so neither may be dropped.
HOST_READINGS = (
    "同一經營者自行架設或租用的主機",
    "架站或代管業者把不同客戶放在同一台主機或同一段位址",
)


def _node(domain: str | None) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    return d[4:] if d.startswith("www.") else d


def cross_case_clusters(
    index_conn: sqlite3.Connection,
    cases: list[tuple[str, int]] | None = None,
) -> dict:
    """Groups and related links over `cases` — (source_db, case_id) pairs —
    or over every case in the index when `cases` is None.

    Returns:
      scope      the cases actually found in the index, any asked for that
                 are not there, and any indexed before hosting addresses were
                 (`index build` again for both)
      groups     confirmed groups (2+ domains), each with the binding signals
                 that formed it, the cases its domains came from, and the
                 related links that stay inside it (`corroborating`)
      related    non-binding links that reach outside a single group — one
                 per (type, set of domains), every shared value listed with
                 its footprint across the whole index
      suppressed related values left out as shared infrastructure, by type
    """
    wanted = set(cases) if cases is not None else None

    def _in_scope(source_db: str, case_id: int) -> bool:
        return wanted is None or (source_db, case_id) in wanted

    types = (SIGNAL_FINAL_DOMAIN, SIGNAL_ASN) + BINDING_TYPES + RELATED_TYPES
    marks = ",".join("?" * len(types))
    rows = index_conn.execute(
        f"""SELECT signal_type, signal_value, platform, source_db, case_id,
                   case_title, final_domain
              FROM signals WHERE signal_type IN ({marks})""",
        types,
    ).fetchall()

    # Footprint of every value across the whole index, in registrable domains.
    footprint: dict[tuple[str, str], set[str]] = defaultdict(set)
    # In scope: which nodes carry each value, from which cases, under what label.
    carriers: dict[tuple[str, str], set[str]] = defaultdict(set)
    value_cases: dict[tuple[str, str], set[tuple[str, int]]] = defaultdict(set)
    label: dict[tuple[str, str], str] = {}
    node_cases: dict[str, set[tuple[str, int]]] = defaultdict(set)
    case_titles: dict[tuple[str, int], str] = {}
    # Cases that should carry hosting addresses and carry none: indexed before
    # host_ip existed. Without this, an old index answers "no shared hosting"
    # when the truth is "never looked".
    hosted_asn_cases: set[tuple[str, int]] = set()
    host_ip_cases: set[tuple[str, int]] = set()

    for r in rows:
        stype, value = r["signal_type"], r["signal_value"]
        node = _node(r["final_domain"])
        if not node:
            continue
        key = (stype, value)
        apex = extract_domain_from_url(node) or node
        footprint[key].add(apex)
        case_key = (r["source_db"], r["case_id"])
        if not _in_scope(*case_key):
            continue
        case_titles.setdefault(case_key, r["case_title"] or "")
        node_cases[node].add(case_key)
        if stype == SIGNAL_ASN:
            if str(value).upper().removeprefix("AS") not in HOST_IP_PROXY_ASNS:
                hosted_asn_cases.add(case_key)
            continue
        if stype == SIGNAL_HOST_IP:
            host_ip_cases.add(case_key)
        if stype == SIGNAL_FINAL_DOMAIN:
            continue
        carriers[key].add(node)
        value_cases[key].add(case_key)
        if r["platform"] and key not in label:
            label[key] = r["platform"]

    def _case_list(keys) -> list[dict]:
        return [{"source_db": s, "case_id": c, "case_title": case_titles.get((s, c), "")}
                for s, c in sorted(keys)]

    # ── confirmed groups: components over binding signals ─────────────────
    uf = _UF()
    binding: list[dict] = []
    for stype in BINDING_TYPES:
        for (t, value), nodes in carriers.items():
            if t != stype or len(nodes) < 2:
                continue
            members = sorted(nodes)
            for n in members[1:]:
                uf.union(members[0], n)
            binding.append({"type": stype, "platform": label.get((t, value)),
                            "value": value, "domains": members})

    comps: dict[str, list[str]] = defaultdict(list)
    for n in list(uf.parent):
        comps[uf.find(n)].append(n)
    ordered = sorted((sorted(v) for v in comps.values() if len(v) >= 2),
                     key=lambda v: (-len(v), v[0]))
    node_group = {n: gid for gid, members in enumerate(ordered, 1) for n in members}

    groups = []
    for gid, members in enumerate(ordered, 1):
        sigs = [b for b in binding if node_group.get(b["domains"][0]) == gid]
        groups.append({
            "group_id": gid,
            "tier": TIER_CONFIRMED,
            "domains": members,
            "domain_count": len(members),
            "cases": _case_list(set().union(*(node_cases[n] for n in members))),
            "signals": sorted(sigs, key=lambda s: (BINDING_TYPES.index(s["type"]),
                                                   s["value"])),
        })

    # ── related links: never merge, footprint reported ────────────────────
    # One link per (type, set of domains): two sites copying one ad stack
    # share a dozen accounts, and listing each as its own link said the same
    # thing a dozen times — on a 39-case index, the 128 account links that
    # reached outside a group covered only 67 distinct domain sets. The values
    # travel together inside the link.
    suppressed: dict[str, int] = defaultdict(int)
    bundles: dict[tuple[str, frozenset[str]], list[tuple[str, str]]] = defaultdict(list)
    host_ip_sets: set[frozenset[str]] = set()     # filled first: RELATED_TYPES order
    for stype in RELATED_TYPES:
        for (t, value), nodes in sorted(carriers.items()):
            if t != stype or len(nodes) < 2:
                continue
            members = frozenset(nodes)
            if stype == SIGNAL_HOST_IP:
                host_ip_sets.add(members)
            elif stype == SIGNAL_HOST_PREFIX and members in host_ip_sets:
                continue          # says nothing the exact address did not
            reach = len(footprint[(t, value)])
            if stype not in FOOTPRINT_REPORTED_ONLY and reach >= CROSS_CASE_GENERIC_MIN_APEXES:
                suppressed[stype] += 1
                continue
            bundles[(stype, members)].append((t, value))

    related: list[dict] = []
    corroboration: dict[int, list[dict]] = defaultdict(list)
    for (stype, members), keys in bundles.items():
        values = sorted(({"value": v, "platform": label.get((t, v)),
                          "index_apex_count": len(footprint[(t, v)])}
                         for t, v in keys),
                        key=lambda x: (x["index_apex_count"], x["value"]))
        apexes = {extract_domain_from_url(n) or n for n in members}
        link = {
            "type": stype,
            "tier": TIER_RELATED,
            "values": values,
            "value_count": len(values),
            "domains": sorted(members),
            "domain_count": len(members),
            # The rarest value decides how specific the link is.
            "index_apex_count": values[0]["index_apex_count"],
            "same_apex": len(apexes) == 1,
            "cases": _case_list(set().union(*(value_cases[k] for k in keys))),
            "spans_groups": sorted({node_group[n] for n in members
                                    if n in node_group}),
        }
        if stype in (SIGNAL_HOST_IP, SIGNAL_HOST_PREFIX):
            link["readings"] = list(HOST_READINGS)
        elif stype == SIGNAL_GTM_CONTAINER:
            link["readings"] = list(GTM_READINGS)
        # A link whose every end already sits in one confirmed group connects
        # nothing new, so it is listed under that group as corroboration and
        # kept out of the links that reach outside a group.
        if (len(link["spans_groups"]) == 1
                and all(n in node_group for n in members)):
            corroboration[link["spans_groups"][0]].append(
                {k: link[k] for k in ("type", "values", "domains")})
            continue
        related.append(link)

    related.sort(key=lambda x: (RELATED_TYPES.index(x["type"]), x["same_apex"],
                                x["index_apex_count"], -x["domain_count"],
                                x["domains"]))
    for g in groups:
        g["corroborating"] = sorted(
            corroboration.get(g["group_id"], []),
            key=lambda c: (RELATED_TYPES.index(c["type"]), c["domains"]))

    found = set(case_titles)
    missing = sorted(wanted - found) if wanted is not None else []
    grouped = set(node_group)
    return {
        "scope": {
            "cases": _case_list(found),
            "missing_cases": [{"source_db": s, "case_id": c} for s, c in missing],
            "domain_count": len(node_cases),
            "grouped_domain_count": len(grouped),
            # Re-run `index build` for these before reading the absence of a
            # hosting link as a finding.
            "reindex_for_hosting": _case_list(hosted_asn_cases - host_ip_cases),
        },
        "groups": groups,
        "related": related,
        "suppressed": {
            "generic_min_apexes": CROSS_CASE_GENERIC_MIN_APEXES,
            "by_type": dict(suppressed),
        },
    }
