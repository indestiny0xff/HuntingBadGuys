"""Case relationship graph (nodes/edges for the vis.js view)."""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse

from .. import iam, repo
from ..auth import get_current_user
from ..models import UserInDB

log = logging.getLogger(__name__)
router = APIRouter()


# IOC categories shown as nodes besides emails and Telegram.
_EFI_CHANNELS = (
    ("discord", "Discord"),
    ("onion", "Onion"),
    ("whatsapp", "WhatsApp"),
    ("signal", "Signal"),
    ("pastebin", "Pastebin"),
)
_EFI_WALLETS = (
    ("crypto_btc", "Bitcoin"),
    ("crypto_eth", "Ethereum"),
    ("crypto_xmr", "Monero"),
    ("crypto_trc20", "Tron"),
    ("crypto_ltc", "Litecoin"),
)


def _cpe_label(cpe: str) -> str:
    """'cpe:/a:nginx:nginx:1.24.0' -> 'nginx 1.24.0'."""
    parts = [p for p in cpe.replace("cpe:2.3:", "cpe:/").split(":")[2:] if p and p != "*"]
    if len(parts) >= 3 and parts[0] == parts[1]:
        parts = parts[1:]
    return " ".join(parts[:3]) or cpe


def _nt_hosts(nt: dict, target: str) -> list[tuple[str, dict]]:
    """Hosts other than the target that a network capture saw, busiest first."""
    hosts: dict[str, dict] = {}
    own = (target or "").lower()
    for key, how in (
        ("fetch_calls", "fetch"),
        ("xhr_calls", "XHR"),
        ("websockets", "WebSocket"),
        ("other_calls", "loads"),
    ):
        for entry in nt.get(key) or []:
            url = entry.get("url") if isinstance(entry, dict) else entry
            try:
                host = (urlsplit(str(url)).hostname or "").lower()
            except ValueError:
                continue
            if not host or host == own or host.endswith("." + own):
                continue
            info = hosts.setdefault(host, {"count": 0, "how": how, "example": str(url)[:200]})
            info["count"] += 1
    return sorted(hosts.items(), key=lambda kv: -kv[1]["count"])


def build_case_graph(results: list[dict]) -> dict:
    """vis.js-ready nodes + edges + node metadata for a set of results.

    Cross-result connections are implicit: shared IP / NS / registrar / cert nodes
    are the same object in the graph, so two domains that resolve to the same IP
    are automatically linked through it.
    """
    nodes: dict[str, dict] = {}  # nid → node dict
    edges: list[dict] = []
    edge_set: set[tuple] = set()
    node_meta: dict[str, dict] = {}  # nid → detail metadata for frontend card
    # nid → kinds of result ("domain", "ip") that produced the node, so the
    # graph view can show the domain side, the IP side or both.
    seen_by: dict[str, set[str]] = {}
    current = {"kind": "domain"}
    imported: list[dict] = []

    def _node(nid: str, label: str, group: str, meta: dict) -> None:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "group": group}
            node_meta[nid] = {"type": group, "label": label, **meta}
        seen_by.setdefault(nid, set()).add(current["kind"])

    def _edge(src: str, dst: str, rel: str, dashes: bool = False) -> None:
        key = (src, dst, rel)
        if key not in edge_set:
            edge_set.add(key)
            edges.append({"from": src, "to": dst, "label": rel, "dashes": dashes, "arrows": "to"})

    for r in results:
        target = r.get("target", "")
        rid = r.get("_id", target)
        kind = r.get("kind", "domain")
        if kind == "file":  # imported samples are linked once every domain is known
            imported.append(r)
            continue
        current["kind"] = "ip" if kind == "ip" else "domain"

        # ── GeoIP helper (shared between domain A-records and standalone IPs) ──
        def _add_geo_for_ip(ip_nid: str, geo: dict) -> None:
            cc = geo.get("country_iso") or ""
            cn = geo.get("country_name") or cc
            city = geo.get("city") or ""
            tz = geo.get("timezone") or ""
            lat = geo.get("latitude")
            lon = geo.get("longitude")
            if cc:
                cnid = f"country_{cc}"
                _node(
                    cnid,
                    f"{cc}",
                    "country",
                    {"Country": cn, "ISO": cc, "Continent": geo.get("continent", "")},
                )
                _edge(ip_nid, cnid, "country")
            if city:
                city_nid = f"city_{cc}_{city}"
                _node(
                    city_nid,
                    city,
                    "city",
                    {"City": city, "Country": cn, "Timezone": tz, "Lat": lat, "Lon": lon},
                )
                _edge(ip_nid, city_nid, "city")

        # ── IP helper (shared between A-record IPs and standalone IP results) ──
        def _add_ip(ip: str, geo_list: list, asn_src: dict | None = None) -> str:
            nid = f"ip_{ip}"
            _node(nid, ip, "ip", {"IP": ip})
            # Geo
            for geo in geo_list:
                if geo.get("ip") == ip or "ip" not in geo:
                    _add_geo_for_ip(nid, geo)
                    node_meta[nid].update(
                        {
                            k: v
                            for k, v in {
                                "Country": geo.get("country_name") or geo.get("country_iso"),
                                "City": geo.get("city"),
                                "ASN": (asn_src or {}).get("asn_description"),
                            }.items()
                            if v
                        }
                    )
                    break
            # ASN from BGP (if provided)
            if asn_src and asn_src.get("asn"):
                asn_nid = f"asn_{asn_src['asn']}"
                _node(
                    asn_nid,
                    asn_src["asn"],
                    "asn",
                    {
                        "ASN": asn_src["asn"],
                        "Description": asn_src.get("asn_description", ""),
                        "Country": asn_src.get("asn_country_code", ""),
                        "Registry": asn_src.get("asn_registry", ""),
                        "CIDR": asn_src.get("asn_cidr", ""),
                    },
                )
                _edge(nid, asn_nid, "ASN")
            return nid

        if kind == "domain":
            status = r.get("final_status")
            _node(
                rid,
                target,
                "domain",
                {
                    "Domain": target,
                    "Status": status,
                    "Final URL": r.get("final_url", ""),
                    "Screenshot": "yes" if r.get("has_screenshot") else "no",
                    "Scanned": r.get("scanned_at", ""),
                },
            )

            dns = r.get("dns") or {}
            geo_ips = r.get("geo_ips") or []

            # A / AAAA records
            for ip in dns.get("A") or []:
                ip_nid = _add_ip(ip, geo_ips)
                _edge(rid, ip_nid, "A")
            for ip in (dns.get("AAAA") or [])[:4]:
                ip_nid = _add_ip(ip, [])
                _edge(rid, ip_nid, "AAAA")

            # CNAME
            for cname in (dns.get("CNAME") or [])[:3]:
                cnid = f"cname_{cname}"
                _node(cnid, cname[:30], "cname", {"CNAME": cname})
                _edge(rid, cnid, "CNAME")

            # NS records
            for ns in (dns.get("NS") or [])[:6]:
                nid = f"ns_{ns}"
                _node(nid, ns[:30], "ns", {"Nameserver": ns})
                _edge(rid, nid, "NS")

            # MX records
            for mx in (dns.get("MX") or [])[:4]:
                exch = mx.get("exchange", "") if isinstance(mx, dict) else str(mx)
                prio = mx.get("priority", "") if isinstance(mx, dict) else ""
                if not exch:
                    continue
                nid = f"mx_{exch}"
                _node(nid, exch[:30], "mx", {"Exchange": exch, "Priority": prio})
                _edge(rid, nid, "MX")

            # TXT (interesting ones only)
            for txt in (dns.get("TXT") or [])[:8]:
                if any(
                    k in txt.lower()
                    for k in (
                        "spf",
                        "dkim",
                        "dmarc",
                        "v=spf",
                        "v=dkim",
                        "google",
                        "microsoft",
                        "verification",
                    )
                ):
                    nid = f"txt_{hash(txt) & 0xFFFFFF:06x}"
                    _node(nid, txt[:25], "txt", {"TXT": txt})
                    _edge(rid, nid, "TXT", dashes=True)

            # WHOIS
            w = r.get("whois") or {}
            if w.get("registrar"):
                reg_key = w["registrar"][:50].lower().replace(" ", "_")
                nid = f"reg_{reg_key}"
                _node(
                    nid,
                    w["registrar"][:22],
                    "registrar",
                    {
                        "Registrar": w["registrar"],
                        "Created": w.get("creation_date", ""),
                        "Expires": w.get("expiration_date", ""),
                    },
                )
                _edge(rid, nid, "registrar")
            for email in (w.get("emails") or [])[:4]:
                nid = f"email_{email}"
                _node(nid, email[:30], "email", {"Email": email, "Source": "WHOIS"})
                _edge(rid, nid, "WHOIS email")
            for ns in (w.get("nameservers") or [])[:4]:
                ns_nid = f"ns_{ns.lower()}"
                _node(ns_nid, ns[:30], "ns", {"Nameserver": ns, "Source": "WHOIS"})
                _edge(rid, ns_nid, "NS (WHOIS)")

            # Certificates
            for cert in (r.get("certs") or [])[:5]:
                cn = cert.get("common_name") or ""
                if not cn:
                    continue
                cert_nid = f"cert_{cn[:50]}"
                _node(
                    cert_nid,
                    cn[:22],
                    "cert",
                    {
                        "CN": cn,
                        "Not Before": cert.get("not_before", ""),
                        "Not After": cert.get("not_after", ""),
                        "SANs": ", ".join((cert.get("san") or [])[:10]),
                    },
                )
                _edge(rid, cert_nid, "cert")
                # Cert issuer
                issuer = cert.get("issuer") or ""
                if issuer:
                    iss_key = issuer[:40].lower().replace(" ", "_")
                    iss_nid = f"issuer_{iss_key}"
                    _node(iss_nid, issuer[:22], "cert_issuer", {"Issuer": issuer})
                    _edge(cert_nid, iss_nid, "issued by")
                # SAN domains (as domain nodes if they differ from target)
                for san in (cert.get("san") or [])[:8]:
                    san_clean = san.lstrip("*.")
                    if san_clean and san_clean != target and not san_clean.startswith("*"):
                        san_nid = f"san_{san_clean[:50]}"
                        _node(san_nid, san[:22], "san", {"SAN": san, "Cert": cn})
                        _edge(cert_nid, san_nid, "SAN", dashes=True)

            # Crawled files (200 OK only, max 15)
            for f in r.get("crawled_files") or []:
                if f.get("status_code") == 200:
                    fpath = f.get("path", "")
                    sha1 = f.get("sha1", "")
                    # Share file nodes by sha1 if available (same file across domains)
                    fnid = f"file_sha1_{sha1}" if sha1 else f"file_{rid}_{fpath}"
                    _node(
                        fnid,
                        fpath[-25:] if len(fpath) > 25 else fpath,
                        "file",
                        {
                            "Path": fpath,
                            "URL": f.get("url", ""),
                            "Type": f.get("content_type", ""),
                            "Size": f.get("size", ""),
                            "SHA1": sha1,
                            "MinHash": f.get("minhash", ""),
                        },
                    )
                    _edge(rid, fnid, "file")

            # Root files (200 only, max 6)
            for f in r.get("root_files") or []:
                if f.get("status_code") == 200 and f.get("sha1"):
                    fpath = f.get("path", "")
                    fnid = f"rootfile_sha1_{f['sha1']}"
                    _node(
                        fnid,
                        fpath,
                        "file",
                        {
                            "Path": fpath,
                            "URL": f.get("url", ""),
                            "Type": f.get("content_type", ""),
                            "Size": f.get("size", ""),
                            "SHA1": f["sha1"],
                            "Source": "root file",
                        },
                    )
                    _edge(rid, fnid, "root file", dashes=True)

            # HTTP redirect chain
            chain = r.get("chain") or []
            if len(chain) > 1:
                final = chain[-1]
                fu = final.get("url", "")
                fu_host = fu.split("/")[2] if "//" in fu else ""
                if fu_host and fu_host != target:
                    fnid = f"redirect_{fu_host[:50]}"
                    _node(
                        fnid,
                        fu_host[:28],
                        "redirect",
                        {
                            "URL": fu,
                            "Status": final.get("status_code", ""),
                            "Chain length": len(chain),
                        },
                    )
                    _edge(rid, fnid, "→ redirect")

            # EFI extracted emails
            efi = r.get("efi") or {}
            for em in (efi.get("emails") or [])[:3]:
                nid = f"email_{em}"
                _node(nid, em[:30], "email", {"Email": em, "Source": "EFI"})
                _edge(rid, nid, "EFI email", dashes=True)
            for tg in (efi.get("telegram") or [])[:2]:
                nid = f"tg_{tg}"
                _node(nid, tg[:28], "social", {"Telegram": tg})
                _edge(rid, nid, "Telegram", dashes=True)
            # Other channels, hidden services and wallets found in the pages
            for cat, title in _EFI_CHANNELS:
                for value in (efi.get(cat) or [])[:2]:
                    value = str(value)
                    nid = f"{cat}_{value[:80]}"
                    _node(nid, value[:28], "social", {title: value, "Source": "EFI"})
                    _edge(rid, nid, title, dashes=True)
            for cat, coin in _EFI_WALLETS:
                for value in (efi.get(cat) or [])[:2]:
                    value = str(value)
                    nid = f"wallet_{value}"
                    _node(nid, value[:14] + "...", "wallet", {"Wallet": value, "Coin": coin})
                    _edge(rid, nid, coin, dashes=True)

            # Network capture: other hosts the page talked to
            for host, info in _nt_hosts(r.get("nt") or {}, target)[:12]:
                nid = f"nethost_{host}"
                _node(nid, host[:30], "nethost", {"Host": host, "Source": "Network capture"})
                node_meta[nid].setdefault("Requests", 0)
                node_meta[nid]["Requests"] += info["count"]
                node_meta[nid]["Example"] = info["example"]
                _edge(rid, nid, info["how"], dashes=True)

        elif kind == "ip":
            bgp = r.get("bgp") or {}
            asn_info = bgp.get("asn") or {}
            geo = r.get("geo") or {}
            ip_nid = _add_ip(target, [geo] if geo else [], asn_info)

            # BGP prefix
            prefix_info = bgp.get("prefix") or {}
            if prefix_info.get("prefix"):
                pfx = prefix_info["prefix"]
                pfx_nid = f"cidr_{pfx}"
                _node(
                    pfx_nid,
                    pfx,
                    "cidr",
                    {
                        "CIDR": pfx,
                        "Name": prefix_info.get("name", ""),
                        "Description": prefix_info.get("description", ""),
                        "Country": prefix_info.get("country_code", ""),
                    },
                )
                _edge(ip_nid, pfx_nid, "prefix")

            # Host probe: services, the software behind them, hostnames, OS
            hig = r.get("hig") or {}
            open_ports = [
                p
                for p in (hig.get("ports") or [])
                if isinstance(p, dict) and (p.get("state") or "open") == "open"
            ]
            for port in open_ports[:40]:
                number = port.get("port")
                proto = port.get("protocol") or "tcp"
                service = port.get("service") or ""
                product = " ".join(x for x in (port.get("product"), port.get("version")) if x)
                cpes = [c for c in (port.get("cpe") or []) if c]
                svc_nid = f"svc_{target}_{proto}_{number}"
                _node(
                    svc_nid,
                    f"{number}/{proto} {service}".strip(),
                    "service",
                    {
                        "IP": target,
                        "Port": f"{number}/{proto}",
                        "Service": service,
                        "Product": product,
                        "Details": port.get("extra_info") or "",
                        "CPE": ", ".join(cpes),
                    },
                )
                _edge(ip_nid, svc_nid, "port")
                # One node per software, shared by every host that runs it.
                key = cpes[0] if cpes else product
                if key:
                    sw_nid = f"sw_{key[:120]}"
                    _node(
                        sw_nid,
                        (product or _cpe_label(key))[:30],
                        "software",
                        {"Software": product or _cpe_label(key), "CPE": ", ".join(cpes)},
                    )
                    _edge(svc_nid, sw_nid, "runs")
            for hostname in (hig.get("hostnames") or [])[:5]:
                ptr_nid = f"ptr_{str(hostname)[:50]}"
                _node(ptr_nid, str(hostname)[:28], "ptr", {"PTR": hostname, "IP": target})
                _edge(ip_nid, ptr_nid, "hostname", dashes=True)
            os_name = next(
                (m.get("name") for m in (hig.get("os_matches") or []) if isinstance(m, dict)), None
            )
            if os_name:
                os_nid = f"os_{os_name[:80]}"
                _node(os_nid, os_name[:30], "os", {"Operating system": os_name})
                _edge(ip_nid, os_nid, "OS", dashes=True)

            # HE.net PTR/DNS records
            for rec in (bgp.get("he_dns_records") or [])[:5]:
                hostname = rec.get("Hostname") or rec.get("hostname") or ""
                if hostname:
                    ptr_nid = f"ptr_{hostname[:50]}"
                    _node(ptr_nid, hostname[:28], "ptr", {"PTR": hostname, "IP": target})
                    _edge(ip_nid, ptr_nid, "PTR", dashes=True)

    # Imported samples: one node per import, tied to the domain it was linked to
    # (the scanned result of that domain when the case has one).
    current["kind"] = "domain"
    by_target = {
        str(r.get("target", "")).lower(): r.get("_id")
        for r in results
        if r.get("kind") == "domain" and r.get("_id") in nodes
    }
    for r in imported:
        rid = r.get("_id", "")
        fnid = f"import_{rid}"
        names = [str(e.get("path", "")).lstrip("/") for e in r.get("efa") or []]
        _node(
            fnid,
            str(r.get("target", ""))[:28],
            "file",
            {
                "File": r.get("target"),
                "Imported": r.get("scanned_at"),
                "SHA-256": r.get("sha256"),
                "Files": ", ".join(names[:8]),
                "result_id": rid,
            },
        )
        domain = str(r.get("related_domain") or "").lower()
        if domain:
            dnid = by_target.get(domain) or f"linked_{domain}"
            _node(dnid, domain, "domain", {"Domain": domain, "Note": "Linked by hand, not scanned"})
            _edge(dnid, fnid, "sample")

    for nid, node in nodes.items():
        node["kinds"] = sorted(seen_by.get(nid, ()))
    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "node_meta": node_meta,
        "result_count": len(results),
    }


@router.get("/cases/{case_id}/graph")
async def case_graph(
    case_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Relationship graph of every result in a case the caller may view."""
    if repo.find_case(case_id)[1] is not None:
        iam.authorize_case(current_user, None, case_id, "case.view")
        results = [r for _, r in repo.case_results(case_id)]
    else:
        results = repo.own_results(current_user.id, case_id)
    if not results:
        raise HTTPException(status_code=404, detail="No results found for this case")
    return JSONResponse(build_case_graph(results))
