"""Case graph: host-probe services, extra findings and the domain / IP split."""

from app.routes.graph import _cpe_label, build_case_graph

DOMAIN = {
    "_id": "d1",
    "target": "shop.example",
    "kind": "domain",
    "dns": {"A": ["203.0.113.5"]},
    "efi": {
        "telegram": ["t.me/seller"],
        "discord": ["discord.gg/abc"],
        "crypto_btc": ["bc1qexamplewalletaddress0000000000000000"],
    },
    "nt": {
        "dynamic": True,
        "fetch_calls": [
            {"url": "https://api.collector.example/v1/log", "method": "POST"},
            {"url": "https://api.collector.example/v1/ping", "method": "GET"},
            {"url": "https://shop.example/cart", "method": "GET"},
            {"url": "https://cdn.shop.example/a.js", "method": "GET"},
        ],
        "websockets": ["wss://live.panel.example/socket"],
    },
}
IP = {
    "_id": "i1",
    "target": "203.0.113.5",
    "kind": "ip",
    "hig": {
        "hostnames": ["mail.shop.example"],
        "os_matches": [{"name": "Linux 5.x", "accuracy": "95"}],
        "ports": [
            {
                "port": 443,
                "protocol": "tcp",
                "state": "open",
                "service": "https",
                "product": "nginx",
                "version": "1.24.0",
                "cpe": ["cpe:/a:nginx:nginx:1.24.0"],
            },
            {
                "port": 22,
                "protocol": "tcp",
                "state": "open",
                "service": "ssh",
                "product": "OpenSSH",
                "version": "9.2",
                "cpe": [],
            },
            {"port": 25, "protocol": "tcp", "state": "filtered", "service": "smtp"},
        ],
    },
}
OTHER_IP = {
    "_id": "i2",
    "target": "203.0.113.9",
    "kind": "ip",
    "hig": {"ports": [{"port": 8443, "state": "open", "service": "https", "product": "nginx",
                       "version": "1.24.0", "cpe": ["cpe:/a:nginx:nginx:1.24.0"]}]},
}  # fmt: skip


def _by_group(graph, group):
    return [n for n in graph["nodes"] if n["group"] == group]


def test_host_probe_services_and_software_are_in_the_graph():
    g = build_case_graph([IP, OTHER_IP])
    services = {n["label"] for n in _by_group(g, "service")}
    assert services == {"443/tcp https", "22/tcp ssh", "8443/tcp https"}  # filtered port left out
    meta = g["node_meta"]["svc_203.0.113.5_tcp_443"]
    assert meta["Product"] == "nginx 1.24.0" and meta["CPE"] == "cpe:/a:nginx:nginx:1.24.0"
    # The same software on two hosts is one node, so the hosts are linked through it.
    software = _by_group(g, "software")
    assert sorted(n["label"] for n in software) == ["OpenSSH 9.2", "nginx 1.24.0"]
    nginx = next(n["id"] for n in software if n["label"].startswith("nginx"))
    assert len([e for e in g["edges"] if e["to"] == nginx]) == 2
    assert [n["label"] for n in _by_group(g, "os")] == ["Linux 5.x"]
    assert "mail.shop.example" in {n["label"] for n in _by_group(g, "ptr")}


def test_findings_of_other_sections_are_in_the_graph():
    g = build_case_graph([DOMAIN])
    assert {n["label"] for n in _by_group(g, "social")} >= {"t.me/seller", "discord.gg/abc"}
    assert len(_by_group(g, "wallet")) == 1
    hosts = {n["label"] for n in _by_group(g, "nethost")}
    assert hosts == {
        "api.collector.example",
        "live.panel.example",
    }  # the site's own hosts are left out
    assert g["node_meta"]["nethost_api.collector.example"]["Requests"] == 2


def test_nodes_say_which_kind_of_result_they_come_from():
    g = build_case_graph([DOMAIN, IP])
    kinds = {n["id"]: n["kinds"] for n in g["nodes"]}
    assert kinds["d1"] == ["domain"]
    assert kinds["ip_203.0.113.5"] == ["domain", "ip"]  # the domain's address and a scanned IP
    assert kinds["svc_203.0.113.5_tcp_443"] == ["ip"]
    assert all(k for k in kinds.values())


def test_cpe_label():
    assert _cpe_label("cpe:/a:nginx:nginx:1.24.0") == "nginx 1.24.0"
    assert _cpe_label("cpe:2.3:a:openbsd:openssh:9.2:*:*") == "openbsd openssh 9.2"
