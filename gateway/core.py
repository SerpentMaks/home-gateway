import copy
HP = 'GW_ADDRESS'
ROUTER = 'GW_ROUTER'
DNS_PORT = 19553
FAKE_POOL = '198.18.0.0/16'
SOCKS_PORT = 19480
TPROXY_PORT = 19481

def build(outbound, domains):
    outbound = dict(outbound, tag="ordinary-vpn")
    base = {"log": {"loglevel": "warning", "access": "none"}, "inbounds": [
        {"tag": "local-check", "listen": "127.0.0.1", "port": SOCKS_PORT,
         "protocol": "socks", "settings": {"auth": "noauth", "udp": False}},
        {"tag": "transparent", "listen": "127.0.0.1", "port": TPROXY_PORT,
         "protocol": "tunnel", "settings": {"allowedNetwork": "tcp,udp", "followRedirect": True},
         "streamSettings": {"sockopt": {"tproxy": "tproxy"}}}
    ], "outbounds": [outbound]}
    return xray_candidate(base, sorted(domains))


def xray_candidate(old, domains):
    if any(k in old for k in ("dns", "fakedns", "routing")):
        raise RuntimeError("Existing Xray DNS/routing config; inspect before modifying")
    if len(old.get("outbounds", [])) != 1 or old["outbounds"][0].get("tag") != "ordinary-vpn" or old["outbounds"][0].get("protocol") not in ("vless", "hysteria"):
        raise RuntimeError("Unexpected core outbound configuration")
    if set(x.get("tag") for x in old.get("inbounds", [])) != {"local-check", "transparent"}:
        raise RuntimeError("Unexpected core inbound configuration")
    settings = old["outbounds"][0]["settings"]
    endpoint = settings.get("vnext", [settings])[0]["address"].lower().rstrip(".")
    if any(endpoint == d or endpoint.endswith("." + d) for d in domains):
        raise RuntimeError("VPN server endpoint overlaps selected domain")
    config = copy.deepcopy(old)
    transparent = next(x for x in config["inbounds"] if x["tag"] == "transparent")
    if "sniffing" in transparent:
        raise RuntimeError("Unexpected pre-existing sniffing configuration")
    transparent["sniffing"] = {"enabled": True, "destOverride": ["fakedns"], "metadataOnly": True, "routeOnly": False}
    match = ["domain:" + d for d in domains]
    # Tunnel destination is only a placeholder; all DNS is handled by the
    # local DNS outbound, whose final rule refuses unapproved questions.
    config["inbounds"].append({"tag": "policy-fake-dns", "listen": "127.0.0.1", "port": DNS_PORT,
        "protocol": "tunnel", "settings": {"allowedNetwork": "tcp,udp", "rewriteAddress": "9.9.9.9",
                                             "rewritePort": 53, "followRedirect": False}})
    config["fakedns"] = {"ipPool": FAKE_POOL, "poolSize": 32768}
    config["dns"] = {"servers": [{"address": "fakedns", "domains": match, "skipFallback": True,
                                   "queryStrategy": "UseIPv4"}, "localhost"],
                     "disableFallbackIfMatch": True, "queryStrategy": "UseIP"}
    config["outbounds"].extend([
        {"tag": "policy-dns-out", "protocol": "dns", "settings": {"rules": [
            {"action": "hijack", "qType": 1, "domain": match},
            {"action": "return", "rCode": 0, "domain": match},
            {"action": "return", "rCode": 5}]}},
        {"tag": "policy-fake-reject", "protocol": "blackhole", "settings": {}}
    ])
    config["routing"] = {"domainStrategy": "AsIs", "rules": [
        {"type": "field", "inboundTag": ["policy-fake-dns"], "outboundTag": "policy-dns-out"},
        {"type": "field", "ip": [FAKE_POOL], "outboundTag": "policy-fake-reject"}
    ]}
    return config


def dnsmasq_text(domains):
    head = ["port=53", "listen-address=" + HP, "bind-interfaces", "no-resolv", "no-poll", "no-hosts",
            "strict-order", "server=127.0.0.1#19554", "server=" + ROUTER, "cache-size=0", "max-ttl=60", "domain-needed", "no-dhcp-interface=GW_DEVICE"]
    # More specific conditional servers do not fall back to default upstream.
    return "\n".join(head + [f"server=/{d}/127.0.0.1#{DNS_PORT}" for d in domains]) + "\n"


