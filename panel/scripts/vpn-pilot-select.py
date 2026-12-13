#!/usr/bin/env python3
"""Parse supported subscription records."""
import argparse
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


class Unsupported(Exception):
    pass


def label(u):
    name = unquote(u.fragment).split("?", 1)[0]
    return "".join(c for c in name if c.isprintable()).strip() or "Unnamed"


def parse(line):
    return urlsplit(line.strip()), parse_qs(urlsplit(line.strip()).query, keep_blank_values=True)


def first(q, key, default=""):
    vals = q.get(key, [default])
    if len(set(vals)) > 1:
        raise Unsupported("Conflicting URI parameters")
    return vals[0]


def tls_settings(u, q, fingerprint=False):
    g = lambda k, d="": first(q, k, d)
    tls = {"serverName": g("sni") or g("serverName") or u.hostname}
    insecure = any(g(k).lower() in ("1", "true", "yes") for k in ("insecure", "allowInsecure"))
    pin = g("pinSHA256") or g("pinnedPeerCertSha256")
    if pin:
        pin = pin.replace(":", "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", pin):
            raise Unsupported("Unsupported certificate pin format")
        tls["pinnedPeerCertSha256"] = pin
    elif insecure:
        raise Unsupported("Profile disables TLS verification without a certificate pin")
    if g("alpn"):
        tls["alpn"] = g("alpn").split(",")
    if fingerprint and g("fp"):
        tls["fingerprint"] = g("fp")
    return tls


def build_outbound(line):
    u, q = parse(line)
    g = lambda k, d="": first(q, k, d)
    if not u.hostname:
        raise Unsupported("Missing server address")
    try:
        port = u.port
    except ValueError:
        raise Unsupported("Complex or invalid port specification") from None
    if u.scheme == "vless":
        if not port or not u.username or u.password is not None:
            raise Unsupported("Missing or invalid VLESS endpoint")
        transport = g("type", "tcp")
        stream = {"network": "raw" if transport in ("tcp", "raw") else transport,
                  "security": g("security")}
        if transport in ("tcp", "raw"):
            if g("headerType", "none") not in ("", "none"):
                raise Unsupported("Nonstandard TCP header")
        elif transport == "grpc":
            stream["grpcSettings"] = {"serviceName": g("serviceName"),
                                      "multiMode": g("mode") == "multi"}
            if g("authority"):
                stream["grpcSettings"]["authority"] = g("authority")
        else:
            raise Unsupported("VLESS transport needs a separate importer")
        if stream["security"] == "reality":
            if not g("pbk") or not g("sni"):
                raise Unsupported("Missing REALITY parameters")
            stream["realitySettings"] = {"serverName": g("sni"), "fingerprint": g("fp") or "chrome",
                "password": g("pbk"), "shortId": g("sid"), "spiderX": g("spx") or "/"}
            if g("pqv"):
                stream["realitySettings"]["mldsa65Verify"] = g("pqv")
        elif stream["security"] == "tls":
            stream["tlsSettings"] = tls_settings(u, q, fingerprint=True)
        else:
            raise Unsupported("VLESS transport protection is not TLS or REALITY")
        return {"protocol": "vless", "settings": {"vnext": [{"address": u.hostname, "port": port,
            "users": [{"id": unquote(u.username), "encryption": g("encryption") or "none", "flow": g("flow")}]}]},
            "streamSettings": stream}
    if u.scheme in ("hysteria2", "hy2"):
        if g("mport") or g("ports") or g("hop-interval") or g("mportHopInt"):
            raise Unsupported("Port hopping needs a separate importer")
        auth = unquote(u.netloc.rsplit("@", 1)[0]) if "@" in u.netloc else ""
        stream = {"network": "hysteria", "security": "tls", "tlsSettings": tls_settings(u, q),
                  "hysteriaSettings": {"version": 2, "auth": auth}}
        obfs = g("obfs")
        if obfs and obfs != "none":
            if obfs != "salamander" or not g("obfs-password"):
                raise Unsupported("Unsupported Hysteria2 obfuscation")
            stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": g("obfs-password")}}]}
        return {"protocol": "hysteria", "settings": {"version": 2, "address": u.hostname, "port": port or 443}, "streamSettings": stream}
    raise Unsupported("Protocol needs a separate importer")


def profile_metadata(line):
    try:
        u, q = parse(line)
        protocol = u.scheme if u.scheme in ("vless", "hysteria2", "hy2", "vmess", "trojan", "ss", "hysteria") else "unknown"
        transport = first(q, "type", "tcp" if protocol == "vless" else "quic" if protocol in ("hysteria2", "hy2") else "default")
        security = first(q, "security", "tls" if protocol in ("hysteria2", "hy2") else "default")
        return f"{label(u)} [{protocol} / {transport if transport in ('tcp','raw','grpc','quic','ws','xhttp','httpupgrade','default') else 'other'} / {security if security in ('tls','reality','none','default') else 'other'}]"
    except Exception:
        return "Invalid profile"


