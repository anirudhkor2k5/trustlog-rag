"""Offline IP -> country enrichment for real logs, using the free DB-IP "IP to Country Lite" database
(CC BY 4.0, https://db-ip.com, no account needed). Writes raw/geoip.csv, which the Rust parser reads.

Caveat: the database reflects today's allocations, so countries for 2005/2015 logs are approximate.
"""
from __future__ import annotations

import bisect
import gzip
import ipaddress
import re
import urllib.request
from datetime import date
from pathlib import Path

from trustlog import config

GEO_DIR = config.DATASETS_DIR / "_geo"
GEO_FILE = GEO_DIR / "dbip-country-lite.csv.gz"
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def download() -> Path:
    if GEO_FILE.exists():
        return GEO_FILE
    GEO_DIR.mkdir(parents=True, exist_ok=True)
    today = date.today()
    for y, m in ((today.year, today.month), (today.year - (today.month == 1), (today.month - 2) % 12 + 1)):
        try:
            urllib.request.urlretrieve(f"https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02d}.csv.gz", GEO_FILE)
            return GEO_FILE
        except Exception:  # noqa: BLE001 - try previous month
            continue
    raise RuntimeError("could not download the DB-IP country lite database")


def _load() -> tuple[list[int], list[int], list[str]]:
    starts, ends, ccs = [], [], []
    with gzip.open(download(), "rt") as f:
        for line in f:
            a, b, cc = line.rstrip("\n").split(",")
            if ":" in a:
                continue  # IPv4 only
            starts.append(int(ipaddress.IPv4Address(a)))
            ends.append(int(ipaddress.IPv4Address(b)))
            ccs.append(cc)
    return starts, ends, ccs


def write_geoip_csv(raw_dir: Path | None = None) -> dict:
    raw_dir = raw_dir or config.RAW_DIR
    ips = set()
    for p in raw_dir.glob("*.log"):
        ips |= set(IP_RE.findall(p.read_text(errors="replace")))
    starts, ends, ccs = _load()
    out, resolved = [], 0
    for ip in sorted(ips):
        try:
            a = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if a.is_private or a.is_loopback:
            continue
        i = bisect.bisect_right(starts, int(a)) - 1
        if i >= 0 and int(a) <= ends[i] and ccs[i] != "ZZ":
            out.append(f"{ip},{ccs[i]}")
            resolved += 1
    (raw_dir / "geoip.csv").write_text("ip,country\n" + "\n".join(out) + "\n")
    return {"ips": len(ips), "resolved": resolved, "file": str(raw_dir / "geoip.csv")}
