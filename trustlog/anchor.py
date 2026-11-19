"""External anchoring of the chain head with RFC 3161 trusted timestamps (free: freetsa.org + openssl).

Why: the Ed25519 signature proves "whoever holds the key sealed this". If the signing key is ever stolen,
an attacker could rewrite history and re-sign it. A timestamp token from an independent Time-Stamping
Authority (TSA) proves "this exact chain-head hash existed at time T" and is signed by the TSA's key, which
the attacker does not have. So after anchoring, rewriting or truncating anything up to that head is
detectable even with a stolen signing key.

Flow:  anchor():  witness head hash --(RFC 3161 request, SHA-256 digest)--> TSA --> signed token (.tsr) saved
       verify():  openssl verifies each token against the TSA certificate chain, and we check the
                  anchored hash is still the hash of that batch in the ledger.
"""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from trustlog import config, core

TSA_URL = "https://freetsa.org/tsr"
TSA_DIR = config.DATASETS_DIR / "_tsa"
CERTS = {"cacert.pem": "https://freetsa.org/files/cacert.pem", "tsa.crt": "https://freetsa.org/files/tsa.crt"}


def _anchor_dir() -> Path:
    d = config.KEYS_DIR / "anchors"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _log_path() -> Path:
    return _anchor_dir() / "anchors.json"


def _load_log() -> list[dict]:
    p = _log_path()
    return json.loads(p.read_text()) if p.exists() else []


def _certs() -> tuple[Path, Path]:
    TSA_DIR.mkdir(parents=True, exist_ok=True)
    for name, url in CERTS.items():
        if not (TSA_DIR / name).exists():
            urllib.request.urlretrieve(url, TSA_DIR / name)
    return TSA_DIR / "cacert.pem", TSA_DIR / "tsa.crt"


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), capture_output=True, text=True, timeout=60)


def _gen_time(tsr: Path) -> str:
    out = _run("openssl", "ts", "-reply", "-in", str(tsr), "-text").stdout
    m = re.search(r"Time stamp:\s*(.+)", out)
    return m.group(1).strip() if m else "?"


def anchor() -> dict:
    """Timestamp the current signed chain head at the TSA. Requires network access."""
    witness = json.loads((config.KEYS_DIR / "witness.json").read_text())
    h, bid = witness["batch_hash"], witness["batch_id"]
    for a in _load_log():
        if a["batch_hash"] == h:
            return a | {"note": "head already anchored"}
    with tempfile.TemporaryDirectory() as td:
        tsq = Path(td) / "req.tsq"
        r = _run("openssl", "ts", "-query", "-digest", h, "-sha256", "-cert", "-out", str(tsq))
        if r.returncode:
            raise RuntimeError(f"openssl ts -query failed: {r.stderr.strip()}")
        req = urllib.request.Request(TSA_URL, data=tsq.read_bytes(), headers={"Content-Type": "application/timestamp-query"})
        resp = urllib.request.urlopen(req, timeout=30).read()
    tsr = _anchor_dir() / f"batch{bid:05d}_{h[:16]}.tsr"
    tsr.write_bytes(resp)
    entry = {"batch_id": bid, "batch_hash": h, "tsa": TSA_URL, "token": tsr.name, "gen_time": _gen_time(tsr)}
    log = _load_log() + [entry]
    _log_path().write_text(json.dumps(log, indent=1))
    return entry


def verify(db: Path | None = None, keys: Path | None = None) -> dict:
    """Check every stored timestamp token: TSA signature valid (openssl) and anchored hash still in the ledger."""
    keys = keys or config.KEYS_DIR
    log_p = keys / "anchors" / "anchors.json"
    if not log_p.exists():
        return {"status": "NONE", "anchors": [], "detail": "no external anchors yet (run `trustlog anchor`)"}
    cacert, tsacrt = _certs()
    report = core.verify_all(db=db, keys=keys, contents=False)
    ledger = {b["batch_id"]: b["batch_hash"] for b in report["batches"]}
    out = []
    for a in json.loads(log_p.read_text()):
        tsr = keys / "anchors" / a["token"]
        r = _run("openssl", "ts", "-verify", "-digest", a["batch_hash"], "-in", str(tsr),
                 "-CAfile", str(cacert), "-untrusted", str(tsacrt))
        token_ok = r.returncode == 0 and "Verification: OK" in (r.stdout + r.stderr)
        in_ledger = ledger.get(a["batch_id"])
        if not token_ok:
            status, detail = "BAD_TOKEN", "TSA signature does not verify"
        elif in_ledger is None:
            status, detail = "ANCHOR_MISMATCH", f"batch #{a['batch_id']} was anchored at {a['gen_time']} but is missing from the ledger"
        elif in_ledger != a["batch_hash"]:
            status, detail = "ANCHOR_MISMATCH", (f"batch #{a['batch_id']} hash changed since it was anchored at {a['gen_time']} "
                                                 f"(anchored {a['batch_hash'][:12]}…, ledger {in_ledger[:12]}…): history was rewritten")
        else:
            status, detail = "OK", f"batch #{a['batch_id']} hash matches the TSA token from {a['gen_time']}"
        out.append(a | {"status": status, "detail": detail})
    overall = "OK" if out and all(x["status"] == "OK" for x in out) else ("NONE" if not out else "ANCHOR_MISMATCH")
    return {"status": overall, "anchors": out, "detail": next((x["detail"] for x in out if x["status"] != "OK"), "all anchors verify")}


_cache: dict[tuple, dict] = {}


def cached_verify() -> dict:
    """`verify()` memoised on the state of the ledger, witness and anchor files (cheap to call per query)."""
    files = [config.DB_PATH, config.KEYS_DIR / "witness.json", config.KEYS_DIR / "anchors" / "anchors.json"]
    key = (str(config.DB_PATH),) + tuple(f.stat().st_mtime_ns if f.exists() else 0 for f in files)
    if key not in _cache:
        try:
            _cache.clear()
            _cache[key] = verify()
        except Exception as e:  # noqa: BLE001 - e.g. openssl missing: report, don't break the pipeline
            _cache[key] = {"status": "UNAVAILABLE", "anchors": [], "detail": f"anchor check unavailable: {e}"}
    return _cache[key]
