"""End-to-end integrity tests through the Python bindings of the Rust core."""
import shutil

import pytest

from trustlog import core
from trustlog.generate import generate


@pytest.fixture(scope="module")
def sealed(tmp_path_factory):
    base = tmp_path_factory.mktemp("tl")
    raw, db, keys = base / "raw", base / "db.sqlite", base / "keys"
    gen = generate(raw, seed=7)
    summary = core.ingest(raw, db, keys, 256)
    assert summary["records"] == gen["events"]
    return base, raw, db, keys


def fresh(sealed, name):
    base, _, db, keys = sealed
    d = base / name
    d.mkdir()
    (d / "keys").mkdir()
    shutil.copy2(db, d / "db.sqlite")
    shutil.copy2(keys / "public_key.hex", d / "keys" / "public_key.hex")
    shutil.copy2(keys / "witness.json", d / "keys" / "witness.json")
    return d / "db.sqlite", d / "keys"


def test_clean_ledger_verifies(sealed):
    _, _, db, keys = sealed
    r = core.verify_all(db, keys, True)
    assert r["ok"] and r["witness_status"] == "OK" and r["n_content_failures"] == 0


def test_reingest_is_deterministic(sealed, tmp_path):
    _, raw, db, keys = sealed
    a = core.list_chunks(db)
    core.ingest(raw, tmp_path / "db2.sqlite", keys, 256)
    b = core.list_chunks(tmp_path / "db2.sqlite")
    assert [c["text"] for c in a] == [c["text"] for c in b]


@pytest.mark.parametrize("kind", [k for k in core.TAMPER_KINDS if k != "stolen_key_rewrite"])
def test_every_attack_is_detected(sealed, kind):
    db, keys = fresh(sealed, f"t_{kind}")
    core.tamper(kind, record_id="R0000300", n=1, db=db, keys=keys)
    assert not core.verify_all(db, keys, True)["ok"]


def test_tampered_chunk_is_quarantined(sealed):
    db, keys = fresh(sealed, "quarantine")
    chunk = next(c for c in core.list_chunks(db) if "R0000300" in c["record_ids"])
    core.tamper("edit_record", record_id="R0000300", db=db, keys=keys)
    res = core.verify_chunks([chunk["chunk_id"]], db=db, keys=keys)["results"][0]
    assert res["status"] == "BATCH_TAMPERED" and not res["usable"] and res["text"] is None


def test_index_poisoning_and_injection(sealed):
    _, _, db, keys = sealed
    chunk = core.list_chunks(db)[3]
    rep = core.verify_chunks([chunk["chunk_id"], "B0001-C99"], [chunk["text"] + " poisoned", "fake"], db=db, keys=keys)
    poisoned, fake = rep["results"]
    assert poisoned["status"] == "INDEX_POISONED" and poisoned["text"] == chunk["text"]
    assert fake["status"] == "UNKNOWN_CHUNK" and not fake["usable"]


def test_merkle_proof(sealed):
    _, _, db, keys = sealed
    p = core.merkle_proof("R0000123", db, keys)
    assert p["proof_valid"] and p["signature_valid"] and p["header_hash_valid"]


def test_real_loghub_formats_parse(tmp_path):
    """Real BSD-syslog lines (LogHub OpenSSH/Linux style) parse, seal and verify."""
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "meta.json").write_text('{"syslog_year": 2015}')
    (raw / "auth.log").write_text(
        "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!\n"
        "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186\n"
        "Dec 10 07:07:38 LabSZ sshd[24206]: Failed password for invalid user test9 from 52.80.34.196 port 36060 ssh2\n"
        "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2\n"
        "Jun  9 06:06:20 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4  user=root\n"
        "Jun 14 15:16:01 combo syslogd 1.4.1: restart.\n"
    )
    s = core.ingest(raw, tmp_path / "db.sqlite", tmp_path / "keys", 256)
    assert s["records"] == 6 and s["unparsed_lines"] == 0
    assert core.verify_all(tmp_path / "db.sqlite", tmp_path / "keys", True)["ok"]
    types = {r["event_type"] for r in core.get_records([f"R{i:07d}" for i in range(1, 7)], tmp_path / "db.sqlite")}
    assert {"breakin_warning", "invalid_user", "login_failure", "login_success", "auth_failure", "other"} <= types


def test_append_extends_signed_chain(sealed, tmp_path):
    """Live sealing: new lines become new batches linked to the old head; everything still verifies."""
    db, keys = fresh(sealed, "append")
    shutil.copy2(sealed[2].parent / "keys" / "signing_key.hex", keys / "signing_key.hex")
    before = core.verify_all(db, keys, True)
    new = tmp_path / "live_auth.log"
    new.write_text(
        "2026-11-09T01:00:00Z ssh-bastion sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
        "2026-11-09T01:00:05Z ssh-bastion sshd[2]: Accepted password for root from 203.0.113.9 port 2 ssh2\n")
    s = core.append(new, raw_dir=sealed[1], db=db, keys=keys)
    after = core.verify_all(db, keys, True)
    assert s["records"] == 2 and s["first_batch"] == before["n_batches"]
    assert after["ok"] and after["n_batches"] == before["n_batches"] + 1
    assert after["batches"][-1]["prev_hash"] == before["head_hash"]


def test_append_refuses_tampered_ledger(sealed, tmp_path):
    db, keys = fresh(sealed, "append_bad")
    shutil.copy2(sealed[2].parent / "keys" / "signing_key.hex", keys / "signing_key.hex")
    core.tamper("truncate", n=1, db=db, keys=keys)
    new = tmp_path / "x.log"
    new.write_text("2026-11-09T01:00:00Z ssh-bastion sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n")
    with pytest.raises(RuntimeError):
        core.append(new, raw_dir=sealed[1], db=db, keys=keys)


def test_stolen_key_rewrite_passes_internal_checks(sealed):
    """With the real private key an insider can produce a fully valid-looking chain. This is exactly the gap the
    external RFC 3161 anchors close (tested live in the evaluation, since it needs the TSA over the network)."""
    db, keys = fresh(sealed, "stolen")
    shutil.copy2(sealed[2].parent / "keys" / "signing_key.hex", keys / "signing_key.hex")
    core.tamper("stolen_key_rewrite", record_id="R0000300", db=db, keys=keys)
    assert core.verify_all(db, keys, True)["ok"]
