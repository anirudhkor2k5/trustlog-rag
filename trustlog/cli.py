"""TrustLog command line.

  python -m trustlog.cli setup            # generate logs -> seal (Rust) -> build indexes
  python -m trustlog.cli fetch            # download real LogHub logs, then:
  python -m trustlog.cli --dataset loghub_openssh setup
  python -m trustlog.cli ask "question"   # run the full verified RAG pipeline
  python -m trustlog.cli verify           # verify the whole ledger (+ external timestamp anchors)
  python -m trustlog.cli anchor           # RFC 3161 timestamp of the chain head (freetsa.org)
  python -m trustlog.cli append FILE      # live sealing: append new logs to the chain
  python -m trustlog.cli follow FILE      # tail a growing log file and seal new lines continuously
  python -m trustlog.cli tamper KIND      # apply an attack (see `lab.ATTACKS`), `reset` to undo
  python -m trustlog.cli eval all         # run evaluation suite -> results/
"""
from __future__ import annotations

import argparse
import json
import sys

from trustlog import config


LOGHUB = {
    "loghub_openssh": ("https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log", 2015,
                       "LogHub OpenSSH_2k (real sshd logs from server LabSZ); year not in source lines, assumed"),
    "loghub_linux": ("https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log", 2005,
                     "LogHub Linux_2k (real /var/log/messages from host combo); year from ftpd lines"),
}


def cmd_fetch(a):
    """Download the real LogHub sample logs into datasets/<name>/raw/."""
    import urllib.request
    for name, (url, year, desc) in LOGHUB.items():
        raw = config.DATASETS_DIR / name / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(url, raw / "auth.log")
        (raw / "meta.json").write_text(json.dumps({"syslog_year": year, "expected_countries": [], "source": desc, "url": url}))
        print(f"{name}: {sum(1 for _ in open(raw / 'auth.log', errors='replace'))} lines -> {raw}")
        from trustlog import geoip
        print("  geoip:", geoip.write_geoip_csv(raw))


def cmd_geoip(a):
    """Resolve IP -> country for the current dataset with the free DB-IP Lite database."""
    from trustlog import geoip
    print(geoip.write_geoip_csv())


def cmd_generate(a):
    from trustlog.generate import generate
    if config.DATASET != "synthetic":
        print(f"dataset '{config.DATASET}' uses real logs in {config.RAW_DIR}; nothing to generate")
        return
    print("generated:", generate(config.RAW_DIR, seed=a.seed))


def cmd_ingest(a):
    import shutil
    from trustlog import core, groundtruth, lab
    shutil.rmtree(config.KEYS_DIR / "anchors", ignore_errors=True)  # anchors belong to the previous ledger
    s = core.ingest()
    lab.snapshot_pristine()
    groundtruth.clear()
    print(f"[{config.DATASET}] sealed {s['records']} records ({s['unparsed_lines']} unparseable lines) -> {s['batches']} batches, {s['chunks']} chunks | head #{s['head_batch']} "
          f"{s['head_hash'][:16]}… | key {s['key_id']} | parse {s['t_parse_ms']:.0f} ms, seal {s['t_seal_ms']:.0f} ms")


def cmd_anchor(a):
    """Timestamp the signed chain head at an independent RFC 3161 TSA (freetsa.org)."""
    from trustlog import anchor
    print(anchor.anchor())


def _after_append(summary: dict) -> None:
    from trustlog import index, lab, groundtruth
    lab.snapshot_pristine()
    groundtruth.clear()
    print(f"[{config.DATASET}] appended {summary['records']} records -> batches #{summary['first_batch']}..#{summary['head_batch']} "
          f"({summary['new_chunks']} chunks) in {summary['t_ms']:.0f} ms; head {summary['head_hash'][:16]}…")
    print("  index:", index.build(progress=lambda m: None))
    try:
        from trustlog import anchor
        print("  anchor:", anchor.anchor().get("gen_time"))
    except Exception as e:  # noqa: BLE001 - anchoring needs network; sealing is already done
        print("  anchor skipped:", e)


def cmd_append(a):
    """Seal a new log file onto the existing chain (live sealing)."""
    from trustlog import core
    _after_append(core.append(a.file))


def cmd_follow(a):
    """Watch a growing log file and seal new lines every --interval seconds (tail -f style)."""
    import tempfile
    import time
    from pathlib import Path
    from trustlog import core
    path, pos = Path(a.file), (0 if a.from_start else Path(a.file).stat().st_size)
    print(f"following {path} every {a.interval}s (Ctrl+C to stop)")
    while True:
        size = path.stat().st_size
        if size > pos:
            with open(path, "rb") as f:
                f.seek(pos)
                chunk = f.read()
            complete = chunk[: chunk.rfind(b"\n") + 1]
            if complete:
                with tempfile.NamedTemporaryFile("wb", suffix="_" + path.name, delete=False) as t:
                    t.write(complete)
                try:
                    _after_append(core.append(Path(t.name)))
                finally:
                    Path(t.name).unlink(missing_ok=True)
                pos += len(complete)
        time.sleep(a.interval)


def cmd_index(a):
    from trustlog import index
    print("index:", index.build())


def cmd_setup(a):
    cmd_generate(a)
    cmd_ingest(a)
    cmd_index(a)
    try:
        cmd_anchor(a)
    except Exception as e:  # noqa: BLE001 - optional, needs network
        print("anchor skipped:", e)


def cmd_verify(a):
    from trustlog import core
    r = core.verify_all(contents=not a.chain_only)
    print(f"{'OK' if r['ok'] else 'FAILED'} | batches {r['n_batches']} | witness {r['witness_status']} | "
          f"chain failures {r['n_chain_failures']} | content failures {r['n_content_failures']} | {r['t_ms']:.1f} ms")
    for b in r["batches"]:
        if b["chain_status"] != "OK" or (b["content_status"] or "VERIFIED") != "VERIFIED":
            print(f"  #{b['batch_id']}: {b['chain_status']} {b['chain_detail']} | {b['content_status']} {b['content_detail']}")
    if r["witness_status"] != "OK":
        print("  witness:", r["witness_detail"])
    from trustlog import anchor
    try:
        an = anchor.verify()
        print(f"external anchors: {an['status']} ({len(an['anchors'])}) - {an['detail']}")
    except Exception as e:  # noqa: BLE001
        print("external anchors: could not check -", e)


def cmd_ask(a):
    from trustlog.pipeline import ask
    s = ask(a.question, retriever=a.retriever, k=a.k, verify=not a.no_verify, use_llm=not a.no_llm)
    print(f"retriever={s['retriever_used']} timings={ {k: round(v, 1) for k, v in s['timings'].items()} }")
    for e in s["evidence"] + s["quarantined"]:
        print(f"  [{e['status']:>15}] {e['chunk_id']} {e.get('detail') or ''}")
    if s.get("llm_error"):
        print("LLM:", s["llm_error"])
    if s["answer"]:
        print(json.dumps(s["answer"], indent=2))
        print("llm:", s["llm"], "| citations:", {k: len(v) for k, v in s["citations"].items()})


def cmd_tamper(a):
    from trustlog import lab
    print(lab.reset() if a.kind == "reset" else lab.apply(a.kind, record_id=a.record, chunk_id=a.chunk, n=a.n))


def cmd_eval(a):
    from trustlog import evaluation
    evaluation.run(a.what, limit=a.limit)


def main(argv=None):
    p = argparse.ArgumentParser(prog="trustlog")
    p.add_argument("--dataset", default=None, help="synthetic | loghub_openssh | loghub_linux (default: TRUSTLOG_DATASET or synthetic)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fetch", help="download real LogHub logs").set_defaults(fn=cmd_fetch)
    sub.add_parser("geoip", help="add IP->country data (free DB-IP Lite) to a real dataset").set_defaults(fn=cmd_geoip)
    for name, fn in [("generate", cmd_generate), ("setup", cmd_setup)]:
        sp = sub.add_parser(name)
        sp.add_argument("--seed", type=int, default=42)
        sp.set_defaults(fn=fn)
    sub.add_parser("ingest").set_defaults(fn=cmd_ingest)
    sub.add_parser("index").set_defaults(fn=cmd_index)
    sub.add_parser("anchor", help="timestamp the chain head at freetsa.org (RFC 3161)").set_defaults(fn=cmd_anchor)
    sp = sub.add_parser("append", help="seal a new log file onto the existing chain")
    sp.add_argument("file")
    sp.set_defaults(fn=cmd_append)
    sp = sub.add_parser("follow", help="watch a log file and seal new lines continuously")
    sp.add_argument("file")
    sp.add_argument("--interval", type=float, default=10.0)
    sp.add_argument("--from-start", action="store_true")
    sp.set_defaults(fn=cmd_follow)
    sp = sub.add_parser("verify")
    sp.add_argument("--chain-only", action="store_true")
    sp.set_defaults(fn=cmd_verify)
    sp = sub.add_parser("ask")
    sp.add_argument("question")
    sp.add_argument("--retriever", default="hybrid", choices=["hybrid", "dense", "bm25", "keyword"])
    sp.add_argument("-k", type=int, default=config.TOP_K)
    sp.add_argument("--no-verify", action="store_true")
    sp.add_argument("--no-llm", action="store_true")
    sp.set_defaults(fn=cmd_ask)
    sp = sub.add_parser("tamper")
    sp.add_argument("kind", help="edit_record|delete_record|insert_record|reorder|edit_and_rehash|rewrite_chain|truncate|poison_index|inject_chunk|reset")
    sp.add_argument("--record")
    sp.add_argument("--chunk")
    sp.add_argument("--n", type=int)
    sp.set_defaults(fn=cmd_tamper)
    sp = sub.add_parser("eval")
    sp.add_argument("what", choices=["retrieval", "answers", "latency", "tamper", "bench", "real", "all"])
    sp.add_argument("--limit", type=int, default=None, help="max questions for the (rate-limited) answer eval")
    sp.set_defaults(fn=cmd_eval)
    a = p.parse_args(argv)
    if a.dataset:
        config.use_dataset(a.dataset)
    a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
