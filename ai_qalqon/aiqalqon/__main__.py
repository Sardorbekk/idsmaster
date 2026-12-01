"""Buyruq satri interfeysi.

    python -m aiqalqon replay --data data/KDDTest+.txt --out out/replay --seed 1
    python -m aiqalqon pcap --file capture.pcap --out out/pcap
    python -m aiqalqon live --iface eth0 --whitelist 192.168.1.1/32            # sinov rejimi
    python -m aiqalqon live --iface eth0 --enforce                            # qoidalarni qo'llash
"""
from __future__ import annotations

import argparse
import os
import sys
import time

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")


def _policy(args):
    from .responder import ResponsePolicy

    p = ResponsePolicy()
    if getattr(args, "whitelist", None):
        p.whitelist = p.whitelist + args.whitelist
    if getattr(args, "no_source_check", False):
        p.source_check = False
    return p


def _print_summary(n, seconds, actions, labels, log):
    print(f"Qayta ishlangan oqimlar: {n}; vaqt: {seconds:.2f} s; tezlik: {n / seconds:.0f} oqim/s")
    for k, v in sorted(actions.items()):
        print(f"  action:{k}: {v}")
    for k, v in sorted(labels.items()):
        print(f"  label:{k}: {v}")
    print(f"Jurnal: {log}")


def cmd_replay(args):
    from .detector import HybridDetector
    from .replay import run_replay

    det = HybridDetector(args.models, args.feature_set)
    r = run_replay(det, args.data, args.out, seed=args.seed, scenario=args.scenario,
                   policy=_policy(args), backend=args.backend)
    _print_summary(r["flows"], r["seconds"], r["actions"], r["labels"], r["log"])
    m = r["metrics"]
    print(f"To'xtatilgan hujum oqimlari: {m['stopped_attack']:.1f}%; "
          f"xato bloklangan qonuniy xostlar: {m['wrongly_blocked_hosts']:.2f}%")


def _process_records(records, det, engine, alerts, counts, labels):
    import pandas as pd

    if not records:
        return
    df = pd.DataFrame(records)
    verdicts, _, _ = det.analyze(df)
    for rec, v in zip(records, verdicts):
        a = engine.handle(rec["ts"], rec["src_ip"], v, rec)
        counts[a.action] = counts.get(a.action, 0) + 1
        if a.action not in ("pass", "dropped"):
            alerts.record(rec, v, a, rec["ts"])
            labels[v.label] = labels.get(v.label, 0) + 1


def cmd_pcap(args):
    from .alerts import AlertManager, console_channel
    from .detector import HybridDetector
    from .responder import Firewall, ResponseEngine
    from .sensor import read_pcap

    os.makedirs(args.out, exist_ok=True)
    det = HybridDetector(args.models, "header")
    fw = Firewall(args.backend, dry_run=True, log_path=os.path.join(args.out, "firewall_commands.log"))
    engine = ResponseEngine(_policy(args), fw)
    alerts = AlertManager(os.path.join(args.out, "alerts.jsonl"), [console_channel])
    t0 = time.perf_counter()
    records = read_pcap(args.file)
    counts, labels = {}, {}
    for s in range(0, len(records), 256):
        _process_records(records[s:s + 256], det, engine, alerts, counts, labels)
    _print_summary(len(records), time.perf_counter() - t0, counts, labels, alerts.path)


def cmd_live(args):
    from scapy.all import sniff

    from .alerts import AlertManager, console_channel
    from .detector import HybridDetector
    from .responder import Firewall, ResponseEngine
    from .sensor import FlowTable

    os.makedirs(args.out, exist_ok=True)
    det = HybridDetector(args.models, "header")
    fw = Firewall(args.backend, dry_run=not args.enforce,
                  log_path=os.path.join(args.out, "firewall_commands.log"))
    if args.enforce:
        for c in fw.setup_commands():
            fw._run([c])
    engine = ResponseEngine(_policy(args), fw)
    alerts = AlertManager(os.path.join(args.out, "alerts.jsonl"), [console_channel])
    table = FlowTable()
    pending, counts, labels = [], {}, {}
    state = {"last": time.time()}
    mode = "QO'LLASH (qoidalar bajariladi)" if args.enforce else "SINOV (buyruqlar faqat yoziladi)"
    print(f"Jonli kuzatuv: {args.iface or 'sukut interfeys'}; rejim: {mode}. To'xtatish: Ctrl+C")

    def on_packet(pkt):
        pending.extend(table.process(pkt))
        now = time.time()
        if len(pending) >= 256 or (pending and now - state["last"] > 1.0):
            _process_records(pending[:], det, engine, alerts, counts, labels)
            pending.clear()
            state["last"] = now
            engine.expire(now)

    try:
        sniff(iface=args.iface, prn=on_packet, store=False, filter=args.bpf)
    except KeyboardInterrupt:
        pass
    except (PermissionError, OSError, RuntimeError) as e:
        print("Paketlarni tutib bo'lmadi. Linux'da sudo bilan, Windows'da administrator sifatida "
              "ishga tushiring va Npcap o'rnatilganini tekshiring.\nXato:", e)
        sys.exit(1)
    pending.extend(table.flush())
    _process_records(pending, det, engine, alerts, counts, labels)
    print(counts, labels)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aiqalqon",
                                 description="AI-Qalqon: tarmoq hujumlarini aniqlash va bartaraf etish")
    ap.add_argument("--models", default="models", help="o'qitilgan modellar papkasi")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("replay", help="test to'plamini qayta ijro etish (tajriba va namoyish)")
    r.add_argument("--data", default="data/KDDTest+.txt")
    r.add_argument("--out", default="out/replay")
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--scenario", choices=["intensive", "slow"], default="intensive")
    r.add_argument("--feature-set", choices=["full", "header"], default="full")
    r.add_argument("--backend", default="nftables", choices=["auto", "nftables", "iptables", "netsh"])
    r.set_defaults(func=cmd_replay)

    p = sub.add_parser("pcap", help="pcap fayldagi paketlarni tahlil qilish")
    p.add_argument("--file", required=True)
    p.add_argument("--out", default="out/pcap")
    p.add_argument("--backend", default="auto", choices=["auto", "nftables", "iptables", "netsh"])
    p.add_argument("--whitelist", nargs="*", default=[])
    p.add_argument("--no-source-check", action="store_true")
    p.set_defaults(func=cmd_pcap)

    lv = sub.add_parser("live", help="tarmoq interfeysini jonli kuzatish")
    lv.add_argument("--iface", default=None)
    lv.add_argument("--out", default="out/live")
    lv.add_argument("--bpf", default="ip")
    lv.add_argument("--backend", default="auto", choices=["auto", "nftables", "iptables", "netsh"])
    lv.add_argument("--whitelist", nargs="*", default=[])
    lv.add_argument("--enforce", action="store_true", help="ekran qoidalarini haqiqatan qo'llash")
    lv.set_defaults(func=cmd_live)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
