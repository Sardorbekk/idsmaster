"""Buyruq satri interfeysi.

    python -m aiqalqon replay --data data/KDDTest+.txt --out out/replay --seed 1
    python -m aiqalqon pcap --file capture.pcap --out out/pcap
    python -m aiqalqon live --iface eth0 --whitelist 192.168.1.1/32            # sinov rejimi
    python -m aiqalqon live --iface eth0 --enforce                            # qoidalarni qo'llash

Cloudflare rejimi (sayt umumiy xostingda bo'lsa):
    python -m aiqalqon cloudflare check --domain gglibrary.uz
    python -m aiqalqon cloudflare learn --domain gglibrary.uz --hours 24
    python -m aiqalqon cloudflare run --domain gglibrary.uz --whitelist 1.2.3.4           # sinov rejimi
    python -m aiqalqon cloudflare run --domain gglibrary.uz --whitelist 1.2.3.4 --enforce # haqiqiy javob
    python -m aiqalqon cloudflare unblock-all --domain gglibrary.uz                       # avariya tugmasi
    python -m aiqalqon cloudflare simulate                                                # oflayn namoyish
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


# --------------------------------------------------------------------------------------
# Cloudflare rejimi
# --------------------------------------------------------------------------------------
def _cf_api_zone(args):
    from .cloudflare import CloudflareAPI

    api = CloudflareAPI()
    zone = os.environ.get("CF_ZONE_ID") or (api.zone_id_for(args.domain) if args.domain else "")
    if not zone:
        sys.exit("Zona ko'rsatilmagan: --domain bering yoki CF_ZONE_ID o'rnating.")
    return api, zone


def _cf_guard(args, source_factory, api=None, zone="sim"):
    from .alerts import AlertManager, console_channel
    from .cloudflare import CloudflareFirewall
    from .guard import Guard, web_policy
    from .http_detector import HttpDetector, Thresholds
    from .responder import ResponseEngine

    os.makedirs(args.out, exist_ok=True)
    fw = CloudflareFirewall(api, zone, dry_run=not args.enforce,
                            log_path=os.path.join(args.out, "cloudflare_actions.log"),
                            max_actions=args.max_actions, per_seconds=600.0)
    det = HttpDetector(Thresholds(flood_rps=args.flood_rps),
                       baseline_path=os.path.join(args.models, "http_baseline.pkl"))
    engine = ResponseEngine(web_policy(args.whitelist, args.block_ttl), fw)
    alerts = AlertManager(os.path.join(args.out, "alerts.jsonl"), [] if args.quiet else [console_channel])
    return Guard(source_factory(fw), det, engine, fw, alerts, window=args.window, lag=args.lag,
                 verbose=not args.quiet), fw


def cmd_cf_check(args):
    from .cloudflare import CloudflareSource

    api, zone = _cf_api_zone(args)
    t = api.verify_token()
    print(f"Token: {t.get('status', '?')}")
    z = api.zone(zone)
    print(f"Zona: {z.get('name')} ({zone}); tarif: {(z.get('plan') or {}).get('name')}; "
          f"holat: {z.get('status')}")
    end = time.time() - 120
    rows = CloudflareSource(api, zone).fetch(end - 3600, end)
    ips = {r["ip"] for r in rows}
    print(f"Oxirgi 1 soat: {len(rows)} ta so'rov guruhi, {len(ips)} ta IP, "
          f"{sum(r['count'] for r in rows)} ta so'rov (tanlanma asosida baholangan).")
    rules = [r for r in api.list_rules(zone) if (r.get("notes") or "").startswith("AI-Qalqon")]
    print(f"Hozir AI-Qalqon qo'ygan qoidalar: {len(rules)}")
    print("Hammasi joyida: `cloudflare run` bilan ishga tushirish mumkin.")


def cmd_cf_learn(args):
    from .http_detector import HttpDetector, features
    from .http_sim import SimSource

    feats = []
    if args.simulate:
        src, t0 = SimSource(0.0, seed=args.seed, plan={}), 0.0
        windows = [(t0 + i * args.window, t0 + (i + 1) * args.window) for i in range(args.minutes)]
    else:
        from .cloudflare import CloudflareSource

        api, zone = _cf_api_zone(args)
        src = CloudflareSource(api, zone)
        end = (time.time() - 300) // args.window * args.window
        step = args.hours * 3600 / args.samples
        windows = [(end - i * step - args.window, end - i * step) for i in range(args.samples)]
    det = HttpDetector()
    skipped = 0
    for i, (s, e) in enumerate(windows):
        f = features(src.fetch(s, e), e - s)
        for ip, x in f.items():
            if det.classify(x)[0] == "Normal":       # aniq hujumlarni o'qitishga qo'shmaymiz
                feats.append(x)
            else:
                skipped += 1
        if not args.simulate and i % 20 == 19:
            print(f"  {i + 1}/{len(windows)} oyna o'qildi...")
    out = os.path.join(args.models, "http_baseline.pkl")
    r = HttpDetector.train_baseline(feats, out)
    print(f"Anomaliya modeli o'qitildi: {r['samples']} ta namuna ({skipped} ta hujumli namuna "
          f"chiqarib tashlandi). Saqlandi: {out}")


def cmd_cf_run(args):
    from .cloudflare import CloudflareSource

    api, zone = _cf_api_zone(args)
    if args.enforce and not args.whitelist:
        print("DIQQAT: --whitelist berilmagan. O'z IP manzilingizni qo'shish tavsiya etiladi, "
              "aks holda o'zingizni bloklab qo'yishingiz mumkin.")
    g, fw = _cf_guard(args, lambda fw: CloudflareSource(api, zone), api, zone)
    if args.enforce:
        n = fw.load_existing()
        print(f"Rejim: QO'LLASH - Cloudflare qoidalari haqiqatan yaratiladi. Avvalgi qoidalar: {n}")
        fw.sweep()
    else:
        print("Rejim: SINOV - Cloudflare'ga hech narsa yozilmaydi (faqat jurnal). "
              "Haqiqiy javob uchun --enforce qo'shing.")
    g.run_forever()


def cmd_cf_unblock_all(args):
    from .cloudflare import CloudflareFirewall

    api, zone = _cf_api_zone(args)
    n = CloudflareFirewall(api, zone, dry_run=False).unblock_all()
    print(f"AI-Qalqon qo'ygan {n} ta Cloudflare qoidasi olib tashlandi.")


def cmd_cf_simulate(args):
    """Oflayn namoyish: simulyatsiya qilingan trafik, vaqt tezlashtirilgan."""
    from .http_sim import ATTACKERS, SimSource

    t0 = (time.time() // args.window) * args.window
    api, zone = None, "sim"
    if os.environ.get("CF_API_BASE"):           # sinov API serveriga haqiqiy so'rovlar
        from .cloudflare import CloudflareAPI

        api, zone = CloudflareAPI(), os.environ.get("CF_ZONE_ID", "test-zone")
    elif args.enforce:
        sys.exit("simulate --enforce faqat CF_API_BASE (sinov serveri) bilan ishlaydi.")
    clock = {"now": t0}
    g, fw = _cf_guard(args, lambda fw: SimSource(t0, seed=args.seed, firewall=fw, window=args.window),
                      api, zone)
    fw.clock = lambda: clock["now"]
    print(f"Simulyatsiya: {args.minutes} daqiqa. Hujumchilar: {ATTACKERS}")
    for m in range(args.minutes):
        s, e = t0 + m * args.window, t0 + (m + 1) * args.window
        clock["now"] = e + args.lag
        print(f"--- {m:02d}-daqiqa ---")
        r = g.step(s, e, clock["now"])
        print(f"    IP: {r['ips']}; choralar: {r['actions']}; muddati tugagan: {r['expired']}")
    print("Jami:", dict(g.totals))
    print("Cloudflare'dagi qoidalar oxirida:",
          {ip: v["mode"] for ip, v in sorted(fw.rules.items())} or "yo'q")


def cmd_proxy(args):
    """O'z saytingiz oldida turadigan himoya darvozasi (teskari proksi)."""
    from .alerts import AlertManager, console_channel
    from .guard import web_policy
    from .http_detector import HttpDetector, Thresholds
    from .proxy import LocalFirewall, Shield, serve
    from .responder import ResponseEngine

    os.makedirs(args.out, exist_ok=True)
    if args.enforce and not args.whitelist:
        print("DIQQAT: --whitelist berilmagan. Sinovni o'tkazayotgan kompyuteringiz IP manzilini "
              "oq ro'yxatga qo'shishni unutmang.")
    fw = LocalFirewall(dry_run=not args.enforce,
                       log_path=os.path.join(args.out, "shield_actions.log"),
                       max_actions=args.max_actions)
    det = HttpDetector(Thresholds(flood_rps=args.flood_rps),
                       baseline_path=os.path.join(args.models, "http_baseline.pkl"))
    engine = ResponseEngine(web_policy(args.whitelist, args.block_ttl), fw)
    alerts = AlertManager(os.path.join(args.out, "alerts.jsonl"),
                          [] if args.quiet else [console_channel])
    shield = Shield(args.backend_url, det, engine, fw, alerts, window=args.window,
                    enforce=args.enforce, ip_header=args.ip_header, verbose=not args.quiet)
    serve(shield, args.host, args.port)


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

    cf = sub.add_parser("cloudflare", help="Cloudflare API orqali veb-saytni himoyalash")
    cfs = cf.add_subparsers(dest="cf_cmd", required=True)

    def common(sp, guard=False):
        sp.add_argument("--domain", default=None, help="masalan: gglibrary.uz (yoki CF_ZONE_ID)")
        if guard:
            sp.add_argument("--out", default="out/cloudflare")
            sp.add_argument("--whitelist", nargs="*", default=[],
                            help="hech qachon bloklanmaydigan IP/tarmoqlar (o'zingizniki!)")
            sp.add_argument("--enforce", action="store_true",
                            help="Cloudflare qoidalarini haqiqatan yaratish")
            sp.add_argument("--window", type=float, default=60.0, help="tahlil oynasi, s")
            sp.add_argument("--lag", type=float, default=120.0, help="ma'lumot kechikishi, s")
            sp.add_argument("--block-ttl", type=float, default=600.0, help="birinchi blok muddati, s")
            sp.add_argument("--flood-rps", type=float, default=8.0,
                            help="bitta IP uchun 'flood' chegarasi, so'rov/s")
            sp.add_argument("--max-actions", type=int, default=20,
                            help="avariya to'xtatgichi: 10 daqiqada eng ko'p yangi qoida")
            sp.add_argument("--quiet", action="store_true")
        return sp

    common(cfs.add_parser("check", help="token, zona va ma'lumotlarni tekshirish")).set_defaults(
        func=cmd_cf_check)
    lr = common(cfs.add_parser("learn", help="saytning normal trafigida anomaliya modelini o'qitish"))
    lr.add_argument("--hours", type=float, default=24.0)
    lr.add_argument("--samples", type=int, default=120, help="o'qiladigan oynalar soni")
    lr.add_argument("--window", type=float, default=60.0)
    lr.add_argument("--simulate", action="store_true", help="simulyatsiya trafigida o'qitish")
    lr.add_argument("--minutes", type=int, default=120)
    lr.add_argument("--seed", type=int, default=1)
    lr.set_defaults(func=cmd_cf_learn)
    common(cfs.add_parser("run", help="uzluksiz himoya"), guard=True).set_defaults(func=cmd_cf_run)
    common(cfs.add_parser("unblock-all", help="AI-Qalqon qoidalarini olib tashlash")).set_defaults(
        func=cmd_cf_unblock_all)
    sm = common(cfs.add_parser("simulate", help="oflayn namoyish"), guard=True)
    sm.add_argument("--minutes", type=int, default=14)
    sm.add_argument("--seed", type=int, default=7)
    sm.set_defaults(func=cmd_cf_simulate)

    pr = sub.add_parser("proxy", help="o'z saytingiz oldida himoya darvozasi (Cloudflare kerak emas)")
    pr.add_argument("--backend-url", required=True,
                    help="himoyalanadigan saytning manzili, masalan: http://172.20.28.44:8080")
    pr.add_argument("--host", default="0.0.0.0", help="qalqon tinglaydigan manzil")
    pr.add_argument("--port", type=int, default=8000, help="qalqon tinglaydigan port")
    pr.add_argument("--out", default="out/shield")
    pr.add_argument("--whitelist", nargs="*", default=[],
                    help="hech qachon bloklanmaydigan IP/tarmoqlar (o'z kompyuteringizniki!)")
    pr.add_argument("--enforce", action="store_true", help="haqiqatan bloklash (aks holda faqat aniqlash)")
    pr.add_argument("--window", type=float, default=10.0, help="tahlil oynasi, s")
    pr.add_argument("--block-ttl", type=float, default=300.0, help="birinchi blok muddati, s")
    pr.add_argument("--flood-rps", type=float, default=8.0, help="'flood' chegarasi, so'rov/s")
    pr.add_argument("--max-actions", type=int, default=50, help="avariya to'xtatgichi")
    pr.add_argument("--ip-header", default=None,
                    help="mijoz IP shu sarlavhadan olinadi (masalan X-Forwarded-For); "
                         "faqat ishonchli old proksi ortida ishlating")
    pr.add_argument("--quiet", action="store_true")
    pr.set_defaults(func=cmd_proxy)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
