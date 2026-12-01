"""Paketlarni ulanishlarga jamlash va sarlavha belgilarini hisoblash (3.2.2, 3.4.1-bo'limlar).

Sensor yopilgan har bir ulanish uchun NSL-KDD ko'rinishidagi oqim yozuvini chiqaradi:
  - asosiy belgilar (davomiylik, protokol, xizmat, holat bayrog'i, baytlar);
  - so'nggi 2 soniya statistikasi (count, serror_rate, same_srv_rate, ...);
  - qabul qiluvchi xost bo'yicha so'nggi 100 ulanish statistikasi (dst_host_*);
  - manbaning o'z xatti-harakati: src_count_2s va src_bad_rate (javob siyosati uchun).
Mazmun belgilari (hot, root_shell, ...) paket foydali yukini talab qiladi va nolga tenglanadi.

TCP ulanish yopilgan deb hisoblanadi: ikkala tomon FIN yuborganda, RST kelganda,
javobsiz SYN uchun 3 soniya, faol ulanish uchun 60 soniya harakatsizlikdan keyin.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .data import FEATURES

TCP_SERVICES = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time", 43: "whois",
    53: "domain", 70: "gopher", 79: "finger", 80: "http", 109: "pop_2", 110: "pop_3",
    111: "sunrpc", 113: "auth", 119: "nntp", 139: "netbios_ssn", 143: "imap4", 179: "bgp",
    389: "ldap", 443: "http_443", 512: "exec", 513: "login", 514: "shell", 515: "printer",
    540: "uucp", 2784: "http_2784", 6000: "X11", 6667: "IRC", 8001: "http_8001",
}
UDP_SERVICES = {53: "domain_u", 69: "tftp_u", 123: "ntp_u", 137: "netbios_ns",
                138: "netbios_dgm"}
ICMP_SERVICES = {8: "eco_i", 0: "ecr_i", 13: "tim_i", 3: "urp_i", 5: "red_i"}
SYN_ERRORS = {"S0", "S1", "S2", "S3"}
REJ_ERRORS = {"REJ"}


def service_name(proto: str, port: int, icmp_type: int | None = None) -> str:
    if proto == "icmp":
        return ICMP_SERVICES.get(icmp_type, "oth_i")
    table = TCP_SERVICES if proto == "tcp" else UDP_SERVICES
    if port in table:
        return table[port]
    return "private" if port < 49152 else "other"


@dataclass
class Conn:
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    start: float
    last: float
    service: str
    src_bytes: int = 0
    dst_bytes: int = 0
    urgent: int = 0
    wrong_fragment: int = 0
    syn: bool = False
    synack: bool = False
    fin_o: bool = False
    fin_r: bool = False
    rst_o: bool = False
    rst_r: bool = False
    replied: bool = False
    extra: dict = field(default_factory=dict)

    def flag(self, closed_by_timeout: bool = False) -> str:
        if self.proto != "tcp":
            return "SF"
        if not self.syn:
            return "OTH"
        if not self.synack:
            if self.rst_r:
                return "REJ"
            if self.rst_o:
                return "RSTOS0"
            if self.fin_o:
                return "SH"
            return "S0"
        if self.rst_o:
            return "RSTO"
        if self.rst_r:
            return "RSTR"
        if self.fin_o and self.fin_r:
            return "SF"
        if self.fin_o:
            return "S2"
        if self.fin_r:
            return "S3"
        return "S1"


class FlowTable:
    def __init__(self, syn_timeout: float = 3.0, idle_timeout: float = 60.0,
                 udp_timeout: float = 10.0, window: float = 2.0, host_window: int = 100):
        self.syn_timeout, self.idle_timeout, self.udp_timeout = syn_timeout, idle_timeout, udp_timeout
        self.window, self.host_window = window, host_window
        self.active: dict[tuple, Conn] = {}
        self.history: deque = deque()       # so'nggi ulanishlar (vaqt oynasi uchun)
        self.recent100: deque = deque(maxlen=host_window)
        self.src_recent: dict[str, deque] = {}
        self.recently_closed: dict[tuple, float] = {}   # yopilgandan keyingi ACK larni yutish
        self._last_expire = 0.0

    # ------------------------------------------------------------------ paketlar
    def process(self, pkt) -> list[dict]:
        from scapy.layers.inet import ICMP, IP, TCP, UDP

        if IP not in pkt:
            return []
        ip = pkt[IP]
        now = float(pkt.time)
        out = self.expire(now) if now - self._last_expire > 0.5 else []
        if TCP in pkt:
            proto, sp, dp, l4 = "tcp", int(pkt[TCP].sport), int(pkt[TCP].dport), pkt[TCP]
            payload = len(bytes(l4.payload))
        elif UDP in pkt:
            proto, sp, dp, l4 = "udp", int(pkt[UDP].sport), int(pkt[UDP].dport), pkt[UDP]
            payload = len(bytes(l4.payload))
        elif ICMP in pkt:
            proto, sp, dp, l4 = "icmp", 0, 0, pkt[ICMP]
            payload = len(bytes(l4.payload))
        else:
            return out
        fwd = (proto, ip.src, sp, ip.dst, dp)
        rev = (proto, ip.dst, dp, ip.src, sp)
        if proto == "tcp" and fwd not in self.active and rev not in self.active \
                and not l4.flags.S:
            for k in (fwd, rev):   # yopilgan ulanishning oxirgi ACK/FIN/RST paketlari
                if now - self.recently_closed.get(k, -1e9) < 5.0:
                    return out
        if fwd in self.active:
            c, outbound = self.active[fwd], True
        elif rev in self.active:
            c, outbound = self.active[rev], False
        else:
            icmp_type = int(l4.type) if proto == "icmp" else None
            c = Conn(proto, ip.src, sp, ip.dst, dp, now, now, service_name(proto, dp, icmp_type))
            self.active[fwd] = c
            outbound = True
        c.last = now
        if ip.frag or ip.flags.MF:
            c.wrong_fragment += 0  # to'g'ri fragmentlar xato hisoblanmaydi
        if outbound:
            c.src_bytes += payload
        else:
            c.dst_bytes += payload
            c.replied = True
        if proto == "tcp":
            f = l4.flags
            if f.U:
                c.urgent += 1
            if f.S and not f.A and outbound:
                c.syn = True
            if f.S and f.A and not outbound:
                c.synack = True
            if f.F:
                c.fin_o |= outbound
                c.fin_r |= not outbound
            if f.R:
                c.rst_o |= outbound
                c.rst_r |= not outbound
                out += self._close(fwd if outbound else rev, now)
            elif c.fin_o and c.fin_r:
                out += self._close(fwd if outbound else rev, now)
        elif proto == "icmp" and not outbound:
            out += self._close(rev, now)
        return out

    def expire(self, now: float) -> list[dict]:
        self._last_expire = now
        out = []
        for key, c in list(self.active.items()):
            idle = now - c.last
            if c.proto == "tcp":
                limit = self.syn_timeout if (c.syn and not c.synack) else self.idle_timeout
            else:
                limit = self.udp_timeout if c.proto == "udp" else 2.0
            if idle >= limit:
                out += self._close(key, now)
        return out

    def flush(self) -> list[dict]:
        out = []
        for key in list(self.active):
            out += self._close(key, None)
        return out

    # ------------------------------------------------------------------ belgilar
    def _close(self, key, now) -> list[dict]:
        c = self.active.pop(key, None)
        if c is None:
            return []
        if c.proto == "tcp":
            self.recently_closed[key] = c.last
            if len(self.recently_closed) > 10000:
                cutoff = c.last - 5.0
                self.recently_closed = {k: t for k, t in self.recently_closed.items() if t > cutoff}
        flag = c.flag()
        t = c.start
        while self.history and self.history[0][0] < t - self.window:
            self.history.popleft()
        cur = (t, c.src, c.dst, c.service, c.sport, flag)
        win = list(self.history) + [cur]
        same_host = [h for h in win if h[2] == c.dst]
        same_srv = [h for h in win if h[3] == c.service]

        def rate(rows, pred):
            return round(sum(1 for r in rows if pred(r)) / len(rows), 2) if rows else 0.0

        rec = {k: 0 for k in FEATURES}
        rec.update({
            "duration": int(round((c.last - c.start))),
            "protocol_type": c.proto, "service": c.service, "flag": flag,
            "src_bytes": c.src_bytes, "dst_bytes": c.dst_bytes,
            "land": int(c.src == c.dst and c.sport == c.dport),
            "wrong_fragment": c.wrong_fragment, "urgent": c.urgent,
            "count": len(same_host), "srv_count": len(same_srv),
            "serror_rate": rate(same_host, lambda r: r[5] in SYN_ERRORS),
            "srv_serror_rate": rate(same_srv, lambda r: r[5] in SYN_ERRORS),
            "rerror_rate": rate(same_host, lambda r: r[5] in REJ_ERRORS),
            "srv_rerror_rate": rate(same_srv, lambda r: r[5] in REJ_ERRORS),
            "same_srv_rate": rate(same_host, lambda r: r[3] == c.service),
            "diff_srv_rate": rate(same_host, lambda r: r[3] != c.service),
            "srv_diff_host_rate": rate(same_srv, lambda r: r[2] != c.dst),
        })
        last = list(self.recent100)[-(self.host_window - 1):] + [cur]   # joriy bilan 100 ta
        h_host = [h for h in last if h[2] == c.dst]
        h_srv = [h for h in last if h[3] == c.service]
        rec.update({
            "dst_host_count": len(h_host),
            "dst_host_srv_count": len([h for h in h_host if h[3] == c.service]),
            "dst_host_same_srv_rate": rate(h_host, lambda r: r[3] == c.service),
            "dst_host_diff_srv_rate": rate(h_host, lambda r: r[3] != c.service),
            "dst_host_same_src_port_rate": rate(h_host, lambda r: r[4] == c.sport),
            "dst_host_srv_diff_host_rate": rate(h_srv, lambda r: r[2] != c.dst),
            "dst_host_serror_rate": rate(h_host, lambda r: r[5] in SYN_ERRORS),
            "dst_host_srv_serror_rate": rate(h_srv, lambda r: r[5] in SYN_ERRORS),
            "dst_host_rerror_rate": rate(h_host, lambda r: r[5] in REJ_ERRORS),
            "dst_host_srv_rerror_rate": rate(h_srv, lambda r: r[5] in REJ_ERRORS),
        })
        # manbaning o'z xatti-harakati (javob siyosatidagi manba tekshiruvi uchun)
        sq = self.src_recent.setdefault(c.src, deque(maxlen=10))
        sq.append((t, flag))
        rec["src_count_2s"] = sum(1 for h in win if h[1] == c.src)
        prev = list(sq)[:-1]
        rec["src_bad_rate"] = round(sum(1 for _, f in prev if f != "SF") / len(prev), 2) \
            if prev else 0.0
        rec.update({"ts": t, "src_ip": c.src, "dst_ip": c.dst, "src_port": c.sport,
                    "dst_port": c.dport})
        self.history.append(cur)
        self.recent100.append(cur)
        return [rec]


def read_pcap(path: str) -> list[dict]:
    """pcap fayldagi barcha paketlardan oqim yozuvlarini hosil qiladi."""
    import scapy.layers.inet  # noqa: F401  (IP havola turlarini ro'yxatga oladi)
    import scapy.layers.l2  # noqa: F401
    from scapy.utils import PcapReader

    table = FlowTable()
    out = []
    with PcapReader(path) as reader:
        for pkt in reader:
            out += table.process(pkt)
    out += table.flush()
    return sorted(out, key=lambda r: r["ts"])
