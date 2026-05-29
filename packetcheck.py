#!/usr/bin/env python3
"""
packetcheck.py — анализатор pcap файлов
Использование: python3 packetcheck.py /path/to/file.pcap
"""

import sys
import os
from collections import Counter, defaultdict
from datetime import datetime

try:
    from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNS, Raw, Ether
    from scapy.layers.http import HTTP
except ImportError:
    print("[!] Установи scapy: pip install scapy")
    sys.exit(1)


# ──────────────────────────────────────────
#  Цвета для терминала
# ──────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    GRAY   = "\033[90m"

def hdr(title):
    print(f"\n{C.BOLD}{C.BLUE}{'═'*60}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  {title}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{'═'*60}{C.RESET}")

def ok(msg):   print(f"  {C.GREEN}✓{C.RESET}  {msg}")
def warn(msg): print(f"  {C.YELLOW}⚠{C.RESET}  {msg}")
def bad(msg):  print(f"  {C.RED}✗{C.RESET}  {msg}")
def info(msg): print(f"  {C.CYAN}→{C.RESET}  {msg}")
def dim(msg):  print(f"  {C.GRAY}{msg}{C.RESET}")


# ──────────────────────────────────────────
#  Флаги TCP → человекочитаемо
# ──────────────────────────────────────────
TCP_FLAGS = {
    0x001: "FIN", 0x002: "SYN", 0x004: "RST",
    0x008: "PSH", 0x010: "ACK", 0x020: "URG",
    0x040: "ECE", 0x080: "CWR",
}

def parse_flags(flags_int):
    return [name for bit, name in TCP_FLAGS.items() if flags_int & bit]

def flags_str(flags_int):
    fl = parse_flags(flags_int)
    return "[" + ", ".join(fl) + "]" if fl else "[none]"


# ──────────────────────────────────────────
#  Протокол по номеру
# ──────────────────────────────────────────
PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 41: "IPv6"}

def proto_name(n):
    return PROTO_NAMES.get(n, f"PROTO_{n}")


# ──────────────────────────────────────────
#  Основной анализ
# ──────────────────────────────────────────
def analyze(path):
    if not os.path.exists(path):
        bad(f"Файл не найден: {path}")
        sys.exit(1)

    print(f"\n{C.BOLD}packetcheck.py{C.RESET} — анализ {C.CYAN}{path}{C.RESET}")

    packets = rdpcap(path)
    total = len(packets)

    if total == 0:
        warn("Файл пустой — пакетов нет.")
        sys.exit(0)

    # ── счётчики ──
    proto_cnt      = Counter()
    src_ip_cnt     = Counter()
    dst_ip_cnt     = Counter()
    dst_port_cnt   = Counter()
    flags_cnt      = Counter()
    syn_only        = Counter()   # SYN без ACK (потенциальный SYN flood)
    rst_cnt         = Counter()
    ttl_vals        = []
    pkt_sizes       = []
    ip_pairs        = Counter()
    dns_queries     = []
    http_requests   = []
    anomalies       = []
    timestamps      = []

    for pkt in packets:

        pkt_sizes.append(len(pkt))

        if pkt.haslayer(IP):
            ip = pkt[IP]
            src = ip.src
            dst = ip.dst
            proto = ip.proto
            ttl = ip.ttl
            ttl_vals.append(ttl)

            proto_cnt[proto_name(proto)] += 1
            src_ip_cnt[src] += 1
            dst_ip_cnt[dst] += 1
            ip_pairs[(src, dst)] += 1

            # ── аномалии TTL ──
            if ttl <= 3:
                anomalies.append(f"Очень низкий TTL={ttl} от {src} → {dst} (возможный спуфинг/петля)")

            # ── TCP ──
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                dst_port_cnt[tcp.dport] += 1
                fl = parse_flags(int(tcp.flags))
                key = "+".join(sorted(fl))
                flags_cnt[key] += 1

                # SYN без ACK
                if "SYN" in fl and "ACK" not in fl:
                    syn_only[src] += 1

                # RST
                if "RST" in fl:
                    rst_cnt[src] += 1

                # Нулевое окно
                if tcp.window == 0 and "SYN" not in fl:
                    anomalies.append(f"Zero Window от {src}:{tcp.sport} → {dst}:{tcp.dport}")

            # ── UDP ──
            if pkt.haslayer(UDP):
                udp = pkt[UDP]
                dst_port_cnt[udp.dport] += 1

            # ── DNS ──
            if pkt.haslayer(DNS):
                dns = pkt[DNS]
                if dns.qr == 0 and dns.qd:  # запрос
                    try:
                        qname = dns.qd.qname.decode().rstrip(".")
                        dns_queries.append(qname)
                    except Exception:
                        pass
                # Большой DNS ответ — потенциальный amplification
                if dns.qr == 1 and len(pkt) > 512:
                    anomalies.append(
                        f"Большой DNS ответ {len(pkt)} байт от {src} → {dst} (возможный amplification)"
                    )

        if hasattr(pkt, "time"):
            timestamps.append(float(pkt.time))

    # ──────────────────────────────────────────
    #  ВЫВОД
    # ──────────────────────────────────────────

    # 1. Общая сводка
    hdr("ОБЩАЯ СВОДКА")
    info(f"Всего пакетов:     {C.BOLD}{total}{C.RESET}")
    info(f"Размер файла:      {C.BOLD}{os.path.getsize(path):,} байт{C.RESET}")
    if pkt_sizes:
        info(f"Размер пакетов:    min={min(pkt_sizes)}  max={max(pkt_sizes)}  avg={sum(pkt_sizes)//len(pkt_sizes)} байт")
    if timestamps and len(timestamps) > 1:
        duration = timestamps[-1] - timestamps[0]
        start_dt = datetime.fromtimestamp(timestamps[0]).strftime("%Y-%m-%d %H:%M:%S")
        info(f"Начало захвата:    {start_dt}")
        info(f"Длительность:      {duration:.3f} сек")
        pps = total / duration if duration > 0 else 0
        info(f"Пакетов в секунду: {pps:.1f}")

    # 2. Протоколы
    hdr("ПРОТОКОЛЫ")
    for proto, cnt in proto_cnt.most_common():
        pct = cnt / total * 100
        bar = "█" * int(pct / 3)
        print(f"  {proto:<8} {cnt:>6} пакетов  {pct:5.1f}%  {C.CYAN}{bar}{C.RESET}")

    # 3. Топ источников
    hdr("ТОП-10 ИСТОЧНИКОВ (src IP)")
    for ip, cnt in src_ip_cnt.most_common(10):
        pct = cnt / total * 100
        print(f"  {ip:<20} {cnt:>6} пакетов  {pct:.1f}%")

    # 4. Топ назначений
    hdr("ТОП-10 НАЗНАЧЕНИЙ (dst IP)")
    for ip, cnt in dst_ip_cnt.most_common(10):
        pct = cnt / total * 100
        print(f"  {ip:<20} {cnt:>6} пакетов  {pct:.1f}%")

    # 5. Топ портов
    hdr("ТОП-10 ПОРТОВ НАЗНАЧЕНИЯ")
    PORT_NAMES = {
        80:"HTTP", 443:"HTTPS", 53:"DNS", 22:"SSH", 21:"FTP",
        25:"SMTP", 110:"POP3", 143:"IMAP", 3306:"MySQL",
        5432:"PostgreSQL", 6379:"Redis", 8080:"HTTP-alt",
        123:"NTP", 161:"SNMP", 1434:"MSSQL-UDP", 3389:"RDP"
    }
    for port, cnt in dst_port_cnt.most_common(10):
        svc = PORT_NAMES.get(port, "")
        svc_str = f"({svc})" if svc else ""
        print(f"  :{port:<6} {svc_str:<12} {cnt:>6} пакетов")

    # 6. TCP флаги
    if flags_cnt:
        hdr("TCP ФЛАГИ")
        for combo, cnt in flags_cnt.most_common(10):
            print(f"  [{combo:<20}]  {cnt:>6} пакетов")

    # 7. TTL
    if ttl_vals:
        hdr("TTL СТАТИСТИКА")
        ttl_c = Counter(ttl_vals)
        info(f"Уникальных TTL значений: {len(ttl_c)}")
        for ttl, cnt in ttl_c.most_common(8):
            os_hint = ""
            if ttl == 64:   os_hint = f"{C.GRAY}← Linux/Mac{C.RESET}"
            if ttl == 128:  os_hint = f"{C.GRAY}← Windows{C.RESET}"
            if ttl == 255:  os_hint = f"{C.GRAY}← Cisco/сетевое железо{C.RESET}"
            print(f"  TTL={ttl:<4}  {cnt:>5} пакетов  {os_hint}")

    # 8. DNS
    if dns_queries:
        hdr("DNS ЗАПРОСЫ")
        dns_c = Counter(dns_queries)
        for name, cnt in dns_c.most_common(10):
            print(f"  {name:<50} {cnt}x")

    # 9. SYN flood детект
    hdr("SYN FLOOD АНАЛИЗ")
    if syn_only:
        suspicious = {ip: cnt for ip, cnt in syn_only.items() if cnt > 10}
        if suspicious:
            for ip, cnt in sorted(suspicious.items(), key=lambda x: -x[1]):
                bad(f"{ip} — {cnt} SYN без ACK {C.RED}⚠ ПОДОЗРИТЕЛЬНО{C.RESET}")
        else:
            ok("SYN flood не обнаружен")
        info(f"Всего SYN-only пакетов: {sum(syn_only.values())}")
    else:
        ok("SYN пакетов не найдено")

    # 10. RST
    if rst_cnt:
        hdr("RST СТАТИСТИКА")
        for ip, cnt in rst_cnt.most_common(5):
            level = bad if cnt > 50 else warn if cnt > 10 else info
            level(f"{ip} — {cnt} RST пакетов")

    # 11. Топ пар
    hdr("ТОП-5 ПАРЫ src→dst")
    for (src, dst), cnt in ip_pairs.most_common(5):
        print(f"  {src:<20} → {dst:<20}  {cnt} пакетов")

    # 12. Аномалии
    hdr("АНОМАЛИИ")
    if anomalies:
        shown = set()
        for a in anomalies:
            key = a[:60]
            if key not in shown:
                warn(a)
                shown.add(key)
            if len(shown) >= 20:
                dim(f"... и ещё {len(anomalies) - 20} аномалий")
                break
    else:
        ok("Явных аномалий не обнаружено")

    print(f"\n{C.BOLD}{C.GREEN}Анализ завершён.{C.RESET} {total} пакетов обработано.\n")


# ──────────────────────────────────────────
#  Точка входа
# ──────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"\n  Использование: {C.CYAN}python3 packetcheck.py <файл.pcap>{C.RESET}\n")
        print(f"  Пример: python3 packetcheck.py /tmp/capture.pcap\n")
        sys.exit(1)

    analyze(sys.argv[1])
