import time
import subprocess
import json
import threading
import os
import ipaddress

from PyQt5.QtGui import QColor, QBrush
from scapy.layers.inet import IP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
from scapy.layers.dhcp import DHCP
from scapy.layers.dns import DNS
from scapy.all import sniff
from PyQt5.QtWidgets import QComboBox, QMessageBox
from scapy.layers.tls.all import TLS
from scapy.layers.inet import TCP
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.all import Raw
from scapy.all import get_if_addr
from convert_protocol import convert_protocol
from scapy.layers.inet6 import IPv6, ICMPv6Unknown, ICMPv6EchoRequest, ICMPv6EchoReply
from scapy.all import get_if_list
from scapy.all import conf
from PyQt5.QtCore import QObject, pyqtSignal
from scapy.layers.dhcp import BOOTP
from collections import deque
from PyQt5.QtCore import QTimer

ICMP_TYPE_ONLY = {8:"Echo Request", 0:"Echo Reply", 11:"Time Exceeded", 3:"Destination Unreachable"}
ICMP_TYPE_NAMES = {(3,1):"Host Unreachable", (3,3):"Port Unreachable"}
ICMPV6_TYPE_ONLY = {128:"Echo Request", 129:"Echo Reply", 1:"Destination Unreachable", 3:"Time Exceeded"}
DHCP_MSG_TYPES = {1:"Discover",2:"Offer",3:"Request",4:"Decline",5:"ACK",6:"NAK",7:"Release",8:"Inform"}
TCP_FLAG_BITS = {"F":0x01, "S":0x02, "R":0x04, "P":0x08, "A":0x10, "U":0x20, "E":0x40, "C":0x80}



ui_queue = deque(maxlen=50000)
ui_flush_timer = None


ALERT_WINDOW = 90

MAX_PACKETS = 10000

all_packets = deque(maxlen=MAX_PACKETS)


conf.sniff_promisc = True

reading_suricata = False

sniffing = False

pending_alerts = []
gui_alert_log = []

last_popup_time = 0

selected_interface = None

conf.use_pcap = True


alerts_lock = threading.Lock()
_suricata_thread = None


DEDUP_EPS = 0.10
_last_seen = {}



def enqueue_ui_row(timestamp, src_ip, dst_ip, proto, length, info, is_alert):

    ui_queue.append((timestamp, src_ip, dst_ip, proto, length, info, is_alert))

def start_ui_pump(packet_table, interval_ms=50, max_rows_per_tick=100):

    global ui_flush_timer
    if ui_flush_timer is not None:
        return
    def flush():

        packet_table.setUpdatesEnabled(False)
        try:
            for _ in range(min(max_rows_per_tick, len(ui_queue))):
                ts, src, dst, proto, length, info, is_alert = ui_queue.popleft()
                _ui_add_row(packet_table, ts, src, dst, proto, length, info, is_alert)
        finally:
            packet_table.setUpdatesEnabled(True)
    ui_flush_timer = QTimer()
    ui_flush_timer.timeout.connect(flush)
    ui_flush_timer.start(interval_ms)

def _ui_add_row(packet_table, timestamp, src_ip, dst_ip, proto, length, info, is_alert):

    row_pos = packet_table.rowCount()
    packet_table.insertRow(row_pos)
    from PyQt5.QtWidgets import QTableWidgetItem
    packet_table.setItem(row_pos, 0, QTableWidgetItem(timestamp))
    packet_table.setItem(row_pos, 1, QTableWidgetItem(src_ip))
    packet_table.setItem(row_pos, 2, QTableWidgetItem(dst_ip))
    packet_table.setItem(row_pos, 3, QTableWidgetItem(proto))
    packet_table.setItem(row_pos, 4, QTableWidgetItem(str(length)))
    packet_table.setItem(row_pos, 5, QTableWidgetItem(info))
    if is_alert:
        from PyQt5.QtGui import QColor, QBrush
        for col in range(6):
            it = packet_table.item(row_pos, col)
            if it:
                it.setBackground(QBrush(QColor(255, 0, 0)))
                it.setForeground(QBrush(QColor(255, 255, 255)))
                f = it.font(); f.setBold(True); it.setFont(f)

def _norm_ip(ip_str: str):
    if not ip_str:
        return None
    s = str(ip_str).strip()
    if '%' in s:
        s = s.split('%', 1)[0]
    if s.startswith('[') and s.endswith(']'):
        s = s[1:-1]
    try:
        return ipaddress.ip_address(s)
    except Exception:
        return None

def tcp_flags_to_str(flags):
    try:
        f = int(flags)
        return "".join([k for k,v in TCP_FLAG_BITS.items() if f & v]) or "."
    except:
        return str(flags)


def _key_from_scapy(pkt):
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6

    src = dst = sport = dport = None
    seq = ack = 0
    paylen = 0
    flags = ""
    proto = "OTHER"

    if pkt.haslayer(IP):
        src, dst = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src, dst = pkt[IPv6].src, pkt[IPv6].dst

    if pkt.haslayer(TCP):
        proto = "TCP"
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        seq = getattr(pkt[TCP], "seq", 0)
        ack = getattr(pkt[TCP], "ack", 0)
        flags = str(pkt[TCP].flags)
        try:
            paylen = len(bytes(pkt[TCP].payload))
        except Exception:
            paylen = 0
        return (proto, src, dst, sport, dport, seq, ack, paylen, flags)

    if pkt.haslayer(UDP):
        proto = "UDP"
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
        try:
            paylen = len(bytes(pkt[UDP].payload))
        except Exception:
            paylen = 0
        return (proto, src, dst, sport, dport, paylen)

    if pkt.haslayer(ICMP):
        t = getattr(pkt[ICMP], "type", 0)
        c = getattr(pkt[ICMP], "code", 0)
        return ("ICMP", src, dst, t, c)

    return ("OTHER", src, dst, len(bytes(pkt)) if pkt else 0)

def _key_from_tshark_layers(layers):
    ip4 = layers.get("ip", {}); ip6 = layers.get("ipv6", {})
    src = ip4.get("ip.src", [""])[0] if "ip.src" in ip4 else ip6.get("ipv6.src", [""])[0]
    dst = ip4.get("ip.dst", [""])[0] if "ip.dst" in ip4 else ip6.get("ipv6.dst", [""])[0]

    if "tcp" in layers:
        tcp = layers["tcp"]
        sp   = int(tcp.get("tcp.srcport", ["0"])[0] or 0)
        dp   = int(tcp.get("tcp.dstport", ["0"])[0] or 0)
        seq  = int(float(tcp.get("tcp.seq", ["0"])[0] or 0))
        ack  = int(float(tcp.get("tcp.ack", ["0"])[0] or 0))
        plen = int(tcp.get("tcp.len", ["0"])[0] or 0)
        flgs = tcp.get("tcp.flags.str", [""])[0]  # π.χ. "[PA]"
        return ("TCP", src, dst, sp, dp, seq, ack, plen, flgs)

    if "udp" in layers:
        udp = layers["udp"]
        sp   = int(udp.get("udp.srcport", ["0"])[0] or 0)
        dp   = int(udp.get("udp.dstport", ["0"])[0] or 0)
        ulen = int(udp.get("udp.length", ["0"])[0] or 0)
        return ("UDP", src, dst, sp, dp, ulen)

    if "icmp" in layers or "icmpv6" in layers:
        typ = int((layers.get("icmp", {}).get("icmp.type", ["0"])[0]
                  if "icmp" in layers else layers.get("icmpv6", {}).get("icmpv6.type", ["0"])[0]) or 0)
        code = int((layers.get("icmp", {}).get("icmp.code", ["0"])[0]
                  if "icmp" in layers else layers.get("icmpv6", {}).get("icmpv6.code", ["0"])[0]) or 0)
        return ("ICMP", src, dst, typ, code)

    flen = int((layers.get("frame", {}).get("frame.len", ["0"])[0]) or 0)
    return ("OTHER", src, dst, flen)


dedup_lock = threading.Lock()

def _near_dup(key, ts):
    with dedup_lock:
        last = _last_seen.get(key)
        _last_seen[key] = ts
    return (last is not None) and ((ts - last) <= DEDUP_EPS)




def process_packet(packet, packet_table):
    try:
        eth_src, eth_dst, src_ip, dst_ip, proto = "N/A", "N/A", "N/A", "N/A", "Unknown"
        info = ""

        if not hasattr(process_packet, "first_timestamp"):
            process_packet.first_timestamp = packet.time
        relative_time = packet.time - process_packet.first_timestamp
        timestamp = f"{relative_time:.6f} sec"

        # DEDUP EARLY (πριν από proto/info/alerts/append/emit)
        ts_float = float(packet.time)
        if _near_dup(_key_from_scapy(packet), ts_float):
            return

        if packet.haslayer(IPv6):
            ip_layer = packet[IPv6]
            src_ip = str(ipaddress.ip_address(ip_layer.src)).split('%')[0]
            dst_ip = str(ipaddress.ip_address(ip_layer.dst)).split('%')[0]
            proto = "IPv6"

            # 1) TCP/UDP
            if packet.haslayer(TCP):
                proto = "IPv6 / TCP"
            elif packet.haslayer(UDP):
                proto = "IPv6 / UDP"
            else:

                if (packet.haslayer(ICMPv6EchoRequest) or packet.haslayer(ICMPv6EchoReply) or packet.haslayer(
                        ICMPv6Unknown)):
                    proto = "ICMPv6"
                else:

                    for L in packet.layers():
                        if getattr(L, "__name__", "").startswith("ICMPv6"):
                            proto = "ICMPv6"
                            break

                    if proto == "IPv6" and getattr(ip_layer, "nh", None) == 58:
                        proto = "ICMPv6"


        elif packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = str(ipaddress.ip_address(ip_layer.src))
            dst_ip = str(ipaddress.ip_address(ip_layer.dst))
            proto = convert_protocol(ip_layer.proto)

        # ARP
        if packet.haslayer(ARP):
            proto = "ARP"
            src_ip = packet[ARP].psrc
            dst_ip = packet[ARP].pdst
            info = f"ARP Request: {src_ip} -> {dst_ip}"

        # ICMP
        if packet.haslayer(ICMP):
            proto = "ICMP"
            t, c = packet[ICMP].type, packet[ICMP].code
            name = ICMP_TYPE_NAMES.get((t, c)) or ICMP_TYPE_ONLY.get(t) or "ICMP"
            info = f"{name} (type {t}, code {c})"


        # ICMPv6 (γενικό για όλα τα types)
        icmp6 = None
        if packet.haslayer(ICMPv6EchoRequest) or packet.haslayer(ICMPv6EchoReply) or packet.haslayer(ICMPv6Unknown):
            icmp6 = packet.getlayer(ICMPv6EchoRequest) or packet.getlayer(ICMPv6EchoReply) or packet.getlayer(
                ICMPv6Unknown)
        else:

            for L in packet.layers():
                if getattr(L, "__name__", "").startswith("ICMPv6"):
                    try:
                        icmp6 = packet.getlayer(L)
                        break
                    except Exception:
                        pass

        if icmp6 is not None:
            proto = "ICMPv6"
            t = getattr(icmp6, "type", None)
            c = getattr(icmp6, "code", None)
            if t is not None and c is not None:
                name = ICMPV6_TYPE_ONLY.get(t, "ICMPv6")
                info = f"{name} (type {t}, code {c})"
            else:
                info = "ICMPv6 packet"

        # DNS
        if packet.haslayer(DNS):
            proto = "DNS"
            dns_layer = packet[DNS]

            if dns_layer.qr == 0 and dns_layer.qdcount > 0:
                query_name = dns_layer.qd.qname.decode(errors="ignore") if dns_layer.qd else "Unknown"
                info = f"DNS Query: {query_name}"
            elif dns_layer.qr == 1:
                answers = [str(dns_layer.an[i].rdata) for i in range(dns_layer.ancount or 0) if
                           hasattr(dns_layer.an[i], "rdata")]
                query_name = dns_layer.qd.qname.decode(errors="ignore") if dns_layer.qd else "Unknown"
                info = f"DNS Response: {query_name}, Answers: {', '.join(answers) if answers else 'No Answers'}"

        # UDP
        if packet.haslayer(UDP):
            sport = packet[UDP].sport
            dport = packet[UDP].dport

            if sport in (53, 5353) or dport in (53, 5353):
                proto = "DNS"
                info = (info + " | " if info else "") + "Detected DNS via port (53/5353)"

                if packet.haslayer(DNS):
                    dns_layer = packet[DNS]
                    if dns_layer.qr == 0 and dns_layer.qdcount > 0:
                        query_name = dns_layer.qd.qname.decode(errors="ignore")
                        info += f" | DNS Query: {query_name}"
                    elif dns_layer.qr == 1 and dns_layer.ancount > 0:
                        info += f" | DNS Response"

                elif packet.haslayer(Raw):
                    raw_data = bytes(packet[Raw])
                    if len(raw_data) > 12 and raw_data[2:4] == b'\x01\x00':
                        info += " | Suspected DNS Query (Raw)"

            elif sport in (67, 68) or dport in (67, 68):
                if proto != "DHCP":
                    proto = "DHCP"
                info = (info + " | " if info else "") + "Detected DHCP via port (67/68)"

        # DHCP
        if packet.haslayer(DHCP):
            proto = "DHCP"

            msg_type = None
            for opt in packet[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == "message-type":
                    msg_type = DHCP_MSG_TYPES.get(opt[1], str(opt[1]))
                    break
            yiaddr = packet[BOOTP].yiaddr if packet.haslayer(BOOTP) else ""
            info = f"DHCP {msg_type or 'Packet'} yiaddr={yiaddr}"

        # TLS
        # TLS — ταξινόμηση Handshake vs Application Data
        if packet.haslayer(TLS):
            proto = "TLS/SSL"
            tls_info = None

            # 1) Από τα TLS records (πιο αξιόπιστο από Raw)
            try:
                recs = getattr(packet[TLS], "records", []) or []
                if recs:
                    cts = {getattr(r, "content_type", None) for r in recs}
                    if 22 in cts:
                        tls_info = "TLS Handshake"
                    elif 23 in cts:
                        tls_info = "TLS Application Data"
                    elif 21 in cts:
                        tls_info = "TLS Alert"
                    elif 20 in cts:
                        tls_info = "TLS ChangeCipherSpec"
            except Exception:
                pass

            # 2) Fallback σε Raw αν δεν βρέθηκαν records
            if tls_info is None and packet.haslayer(Raw):
                b0 = bytes(packet[Raw])[0]
                if b0 == 0x16:
                    tls_info = "TLS Handshake"
                elif b0 == 0x17:
                    tls_info = "TLS Application Data"
                elif b0 == 0x15:
                    tls_info = "TLS Alert"
                elif b0 == 0x14:
                    tls_info = "TLS ChangeCipherSpec"

            info = tls_info or "TLS Encrypted Data"


        # TCP
        if packet.haslayer(TCP):
            sport = packet[TCP].sport
            dport = packet[TCP].dport

            flags = tcp_flags_to_str(packet[TCP].flags)
            seq = getattr(packet[TCP], "seq", None)
            ack = getattr(packet[TCP], "ack", None)
            win = getattr(packet[TCP], "window", None)
            opts = [f"{k}={v}" if isinstance(v, (int, str)) else k for (k, v) in (packet[TCP].options or [])]
            tcp_line = f"TCP {sport} -> {dport} [{flags}]"
            if seq is not None: tcp_line += f" seq={seq}"
            if ack is not None: tcp_line += f" ack={ack}"
            if win is not None: tcp_line += f" win={win}"
            if opts: tcp_line += f" opts:{','.join(opts)}"

            # Μην πατήσεις app-layer. Αν υπάρχει DNS/HTTP/TLS/DHCP, απλώς ΠΡΟΣΘΕΣΕ το TCP line:
            if proto in {"DNS", "HTTP", "HTTP Request", "HTTP Response", "TLS/SSL", "DHCP"}:
                info = (info + " | " + tcp_line) if info else tcp_line
            else:
                proto = "TCP"
                info = tcp_line

        # HTTP
        if packet.haslayer(HTTPRequest):
            http_layer = packet[HTTPRequest]
            method = http_layer.Method.decode(errors="ignore")
            host = http_layer.Host.decode(errors="ignore")
            path = http_layer.Path.decode(errors="ignore")
            proto = "HTTP Request"
            info = f"HTTP {method} to {host}{path}"

        if packet.haslayer(HTTPResponse):
            proto = "HTTP Response"
            status = packet[HTTPResponse].Status_Code
            info = f"HTTP Response: {status}"

        # Ethernet
        if packet.haslayer(Ether):
            eth_src = packet[Ether].src
            eth_dst = packet[Ether].dst
            info += f"\nEthernet: {eth_src} -> {eth_dst}"

        additional_info = f"Ethernet: {eth_src} -> {eth_dst} | IP: {src_ip} -> {dst_ip}"
        length = len(bytes(packet))
        info = f"{additional_info}\nProtocol: {proto}\nDetails:\n{info}" if info else f"{additional_info}\nProtocol: {proto}"

        # ΕΛΕΓΧΟΣ ALERT
        is_alert = check_suricata_alerts(packet)

        #  ΑΠΟΘΗΚΕΥΣΗ
        all_packets.append((packet, timestamp,src_ip, dst_ip, proto, length, info, is_alert))


        # ΕΚΠΟΜΠΗ ΣΗΜΑΤΟΣ ΓΙΑ ΕΜΦΑΝΙΣΗ ΣΤΟ GUI
        enqueue_ui_row(timestamp, src_ip, dst_ip, proto, length, info, is_alert)


    except Exception as e:
        print(f" Error in process_packet(): {e}")


def update_table(packet_table, timestamp, src_ip, dst_ip, proto, length, info, is_alert=False):
    def add_row():
        row_pos = packet_table.rowCount()
        packet_table.insertRow(row_pos)
        packet_table.setItem(row_pos, 0, QTableWidgetItem(timestamp))
        packet_table.setItem(row_pos, 1, QTableWidgetItem(src_ip))
        packet_table.setItem(row_pos, 2, QTableWidgetItem(dst_ip))
        packet_table.setItem(row_pos, 3, QTableWidgetItem(proto))
        packet_table.setItem(row_pos, 4, QTableWidgetItem(str(length)))

        packet_table.setItem(row_pos, 5, QTableWidgetItem(info))

        print(f"Alert Status: {is_alert}, Protocol: {proto}, Info: {info}")

        if is_alert:
            for col in range(6):
                item = packet_table.item(row_pos, col)
                if item:
                    item.setBackground(QBrush(QColor(255, 0, 0)))
                    item.setForeground(QBrush(QColor(255, 255, 255)))
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                    print(f"ALERT! Row {row_pos}, Column {col} is marked RED")

    QTimer.singleShot(0, add_row)


# Εντοπισμός πραγματικών ονομάτων interface
def get_real_interface_name(interface):
    interfaces = get_if_list()
    for iface in interfaces:
        if interface in iface or get_if_addr(iface) == interface:
            return iface
    return None


# Αντιστοίχιση interface με γνώριμο όνομα
INTERFACE_MAPPING = {
    "Wi-Fi": r"\Device\NPF_{E41C3272-AD4C-43BD-9DA8-F84EF3982804}",  # Wi-Fi με IP 192.168.1.11
    "Ethernet": r"\Device\NPF_{2DCF3313-F81D-4DBD-84E2-DA974211DECB}",  # Ethernet
    "Loopback": r"\Device\NPF_Loopback"  # Localhost με IP 127.0.0.1
}

sniff_thread = None


def start_sniffing(packet_table, iface_name):
    global sniffing, sniff_thread, pending_alerts, seen_popup_keys
    sniffing = True
    pending_alerts.clear()
    seen_popup_keys.clear()


    iface = INTERFACE_MAPPING.get(iface_name)
    if iface is None:
        print(f"Error: Interface {iface_name} not found!")
        return

    print(f"Starting sniffing on: {iface}")

    sniff_thread = threading.Thread(
        target=sniff_packets,
        args=(packet_table, iface),
        daemon=True
    )
    sniff_thread.start()


def sniff_packets(packet_table, iface):
    global sniffing
    try:
        conf.sniff_promisc = True  # Ενεργοποίηση promiscuous mode
        sniff(
            iface=iface,
            prn=lambda pkt: process_packet(pkt, packet_table),
            store=False,
            stop_filter=lambda pkt: not sniffing,
            filter="ip or ip6 or arp",
        )

    except Exception as e:
        print(f"Error during sniffing: {e}")


def stop_sniffing():
    global sniffing, sniff_thread
    sniffing = False

    print("Stopping packet sniffing...")

    if sniff_thread and sniff_thread.is_alive():
        sniff_thread.join(timeout=2)
        sniff_thread = None

    print("Packet sniffing stopped.")



def get_available_interfaces():
    return ["ALL"] + get_if_list()


def create_interface_selector(parent):
    interface_selector = QComboBox()
    interfaces = get_available_interfaces()
    interface_selector.addItems(interfaces)
    interface_selector.currentIndexChanged.connect(lambda: set_selected_interface(interface_selector.currentText()))
    return interface_selector


def set_selected_interface(interface):
    global selected_interface
    selected_interface = interface


ALERT_FILE = "C:\\Program Files\\Suricata\\log\\eve.json"

seen_alerts = set()

suricata_alerts = set()

SUSPICIOUS_SIDS = None


class PacketSignal(QObject):
    packet_received = pyqtSignal(str, str, str, str, int, str, bool)


packet_signal = PacketSignal()
pending_alerts = []
reading_suricata = False


def read_suricata_alerts(table_widget, main_window):
    global reading_suricata, _suricata_thread
    if reading_suricata:
        return
    reading_suricata = True

    def monitor():
        path = r"C:\Program Files\Suricata\log\eve.json"
        last_position = 0

        while reading_suricata:
            try:
                try:
                    size = os.path.getsize(path)
                    if size < last_position:
                        last_position = 0
                except Exception:
                    pass

                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(last_position)
                    lines = f.readlines()
                    last_position = f.tell()
            except Exception as e:
                print(f"❌ Error reading alerts: {e}")
                time.sleep(1)
                continue

            for line in lines:
                # 1) Parse JSON
                try:
                    alert_data = json.loads(line.strip())
                except json.JSONDecodeError:
                    continue
                if alert_data.get("event_type") != "alert":
                    continue

                # 2) Πεδία alert
                try:
                    sid = int(alert_data["alert"].get("signature_id", -1))
                except Exception:
                    continue
                if SUSPICIOUS_SIDS and sid not in SUSPICIOUS_SIDS:
                    continue

                src_ip   = str(alert_data.get("src_ip", "N/A")).split("%")[0]
                dest_ip  = str(alert_data.get("dest_ip", "N/A")).split("%")[0]
                message  = alert_data["alert"].get("signature", "N/A")

                src_port = alert_data.get("src_port")
                dest_port= alert_data.get("dest_port")

                proto = (alert_data.get("proto") or "").upper().replace("IPV6-ICMP", "ICMPV6")

                alert_time = time.time()

                print(
                    f"🔴 NEW ALERT: [{src_ip}]:{src_port} → [{dest_ip}]:{dest_port} | "
                    f"PROTO: {proto} | SID: {sid} | Msg: {message}"
                )

                with alerts_lock:
                    pending_alerts.append({
                        "src_ip": src_ip,
                        "dest_ip": dest_ip,
                        "src_port": src_port,
                        "dest_port": dest_port,
                        "proto": proto,
                        "sid": sid,
                        "message": message,
                        "timestamp": alert_time
                    })
                    gui_alert_log.append({
                        "timestamp": alert_time,
                        "src_ip": src_ip,
                        "dest_ip": dest_ip,
                        "message": message,
                        "sid": sid,
                        "proto": proto,
                        "src_port": src_port,
                        "dest_port": dest_port
                    })

                def update_gui(
                    sid=sid, src_ip=src_ip, dest_ip=dest_ip,
                    src_port=src_port, dest_port=dest_port, proto=proto
                ):
                    sp = str(src_port) if src_port is not None else None
                    dp = str(dest_port) if dest_port is not None else None
                    alert_proto = (proto or "").upper()

                    row_count = table_widget.rowCount()
                    if row_count == 0:
                        return

                    # Σάρωση από το πιο πρόσφατο προς την αρχή
                    start_row = row_count - 1
                    end_row = 0

                    # Μη ξαναβάφεις την ίδια σειρά για το ίδιο SID
                    if not hasattr(table_widget, "_painted_alert_rows"):
                        table_widget._painted_alert_rows = set()

                    CHUNK = 150  # μέγεθος παρτίδας για ομαλή UI

                    def work(chunk_start):
                        chunk_end = max(end_row, chunk_start - CHUNK + 1)

                        table_widget.setUpdatesEnabled(False)
                        try:
                            for row in range(chunk_start, chunk_end - 1, -1):
                                if (row, sid) in table_widget._painted_alert_rows:
                                    continue

                                s_item = table_widget.item(row, 1)  # Source
                                d_item = table_widget.item(row, 2)  # Destination
                                s_txt = s_item.text() if s_item else ""
                                d_txt = d_item.text() if d_item else ""

                                s_norm = _norm_ip(s_txt)
                                d_norm = _norm_ip(d_txt)
                                src_norm = _norm_ip(src_ip)
                                dst_norm = _norm_ip(dest_ip)
                                if not (s_norm and d_norm and src_norm and dst_norm):
                                    continue

                                # Συμμετρικό IP match
                                if not ((s_norm == src_norm and d_norm == dst_norm) or
                                        (s_norm == dst_norm and d_norm == src_norm)):
                                    continue

                                # Ports (προαιρετική σύγκριση – όχι για DNS/ICMP/ICMPv6)
                                port_match = True
                                if alert_proto not in {"DNS", "ICMP", "ICMPV6"} and sp and dp:
                                    src_port_item = table_widget.item(row, 7)
                                    dst_port_item = table_widget.item(row, 8)
                                    row_sp = src_port_item.text() if src_port_item else None
                                    row_dp = dst_port_item.text() if dst_port_item else None
                                    if row_sp and row_dp:
                                        port_match = ((row_sp == sp and row_dp == dp) or
                                                      (row_sp == dp and row_dp == sp))
                                if not port_match:
                                    continue

                                # Βάψιμο
                                for col in range(table_widget.columnCount()):
                                    it = table_widget.item(row, col)
                                    if not it:
                                        it = QTableWidgetItem("")
                                        table_widget.setItem(row, col, it)
                                    it.setBackground(QColor("red"))
                                    it.setForeground(QColor("white"))
                                    f = it.font()
                                    f.setBold(True)
                                    it.setFont(f)

                                table_widget._painted_alert_rows.add((row, sid))
                        finally:
                            table_widget.setUpdatesEnabled(True)

                        next_row = chunk_end - 1
                        if next_row >= end_row:
                            QTimer.singleShot(0, lambda: work(next_row))

                    QTimer.singleShot(0, lambda: work(start_row))

                QTimer.singleShot(0, update_gui)

            time.sleep(0.5)

    _suricata_thread = threading.Thread(target=monitor, daemon=True)
    _suricata_thread.start()

seen_popup_keys = set()


def check_suricata_alerts(packet):
    if not reading_suricata:  # Suricata OFF => ποτέ alert
        return False

    try:
        sport = dport = None
        if packet.haslayer(IP):
            src_ip = str(ipaddress.ip_address(packet[IP].src))
            dst_ip = str(ipaddress.ip_address(packet[IP].dst))
            sport = packet[TCP].sport if packet.haslayer(TCP) else (packet[UDP].sport if packet.haslayer(UDP) else None)
            dport = packet[TCP].dport if packet.haslayer(TCP) else (packet[UDP].dport if packet.haslayer(UDP) else None)
        elif packet.haslayer(IPv6):
            src_ip = str(ipaddress.ip_address(packet[IPv6].src)).split('%')[0]
            dst_ip = str(ipaddress.ip_address(packet[IPv6].dst)).split('%')[0]
            sport = packet[TCP].sport if packet.haslayer(TCP) else (packet[UDP].sport if packet.haslayer(UDP) else None)
            dport = packet[TCP].dport if packet.haslayer(TCP) else (packet[UDP].dport if packet.haslayer(UDP) else None)
        else:
            return False

        src_norm = _norm_ip(src_ip)
        dst_norm = _norm_ip(dst_ip)
        if not (src_norm and dst_norm):
            return False

        now = time.time()
        with alerts_lock:
            pending_alerts[:] = [a for a in pending_alerts if now - a["timestamp"] < ALERT_WINDOW]
            snapshot = list(pending_alerts)

        for a in snapshot:
            sid = int(a["sid"])
            if SUSPICIOUS_SIDS and sid not in SUSPICIOUS_SIDS:
                continue

            a_src = _norm_ip(a["src_ip"])
            a_dst = _norm_ip(a["dest_ip"])
            if not (a_src and a_dst):
                continue

            # IP match
            ip_ok = ((src_norm == a_src and dst_norm == a_dst) or
                     (src_norm == a_dst and dst_norm == a_src))

            # Port match
            ports_ok = True
            a_sp = str(a.get("src_port")) if a.get("src_port") is not None else None
            a_dp = str(a.get("dest_port")) if a.get("dest_port") is not None else None
            r_sp = str(sport) if sport is not None else None
            r_dp = str(dport) if dport is not None else None

            if a_sp and a_dp and r_sp and r_dp:
                ports_ok = ((a_sp == r_sp and a_dp == r_dp) or
                            (a_sp == r_dp and a_dp == r_sp))

                if not ports_ok:
                    if "53" in {a_sp, a_dp, r_sp, r_dp}:
                        ports_ok = True

            if ip_ok and ports_ok:
                print(f"✅ MATCHED ALERT (SID: {sid}) - {src_ip} <-> {dst_ip}")

                # ➕ Καταγραφή στο gui_alert_log
                with alerts_lock:
                    gui_alert_log.append({
                        "timestamp": time.time(),
                        "src_ip": src_ip,
                        "dest_ip": dst_ip,
                        "message": a["message"],
                        "sid": sid,
                        "proto": a.get("proto"),
                        "src_port": a.get("src_port"),
                        "dest_port": a.get("dest_port")
                    })

                show_suricata_alert(
                    f"Matched Alert\n\n{a['message']}\nSource: {src_ip}\nDestination: {dst_ip}",
                    sid
                )
                return True


    except Exception as e:
        print(f"Error in check_suricata_alerts: {e}")

    return False


def show_suricata_alert(alert_msg, sid=None):
    def show_box():
        alert_box = QMessageBox()
        alert_box.setWindowTitle("Suricata Alert")
        full_text = f"Intrusion Detected:\n{alert_msg}"
        if sid:
            full_text += f"\nSID: {sid}"
        alert_box.setText(full_text)
        alert_box.setIcon(QMessageBox.Warning)
        alert_box.setStandardButtons(QMessageBox.Ok)
        alert_box.show()   # <-- αντί για exec_()

    alert_badge_signal.update_badge.emit(alert_msg)
    QTimer.singleShot(0, show_box)



class AlertBadgeSignal(QObject):
    update_badge = pyqtSignal(str)


alert_badge_signal = AlertBadgeSignal()

class TSharkPacketSignal(QObject):
    tshark_packet_received = pyqtSignal(dict)

tshark_signal = TSharkPacketSignal()


def start_tshark_sniffing(interface_name):
    def tshark_thread():
        try:
            real = INTERFACE_MAPPING.get(interface_name, interface_name)
            tshark_cmd = [
                r"C:\Program Files\Wireshark\tshark.exe",
                "-i", real,
                "-T", "json",
                "-l"
            ]

            process = subprocess.Popen(
                tshark_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding='utf-8',
                errors='ignore'
            )

            buffer = ""
            for line in process.stdout:
                line = line.strip()
                if not line:
                    continue

                buffer += line
                if buffer.startswith("[") and buffer.endswith("]"):
                    try:
                        packets = json.loads(buffer)
                        for packet in packets:
                            tshark_signal.tshark_packet_received.emit(packet)
                    except Exception as e:
                        print("TShark JSON parse error:", e)
                    buffer = ""

        except Exception as e:
            print("TShark failed:", e)

    thread = threading.Thread(target=tshark_thread, daemon=True)
    thread.start()





from PyQt5.QtWidgets import QTableWidgetItem



import re
from datetime import datetime

def clean_dns_query(raw_query):
    if isinstance(raw_query, str):
        cleaned = re.sub(r"^b['\"]|['\"]$", "", raw_query)
        try:
            return cleaned.encode().decode('unicode_escape')
        except Exception:
            return cleaned
    return raw_query

def handle_tshark_packet(packet_dict, packet_table):
    try:
        layers = packet_dict.get("_source", {}).get("layers", {})
        frame_layer = layers.get("frame", {})
        eth_layer = layers.get("eth", {})

        # Χρόνος
        frame_time = frame_layer.get("frame.time_epoch", [None])[0]
        if not frame_time:
            return
        timestamp = datetime.fromtimestamp(float(frame_time)).strftime("%H:%M:%S.%f")[:-3]
        pkt_time_float = float(frame_time)

        # Dedup: κόψε near-duplicates από άλλο pipeline
        ts_float = float(frame_time)
        if _near_dup(_key_from_tshark_layers(layers), ts_float):
            return

        # IP (IPv4 ή IPv6)
        ip_layer = layers.get("ip", {}) or layers.get("ipv6", {})
        src_ip = ip_layer.get("ip.src", ["N/A"])[0] if "ip.src" in ip_layer else ip_layer.get("ipv6.src", ["N/A"])[0]
        dst_ip = ip_layer.get("ip.dst", ["N/A"])[0] if "ip.dst" in ip_layer else ip_layer.get("ipv6.dst", ["N/A"])[0]

        # Πρωτόκολλο & Μήκος
        proto = packet_dict.get("_source", {}).get("highest_layer", "UNKNOWN")
        if isinstance(proto, list):
            proto = proto[0]
        length = frame_layer.get("frame.len", ["0"])[0]

        if isinstance(proto, str) and proto.upper() == "ICMPV6":
            proto = "ICMPv6"

        # Ethernet
        src_mac = eth_layer.get("eth.src", ["N/A"])[0]
        dst_mac = eth_layer.get("eth.dst", ["N/A"])[0]
        info = f"Ethernet: {src_mac} → {dst_mac}"
        if src_ip != "N/A" and dst_ip != "N/A":
            info += f" | IP: {src_ip} → {dst_ip}"

        sport_val = None
        dport_val = None

        # DNS
        if "dns" in layers:
            dns = layers["dns"]
            query = dns.get("dns.qry.name", [""])[0]
            answer = dns.get("dns.a", [""])[0] if "dns.a" in dns else ""
            # προσπάθησε να πάρεις και θύρες από udp/tcp
            sport_val = layers.get("udp", {}).get("udp.srcport", [None])[0] or layers.get("tcp", {}).get("tcp.srcport", [None])[0]
            dport_val = layers.get("udp", {}).get("udp.dstport", [None])[0] or layers.get("tcp", {}).get("tcp.dstport", [None])[0]
            if dns.get("dns.flags.response", ["0"])[0] == "0":
                info += f" | DNS Query: {query}"
            else:
                info += f" | DNS Response: {query} → {answer}"

            proto = "DNS"

        # HTTP
        elif "http" in layers:
            http = layers["http"]
            method = http.get("http.request.method", [""])[0]
            host = http.get("http.host", [""])[0]
            uri = http.get("http.request.uri", [""])[0]
            sport_val = layers.get("tcp", {}).get("tcp.srcport", [None])[0]
            dport_val = layers.get("tcp", {}).get("tcp.dstport", [None])[0]
            if method and host:
                info += f" | HTTP {method} {host}{uri}"
            else:
                info += " | HTTP Packet"
            proto = "HTTP"

        # TLS
        elif "tls" in layers:
            tls = layers["tls"]
            sni = tls.get("tls.handshake.extensions_server_name", [""])[0]
            sport_val = layers.get("tcp", {}).get("tcp.srcport", [None])[0]
            dport_val = layers.get("tcp", {}).get("tcp.dstport", [None])[0]
            if sni:
                info += f" | TLS Server: {sni}"
            else:
                info += " | TLS Encrypted Packet"
            proto = "TLS/SSL"



        elif "udp" in layers:

            us = layers["udp"].get("udp.srcport", [None])[0]
            ud = layers["udp"].get("udp.dstport", [None])[0]

            # ΣΗΜΑΝΤΙΚΟ: για alert matching

            sport_val, dport_val = us, ud

            if us in ("53", "5353") or ud in ("53", "5353"):
                proto = "DNS"
                info += " | DNS over UDP (53/5353)"

            elif us in ("67", "68") or ud in ("67", "68"):
                proto = "DHCP"
                info += " | DHCP (67/68)"

            if us and ud:
                info += f" | UDP Port {us} → {ud}"



        # TCP
        elif "tcp" in layers:
            sport_val = layers["tcp"].get("tcp.srcport", [None])[0]
            dport_val = layers["tcp"].get("tcp.dstport", [None])[0]

            if proto in ("UNKNOWN", "ETH", "IP", "IPv6"):
                proto = "TCP"
            info += f" | TCP Port {sport_val} → {dport_val}"


        # ICMP/ICMPv6
        elif "icmp" in layers or "icmpv6" in layers:
            info += " | ICMP Packet"

        #Έλεγχος για Suricata alert
        matched_alert = None
        now = time.time()
        for alert in pending_alerts:
            sid = int(alert["sid"])
            if SUSPICIOUS_SIDS and sid not in SUSPICIOUS_SIDS:
                continue

            if now - alert["timestamp"] > ALERT_WINDOW:
                continue

            a_src = _norm_ip(alert["src_ip"])
            a_dst = _norm_ip(alert["dest_ip"])
            src_norm = _norm_ip(src_ip)
            dst_norm = _norm_ip(dst_ip)
            if not (a_src and a_dst and src_norm and dst_norm):
                continue

            # IP match
            ip_ok = ((src_norm == a_src and dst_norm == a_dst) or
                     (src_norm == a_dst and dst_norm == a_src))

            ports_ok = True
            a_sp = str(alert.get("src_port")) if alert.get("src_port") is not None else None
            a_dp = str(alert.get("dest_port")) if alert.get("dest_port") is not None else None
            r_sp = str(sport_val) if sport_val else None
            r_dp = str(dport_val) if dport_val else None

            if a_sp and a_dp and r_sp and r_dp:
                ports_ok = ((a_sp == r_sp and a_dp == r_dp) or
                            (a_sp == r_dp and a_dp == r_sp))

                if not ports_ok and "53" in {a_sp, a_dp, r_sp, r_dp}:
                    ports_ok = True

            if ip_ok and ports_ok:
                matched_alert = alert
                break

        is_alert = matched_alert is not None
        if is_alert:
            print(f"✅ ALERT MATCH (TShark): {src_ip} → {dst_ip} | SID: {matched_alert['sid']}")



        # Ενημέρωση GUI
        enqueue_ui_row(timestamp, src_ip, dst_ip, proto, int(length), info, is_alert)


        # Αποθήκευση
        all_packets.append((
            packet_dict,
            timestamp,
            src_ip,
            dst_ip,
            proto,
            int(length),
            info,
            is_alert
        ))

    except Exception as e:
        print("Error in handle_tshark_packet:", e)
