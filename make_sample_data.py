"""Generate SYNTHETIC .pcap files so you can test the whole pipeline without real devices.

!! These captures are FAKE. They follow typical real-world patterns (DHCP option lists,
!! TTLs, mDNS names...) but accuracy measured on them says NOTHING about real devices.
!! Use them to verify your setup, then capture real traffic for your report.

Usage:  python make_sample_data.py
Output: sample_data/captures/session1..4.pcap, sample_data/new_device_session.pcap,
        sample_data/labels.csv
"""
import os
import random
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP, wrpcap
from scapy.layers.dhcp import BOOTP, DHCP

random.seed(7)
OUT = Path(__file__).parent / "sample_data"
(OUT / "captures").mkdir(parents=True, exist_ok=True)

ROUTER_MAC, ROUTER_IP = "02:11:22:33:44:01", "192.168.137.1"   # the "hotspot" gateway
PRINTER_MAC_DST = "01:00:5e:00:00:fb"                         # mDNS multicast MAC

APPLE = ["gsp-ssl.ls.apple.com", "icloud.com", "mask.icloud.com", "api.apple-cloudkit.com",
         "configuration.apple.com", "init.itunes.apple.com"]
GOOGLE = ["www.google.com", "connectivity.gstatic.com", "play.googleapis.com", "clients4.google.com",
          "youtubei.googleapis.com", "android.clients.google.com"]
MSFT = ["settings-win.data.microsoft.com", "login.live.com", "www.msftconnecttest.com",
        "teams.microsoft.com", "outlook.office365.com", "update.microsoft.com"]
TRACK = ["googleads.g.doubleclick.net", "www.google-analytics.com", "graph.facebook.com"]

PROFILES = {
    "iphone": dict(name="Demo iPhone", cat="smartphone", mac="a2:3c:11:5e:90:01", ttl=64,
                   opt55=[1, 121, 3, 6, 15, 119, 252], host="Demos-iPhone", vc=None,
                   dns=APPLE + TRACK[:1], sni=APPLE[:3], mdns=["_companion-link._tcp.local."],
                   mdnsq=["_airplay._tcp.local."], ssdp=None, http=[]),
    "android": dict(name="Demo Galaxy S21", cat="smartphone", mac="ca:77:20:4b:11:02", ttl=64,
                    opt55=[1, 3, 6, 15, 26, 28, 51, 58, 59, 43], host="Galaxy-S21", vc="android-dhcp-13",
                    dns=GOOGLE + TRACK, sni=GOOGLE[:4], mdns=[], mdnsq=["_googlecast._tcp.local."],
                    ssdp=None, http=[]),
    "windows": dict(name="Demo Windows Laptop", cat="laptop", mac="3c:a9:f4:10:20:03", ttl=128,
                    opt55=[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
                    host="DESKTOP-4K2L9QP", vc="MSFT 5.0", dns=MSFT + GOOGLE[:2] + TRACK[:2],
                    sni=MSFT[:4], mdns=[], mdnsq=[],
                    ssdp=["USER-AGENT: Microsoft-Windows/10.0 UPnP/1.0", "ST: ssdp:all"], http=[]),
    "macbook": dict(name="Demo MacBook", cat="laptop", mac="3c:07:54:aa:bb:04", ttl=64,
                    opt55=[1, 121, 3, 6, 15, 119, 252, 95, 44, 46], host="Demos-MacBook-Pro", vc=None,
                    dns=APPLE + GOOGLE[:2], sni=APPLE[:3] + GOOGLE[:1],
                    mdns=["_companion-link._tcp.local.", "_smb._tcp.local."], mdnsq=[], ssdp=None, http=[]),
    "samsung_tv": dict(name="Demo Samsung TV", cat="smart_tv", mac="00:12:47:c0:ff:05", ttl=64,
                       opt55=[1, 3, 6, 12, 15, 28, 42], host="SamsungTV", vc=None,
                       dns=["api.samsungcloudsolution.com", "www.netflix.com", "ipv4-c001.nflxvideo.net",
                            "www.youtube.com", "gpm.samsungqbe.com"],
                       sni=["www.netflix.com", "www.youtube.com"], mdns=["_airplay._tcp.local."], mdnsq=[],
                       ssdp=["SERVER: Linux/4.1 UPnP/1.0 Samsung-UPnP/1.0",
                             "ST: urn:schemas-upnp-org:device:MediaRenderer:1"],
                       http=["gpm.samsungqbe.com"]),
    "chromecast": dict(name="Demo Chromecast", cat="smart_tv", mac="3c:5a:b4:de:ad:06", ttl=64,
                       opt55=[1, 3, 6, 12, 15, 26, 28, 51, 58, 59, 43], host="Chromecast", vc="dhcpcd-9.4.1",
                       dns=GOOGLE[:3] + ["www.netflix.com", "tvlistings.gstatic.com"],
                       sni=GOOGLE[:2] + ["www.netflix.com"], mdns=["_googlecast._tcp.local."],
                       mdnsq=[], ssdp=["SERVER: Linux UPnP/1.0 Chromecast/1.56"], http=[]),
    "plug": dict(name="Demo Smart Plug", cat="iot", mac="24:0a:c4:3a:9f:07", ttl=255,
                 opt55=[1, 3, 28, 6], host="ESP_3A9F10", vc=None,
                 dns=["a1.tuyaus.com", "pool.ntp.org", "m1.tuyaus.com"], sni=[], mdns=["_hap._tcp.local."],
                 mdnsq=[], ssdp=None, http=["a1.tuyaus.com"]),
    "bulb": dict(name="Demo Smart Bulb", cat="iot", mac="30:ae:a4:77:88:08", ttl=64,
                 opt55=[1, 3, 6, 15, 28, 42], host="SmartBulb", vc=None,
                 dns=["api.wizconnected.com", "time.cloudflare.com"], sni=[], mdns=[], mdnsq=[],
                 ssdp=None, http=["api.wizconnected.com"]),
}

INTRUDER = dict(name="Unknown Raspberry Pi", cat="iot", mac="b8:27:eb:11:22:33", ttl=64,
                opt55=[1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42], host="raspberrypi", vc=None,
                dns=["archive.raspberrypi.org", "deb.debian.org"], sni=[], mdns=["_workstation._tcp.local."],
                mdnsq=[], ssdp=None, http=["archive.raspberrypi.org"])


def client_hello(sni):
    s = sni.encode()
    server_name = b"\x00" + len(s).to_bytes(2, "big") + s
    sni_list = len(server_name).to_bytes(2, "big") + server_name
    ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    exts = len(ext).to_bytes(2, "big") + ext
    body = b"\x03\x03" + os.urandom(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def build_device(p, t, ip):
    """Packets for one device connecting + browsing. Returns list of packets."""
    pk = []
    mac, ttl = p["mac"], p["ttl"]
    opts = [("message-type", "discover")]
    if p["host"]:
        opts.append(("hostname", p["host"]))
    if p["vc"]:
        opts.append(("vendor_class_id", p["vc"]))
    opts += [("param_req_list", p["opt55"]), "end"]
    chaddr = bytes(int(x, 16) for x in mac.split(":"))

    def add(pkt, dt):
        pkt.time = t + dt
        pk.append(pkt)

    add(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255", ttl=ttl) /
        UDP(sport=68, dport=67) / BOOTP(chaddr=chaddr, xid=random.randint(1, 2**31)) / DHCP(options=opts),
        random.uniform(0.0, 0.5))
    # server offer / ack from router (marks it as infrastructure)
    for dt in (0.8, 1.0):
        add(Ether(src=ROUTER_MAC, dst=mac) / IP(src=ROUTER_IP, dst=ip, ttl=64) / UDP(sport=67, dport=68) /
            BOOTP(op=2, yiaddr=ip, chaddr=chaddr) / DHCP(options=[("message-type", "offer"), "end"]), dt)
    add(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc=ip, pdst=ROUTER_IP), 1.2)

    t_off = 2.0
    for dom in random.sample(p["dns"], k=max(1, int(len(p["dns"]) * random.uniform(0.6, 1.0)))):
        for _ in range(random.randint(1, 3)):
            add(Ether(src=mac, dst=ROUTER_MAC) / IP(src=ip, dst=ROUTER_IP, ttl=ttl) /
                UDP(sport=random.randint(40000, 60000), dport=53) /
                DNS(rd=1, qd=DNSQR(qname=dom)), t_off)
            t_off += random.uniform(0.2, 2.0)
    for dom in p["sni"]:
        add(Ether(src=mac, dst=ROUTER_MAC) / IP(src=ip, dst="93.184.216.34", ttl=ttl) /
            TCP(sport=random.randint(40000, 60000), dport=443, flags="PA") / Raw(client_hello(dom)), t_off)
        for _ in range(random.randint(2, 6)):
            add(Ether(src=mac, dst=ROUTER_MAC) / IP(src=ip, dst="93.184.216.34", ttl=ttl) /
                TCP(sport=50000, dport=443, flags="A") / Raw(os.urandom(60)), t_off + 0.1)
        t_off += random.uniform(0.3, 1.5)
    for host in p["http"]:
        req = f"GET /status HTTP/1.1\r\nHost: {host}\r\nUser-Agent: embedded/1.0\r\n\r\n".encode()
        add(Ether(src=mac, dst=ROUTER_MAC) / IP(src=ip, dst="198.51.100.7", ttl=ttl) /
            TCP(sport=51000, dport=80, flags="PA") / Raw(req), t_off)
        t_off += 0.5
    for svc in p["mdns"]:
        inst = f"{p['host']}.{svc}" if p["host"] else svc
        add(Ether(src=mac, dst=PRINTER_MAC_DST) / IP(src=ip, dst="224.0.0.251", ttl=255 if ttl == 255 else 255) /
            UDP(sport=5353, dport=5353) /
            DNS(qr=1, aa=1, qd=None, an=DNSRR(rrname=svc, type="PTR", rdata=inst, ttl=120)), t_off)
        t_off += 0.4
    for svc in p["mdnsq"]:
        add(Ether(src=mac, dst=PRINTER_MAC_DST) / IP(src=ip, dst="224.0.0.251", ttl=255) /
            UDP(sport=5353, dport=5353) / DNS(qd=DNSQR(qname=svc, qtype="PTR")), t_off)
        t_off += 0.4
    if p["ssdp"]:
        txt = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" + "\r\n".join(p["ssdp"]) + "\r\n\r\n"
        add(Ether(src=mac, dst="01:00:5e:7f:ff:fa") / IP(src=ip, dst="239.255.255.250", ttl=4 if ttl == 64 else ttl) /
            UDP(sport=1900, dport=1900) / Raw(txt.encode()), t_off)
    return pk


def write_session(path, profiles, base_ip=20, t0=1_700_000_000.0):
    pkts = []
    for i, p in enumerate(profiles):
        pkts += build_device(p, t0 + random.uniform(0, 8) + i * 4, f"192.168.137.{base_ip + i}")
    pkts.sort(key=lambda x: x.time)
    wrpcap(str(path), pkts)
    return len(pkts)


if __name__ == "__main__":
    profiles = list(PROFILES.values())
    for s in range(1, 5):
        n = write_session(OUT / "captures" / f"session{s}.pcap", profiles, t0=1_700_000_000.0 + s * 3600)
        print(f"session{s}.pcap  {n} packets")
    # Session with devices + one device NOT in the baseline -> unknown-device alert demo
    n = write_session(OUT / "new_device_session.pcap", profiles[:5] + [INTRUDER], t0=1_700_100_000.0)
    print(f"new_device_session.pcap  {n} packets (contains an unknown device)")

    with open(OUT / "labels.csv", "w", encoding="utf-8") as fh:
        fh.write("mac,name,category\n")
        for p in profiles:
            fh.write(f"{p['mac']},{p['name']},{p['cat']}\n")
    print("labels.csv written")
