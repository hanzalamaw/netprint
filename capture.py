"""OPTIONAL: capture with Scapy instead of Wireshark (needs Npcap + Administrator on Windows).

  python capture.py --list
  python capture.py --iface "Wi-Fi" --seconds 120 --out captures/session1.pcap
Wireshark works just as well - save as .pcap and drop the file in captures/.
"""
import argparse
from scapy.all import conf, show_interfaces, sniff, wrpcap


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--list", action="store_true", help="list interfaces")
    ap.add_argument("--iface", help="interface name (see --list)")
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--out", default="captures/session1.pcap")
    a = ap.parse_args()
    if a.list or not a.iface:
        show_interfaces()
        return
    print(f"Capturing on {a.iface} for {a.seconds}s... reconnect your devices NOW so DHCP is captured.")
    pkts = sniff(iface=a.iface, timeout=a.seconds, store=True)
    wrpcap(a.out, pkts)
    print(f"Saved {len(pkts)} packets -> {a.out}")


if __name__ == "__main__":
    main()
