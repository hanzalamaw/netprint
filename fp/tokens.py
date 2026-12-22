"""Turn a device record into a bag of text tokens (one token = one clue)."""
import re

# substring keywords searched inside hostnames (DHCP hostname / mDNS names)
HOST_KEYWORDS = [
    "iphone", "ipad", "macbook", "imac", "galaxy", "pixel", "oneplus", "xiaomi", "redmi",
    "huawei", "oppo", "vivo", "realme", "android", "desktop", "laptop", "thinkpad",
    "windows", "chromecast", "firetv", "appletv", "androidtv", "smarttv", "samsungtv",
    "lgtv", "bravia", "roku", "tizen", "webos", "shield", "tasmota", "shelly", "sonoff",
    "alexa", "echo", "nest", "raspberrypi", "printer", "esp", "wiz",
]
# short words that must match a whole word (to avoid false substring hits)
HOST_EXACT = {"tv", "pc", "cam", "plug", "bulb", "ring"}

ANDROID_FQ = {"connectivitycheck.gstatic.com", "connectivitycheck.android.com", "mtalk.google.com",
              "android.clients.google.com", "clients3.google.com", "time.android.com",
              "device-provisioning.googleapis.com", "play.googleapis.com", "android.googleapis.com"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac"}


def reg_domain(name: str) -> str:
    parts = [p for p in name.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", s.lower())


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SVC = re.compile(r"(_[a-z0-9\-]+)\._(?:tcp|udp)")


def _mdns_parts(names):
    """Return (service names, host-ish labels) from a list of mDNS names."""
    services, hosts = [], []
    for n in names:
        m = _SVC.search(n)
        if m:
            services.append(m.group(1)[1:])
            label = n[:m.start()].rstrip(".")
            if label:
                hosts.append(label)
        elif n.endswith(".local"):
            hosts.append(n[:-6])
    return services, hosts


def build_tokens(rec: dict):
    t = []
    # --- MAC
    t.append("rand_mac" if rec.get("randomized_mac") else "global_mac")
    vendor = rec.get("vendor") or ""
    first = re.split(r"[^A-Za-z0-9]+", vendor.strip())[0] if vendor else ""
    t.append(f"vendor_{_slug(first)}" if first else "vendor_unknown")
    # --- TTL
    if rec.get("ttl_init"):
        t.append(f"ttl_{rec['ttl_init']}")
    # --- DHCP
    prl = rec.get("dhcp_opt55") or []
    if prl:
        t.append("dhcp_seen")
        t.append("opt55_all_" + "-".join(str(x) for x in prl))
        t += [f"opt55_{x}" for x in prl]
    for w in re.split(r"[^a-z0-9]+", (rec.get("dhcp_vendor_class") or "").lower()):
        if w and not w.isdigit() and w != "dhcp":
            t.append(f"vc_{w}")
    # --- hostnames (DHCP + mDNS)
    services_adv, hosts_adv = _mdns_parts(rec.get("mdns_adv", []))
    services_q, _ = _mdns_parts(rec.get("mdns_q", []))
    host_texts = [rec.get("dhcp_hostname") or ""] + hosts_adv
    for h in host_texts:
        low = h.lower()
        words = set(re.split(r"[^a-z0-9]+", low))
        joined = re.sub(r"[^a-z0-9]+", "", low)
        for kw in HOST_KEYWORDS:
            if kw in joined:
                t.append(f"hn_{kw}")
        for w in HOST_EXACT & words:
            t.append(f"hn_{w}")
        if re.match(r"^(sm|gt)-?[a-z]?\d{3,4}", low):
            t.append("hn_samsungmodel")             # e.g. SM-A325F
    if any(_UUID.match(h.lower()) for h in hosts_adv):
        t.append("uuid_host")                      # iOS/macOS private mDNS hostnames
    # --- mDNS
    if rec.get("mdns_pkts"):
        t.append("proto_mdns")
    t += [f"mdns_{s}" for s in services_adv]
    t += [f"mdnsq_{s}" for s in services_q]
    # --- SSDP
    if rec.get("ssdp_pkts"):
        t.append("proto_ssdp")
    for line in rec.get("ssdp", []):
        k, _, v = line.partition(":")
        if k in ("SERVER", "USER-AGENT"):
            for w in re.findall(r"[a-z]{3,}", v.lower())[:12]:
                t.append(f"ssdp_{w}")
        else:
            for m in re.findall(r"(?:device|service):([A-Za-z0-9\-]+)", v):
                t.append(f"ssdpst_{m.lower()}")
    # --- DNS / SNI / HTTP hosts (registrable domains, most frequent first)
    counts = {}
    for src in ("dns_counts", "sni_counts", "http_host_counts"):
        for dom, n in rec.get(src, {}).items():
            rd = reg_domain(dom.split(":")[0])
            counts[rd] = counts.get(rd, 0) + n
    for dom, _ in sorted(counts.items(), key=lambda kv: -kv[1])[:40]:
        t.append(f"dns_{dom}")
    if (set(rec.get("dns_counts", {})) | set(rec.get("sni_counts", {}))) & ANDROID_FQ:
        t.append("fq_android")
    # --- behaviour flags
    if rec.get("quic_pkts"):
        t.append("proto_quic")
    if rec.get("http_pkts"):
        t.append("proto_http")
    return sorted(set(t))


def tokens_text(rec: dict) -> str:
    return " ".join(build_tokens(rec))
