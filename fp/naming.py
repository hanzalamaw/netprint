"""Human-friendly device names that improve as evidence arrives."""
import re

from . import config as C

ECO = {"Apple": ("apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com"),
       "Samsung": ("samsung.com", "samsungapps.com", "samsungdm.com", "samsungotn.net",
                   "samsungcloudsolution.com", "samsungqbe.com", "samsungelectronics.com"),
       "Android": ("android.com", "connectivitycheck.gstatic.com", "googleapis.com", "gvt1.com",
                   "gstatic.com", "google.com", "youtube.com"),
       "Windows": ("microsoft.com", "windows.com", "live.com", "office.com", "msftconnecttest.com")}
HOST_BRANDS = (("Samsung", ("galaxy", "sm-", "samsung")), ("Apple", ("iphone", "ipad", "macbook", "imac", "apple")),
               ("Google", ("pixel", "chromecast", "nest")), ("Xiaomi", ("xiaomi", "redmi")),
               ("Huawei", ("huawei",)), ("OnePlus", ("oneplus",)), ("Amazon", ("echo", "alexa", "firetv")))
KIND = {"smartphone": "phone", "laptop": "laptop", "smart_tv": "TV", "iot": "IoT device",
        C.INFRA: "gateway"}
_HEX = re.compile(r"[0-9a-f]{12,}")


def good_host(h: str) -> bool:
    h = (h or "").strip()
    low = h.lower()
    return bool(h) and len(h) <= 26 and "arpa" not in low and low.count(".") <= 1 \
        and not _HEX.search(low.replace("-", "").replace(":", "")) \
        and not re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-", low) and not re.fullmatch(r"[\d.:]+", low)


def host_label(rec):
    if good_host(rec.get("dhcp_hostname")):
        return rec["dhcp_hostname"].strip()
    for n in rec.get("mdns_adv", []):
        lab = n.split("._")[0].replace(".local", "")
        if "_" not in lab[:1] and good_host(lab):
            return lab
    return ""


def brand_of(rec) -> str:
    hosts = " ".join([rec.get("dhcp_hostname", "")] + rec.get("mdns_adv", [])).lower()
    for brand, keys in HOST_BRANDS:
        if any(k in hosts for k in keys):
            return brand
    v = (rec.get("vendor") or "").split(",")[0].split(" ")[0]
    if v and v.lower() not in ("intel", "espressif", "raspberry"):
        return v
    doms = " ".join(list(rec.get("dns_counts", {})) + list(rec.get("sni_counts", {}))).lower()
    for brand in ("Apple", "Samsung", "Windows", "Android"):    # Android last: Google domains are everywhere
        if any(k in doms for k in ECO[brand]):
            return brand
    return ""


def identify(rec, category, best_guess, conf):
    """Return (display name, kind) where kind = category or a 'likely' guess."""
    kind = category if category in KIND else (best_guess if best_guess and conf >= 0.25 else "")
    suffix = rec["ips"][0].split(".")[-1] if rec.get("ips") else rec["mac"][-5:]
    host = host_label(rec)
    if host:
        return host, kind
    brand = brand_of(rec)
    if kind and kind != C.INFRA:
        name = f"{brand} {KIND[kind]}" if brand else KIND[kind].capitalize()
    elif kind == C.INFRA:
        name = "Gateway"
    else:
        name = f"{brand} device" if brand else "Identifying…"
    return f"{name} ·.{suffix}", kind
