"""Rule-based fingerprint layer (explainable). Each rule adds evidence for a category."""

# (rule text, category, weight 0..1, ANY-of tokens, ALL-of tokens)
RULES = [
    ("Hostname looks like a phone/tablet", "smartphone", 0.85,
     {"hn_iphone", "hn_ipad", "hn_galaxy", "hn_pixel", "hn_oneplus", "hn_xiaomi", "hn_redmi",
      "hn_huawei", "hn_oppo", "hn_vivo", "hn_realme"}, None),
    ("Samsung phone/tablet model hostname (SM-xxxx)", "smartphone", 0.85, {"hn_samsungmodel"}, None),
    ("Android connectivity/services domains", "smartphone", 0.5, {"fq_android"}, None),
    ("Hostname contains 'android'", "smartphone", 0.5, {"hn_android"}, None),
    ("DHCP vendor class is Android", "smartphone", 0.5, {"vc_android"}, None),
    ("Randomized MAC + TTL 64 (modern phone behaviour)", "smartphone", 0.2, None, {"rand_mac", "ttl_64"}),
    ("Hostname looks like a Mac", "laptop", 0.85, {"hn_macbook", "hn_imac"}, None),
    ("Hostname looks like a PC/laptop", "laptop", 0.75,
     {"hn_desktop", "hn_laptop", "hn_thinkpad", "hn_windows"}, None),
    ("DHCP vendor class MSFT 5.0 (Windows)", "laptop", 0.7, {"vc_msft"}, None),
    ("TTL 128 (Windows default)", "laptop", 0.35, {"ttl_128"}, None),
    ("Windows-style DHCP option list (249 + 252)", "laptop", 0.45, None, {"opt55_249", "opt55_252"}),
    ("Advertises _workstation._tcp (Linux/avahi)", "laptop", 0.35, {"mdns_workstation"}, None),
    ("Hostname looks like a TV/streamer", "smart_tv", 0.85,
     {"hn_tv", "hn_chromecast", "hn_firetv", "hn_appletv", "hn_androidtv", "hn_smarttv",
      "hn_samsungtv", "hn_lgtv", "hn_bravia", "hn_roku", "hn_tizen", "hn_webos", "hn_shield"}, None),
    ("Advertises Google Cast (_googlecast._tcp)", "smart_tv", 0.5, {"mdns_googlecast"}, None),
    ("SSDP advertises a MediaRenderer", "smart_tv", 0.5, {"ssdpst_mediarenderer"}, None),
    ("SSDP server string mentions a TV platform", "smart_tv", 0.45,
     {"ssdp_samsung", "ssdp_webos", "ssdp_tizen", "ssdp_roku"}, None),
    ("Streaming-service DNS/SNI", "smart_tv", 0.2,
     {"dns_netflix.com", "dns_nflxvideo.net", "dns_nflxso.net", "dns_hulu.com", "dns_disneyplus.com"}, None),
    ("Vendor is a known IoT chip maker", "iot", 0.8, {"vendor_espressif", "vendor_tuya"}, None),
    ("Vendor is Raspberry Pi / maker board", "iot", 0.5, {"vendor_raspberry"}, None),
    ("Vendor is Amazon (Echo/Fire devices)", "iot", 0.3, {"vendor_amazon"}, None),
    ("Hostname looks like an IoT device", "iot", 0.75,
     {"hn_esp", "hn_tasmota", "hn_shelly", "hn_sonoff", "hn_plug", "hn_bulb", "hn_cam", "hn_echo",
      "hn_alexa", "hn_nest", "hn_ring", "hn_wiz", "hn_raspberrypi", "hn_printer"}, None),
    ("Advertises HomeKit accessory (_hap._tcp)", "iot", 0.7, {"mdns_hap"}, None),
    ("Advertises a printer service", "iot", 0.6, {"mdns_ipp", "mdns_printer", "mdns_pdl-datastream"}, None),
    ("IoT cloud DNS (Tuya etc.)", "iot", 0.7,
     {"dns_tuyaus.com", "dns_tuyaeu.com", "dns_tuya.com", "dns_iotcplatform.com"}, None),
    ("TTL 255 (typical of small embedded stacks)", "iot", 0.2, {"ttl_255"}, None),
]


def _fires(tokens: set, any_of, all_of) -> bool:
    if any_of and not (tokens & any_of):
        return False
    if all_of and not all_of <= tokens:
        return False
    return bool(any_of or all_of)


def evaluate(tokens) -> tuple[dict, dict]:
    """Return (scores per category via noisy-OR, reasons per category)."""
    tokens = set(tokens)
    miss, reasons = {}, {}
    fired = []
    for text, cat, w, any_of, all_of in RULES:
        if _fires(tokens, any_of, all_of):
            fired.append((text, cat, w))
    # combined rules (randomized MAC = modern phone behaviour)
    if "rand_mac" in tokens and tokens & {"dns_apple.com", "dns_icloud.com", "dns_mzstatic.com"}:
        fired.append(("Randomized MAC + Apple/iCloud traffic", "smartphone", 0.45))
    if "rand_mac" in tokens and "uuid_host" in tokens:
        fired.append(("Private UUID mDNS hostname (iOS-style) + randomized MAC", "smartphone", 0.4))
    if "rand_mac" in tokens and tokens & {"dns_samsungapps.com", "dns_samsungdm.com", "dns_samsungotn.net",
                                          "dns_samsung.com", "dns_samsungcloudsolution.com"}:
        fired.append(("Randomized MAC + Samsung services", "smartphone", 0.4))
    if {"rand_mac", "ttl_64"} <= tokens and tokens & {"dns_gstatic.com", "dns_googleapis.com"}:
        fired.append(("Randomized MAC + Google services + TTL 64", "smartphone", 0.25))
    for text, cat, w in fired:
        miss[cat] = miss.get(cat, 1.0) * (1.0 - w)
        reasons.setdefault(cat, []).append(f"{text} (+{w:.2f})")
    return {c: round(1.0 - m, 4) for c, m in miss.items()}, reasons
