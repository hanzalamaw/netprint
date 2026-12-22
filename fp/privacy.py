"""Privacy exposure scorecard - a HEURISTIC about what is observable, not proof of leakage."""
from __future__ import annotations

TRACKERS = ("doubleclick.net", "googlesyndication.com", "google-analytics.com",
            "googletagmanager.com", "facebook.net", "scorecardresearch.com", "adsrvr.org",
            "app-measurement.com", "appsflyer.com", "adjust.com", "branch.io", "mixpanel.com",
            "amplitude.com", "taboola.com", "outbrain.com", "criteo.com", "ads.yahoo.com")


def _is_tracker(domain: str) -> bool:
    return any(domain == t or domain.endswith("." + t) for t in TRACKERS)


def score(rec: dict) -> dict:
    enc = rec.get("tls_pkts", 0) + rec.get("quic_pkts", 0) + rec.get("dot_pkts", 0)
    unenc = rec.get("http_pkts", 0) + rec.get("cleartext_other_pkts", 0)
    total = enc + unenc
    ratio = unenc / total if total else 0.0

    domains = {}
    for src in ("dns_counts", "sni_counts", "http_host_counts"):
        for d, n in rec.get(src, {}).items():
            d = d.split(":")[0]
            domains[d] = domains.get(d, 0) + n
    trackers = sorted(d for d in domains if _is_tracker(d))
    sensitive = rec.get("cleartext_protocols", [])

    pts = (40 * ratio                                   # share of unencrypted traffic
           + (10 if rec.get("dns_pkts", 0) > 0 else 0)  # plain DNS reveals visited names
           + 20 * min(len(domains) / 50, 1)             # breadth of contacted domains
           + 20 * min(len(trackers) / 5, 1)             # known ad/analytics domains
           + (10 if sensitive else 0))                  # telnet/ftp/pop3/imap/smtp in clear
    pts = round(min(pts, 100), 1)
    band = "Low" if pts < 30 else "Medium" if pts < 60 else "High"
    return {"privacy_score": pts, "privacy_band": band, "encrypted_pkts": enc,
            "unencrypted_pkts": unenc, "unencrypted_ratio": round(ratio, 3),
            "unique_domains": len(domains), "tracker_domains": trackers,
            "cleartext_protocols": sensitive,
            "top_domains": sorted(domains.items(), key=lambda kv: -kv[1])[:15]}
