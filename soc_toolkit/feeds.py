"""
Threat Feed Aggregator, part 1: collecting and merging free threat feeds.

Security groups publish free lists of known-bad IPs, domains, URLs and file
hashes every day. Each list lives somewhere different, in its own format,
updated on its own schedule. Checking them by hand is like reading five
newspapers to find one story.

This file downloads several feeds, reads each one's format, and merges them
into one list: duplicates removed, and every entry remembering which feeds
listed it.
"""

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .sources import _get, _post

USER_AGENT = {"User-Agent": "SOC-Toolkit (portfolio project)"}


@dataclass
class Feed:
    key: str
    name: str
    lists: str              # what kind of threat it lists
    url: str                # where it's downloaded from (shown in the app)
    needs_key: bool = False


FEEDS = {
    "feodo": Feed("feodo", "Feodo Tracker", "Botnet command-and-control servers",
                  "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    "blocklist_de_ssh": Feed("blocklist_de_ssh", "Blocklist.de SSH", "Addresses caught attacking SSH",
                             "https://lists.blocklist.de/lists/ssh.txt"),
    "openphish": Feed("openphish", "OpenPhish", "Live phishing websites",
                      "https://openphish.com/feed.txt"),
    "urlhaus": Feed("urlhaus", "URLhaus", "Websites spreading malware",
                    "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/", needs_key=True),
    "threatfox": Feed("threatfox", "ThreatFox", "Attacker infrastructure and malware (last 24 hours)",
                      "https://threatfox-api.abuse.ch/api/v1/", needs_key=True),
}


@dataclass
class Indicator:
    value: str
    type: str                       # ip, domain, url, md5, sha1, sha256
    feeds: list = field(default_factory=list)
    threats: list = field(default_factory=list)     # e.g. "Botnet C2", "Phishing"
    malware: list = field(default_factory=list)     # malware families, where known
    first_seen: datetime | None = None


@dataclass
class FeedResult:
    feed: str                       # FEEDS key
    entries: list = field(default_factory=list)     # list of Indicator (one feed each)
    error: str = ""
    fetched: datetime | None = None


# ------------------------------------------------------------------ parsing
# Each parser turns one feed's format into Indicators. They take text or JSON
# that has already been downloaded, so the tests can use saved copies.

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _when(value) -> datetime | None:
    """abuse.ch dates look like '2026-11-30 10:15:02 UTC'."""
    if not value:
        return None
    text = str(value).replace(" UTC", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    return None


def parse_ip_list(text: str, feed: str, threat: str) -> list[Indicator]:
    """One IP per line; lines starting with # are comments."""
    out = []
    for line in text.splitlines():
        value = line.split("#", 1)[0].strip()
        if value and _is_ip(value):
            out.append(Indicator(value, "ip", [feed], [threat]))
    return out


def parse_url_list(text: str, feed: str, threat: str) -> list[Indicator]:
    """One URL per line."""
    out = []
    for line in text.splitlines():
        value = line.strip()
        if value.lower().startswith(("http://", "https://")):
            out.append(Indicator(value, "url", [feed], [threat]))
    return out


URLHAUS_THREATS = {"malware_download": "Malware download"}


def parse_urlhaus(data: dict) -> list[Indicator]:
    """URLhaus 'recent URLs' answer: {"urls": [{"url", "url_status", "threat", "date_added", "tags"}]}."""
    out = []
    for item in (data or {}).get("urls") or []:
        url = (item.get("url") or "").strip()
        if not url:
            continue
        threat = URLHAUS_THREATS.get(item.get("threat"), "Malware distribution")
        tags = [t for t in (item.get("tags") or []) if t]
        out.append(Indicator(url, "url", ["urlhaus"], [threat], tags[:3], _when(item.get("date_added"))))
    return out


THREATFOX_TYPES = {"ip:port": "ip", "domain": "domain", "url": "url",
                   "md5_hash": "md5", "sha1_hash": "sha1", "sha256_hash": "sha256"}
THREATFOX_THREATS = {"botnet_cc": "Botnet C2", "payload_delivery": "Malware download",
                     "payload": "Malware file", "cc_skimming": "Card skimming"}


def parse_threatfox(data: dict) -> list[Indicator]:
    """ThreatFox 'get_iocs' answer: {"query_status": "ok", "data": [{"ioc", "ioc_type", ...}]}."""
    out = []
    if (data or {}).get("query_status") != "ok":
        return out
    for item in data.get("data") or []:
        kind = THREATFOX_TYPES.get(item.get("ioc_type"))
        value = (item.get("ioc") or "").strip()
        if not kind or not value:
            continue
        if kind == "ip":
            value = value.rsplit(":", 1)[0].strip("[]")      # "1.2.3.4:443" -> "1.2.3.4"
        threat = THREATFOX_THREATS.get(item.get("threat_type"), "Malicious")
        family = item.get("malware_printable") or ""
        out.append(Indicator(value, kind, ["threatfox"], [threat],
                             [family] if family and family.lower() != "unknown malware" else [],
                             _when(item.get("first_seen"))))
    return out


# ----------------------------------------------------------------- download
def fetch_feed(key: str, abusech_key: str = "") -> FeedResult:
    """Download one feed. Errors are returned, not raised, so one bad feed doesn't stop the rest."""
    feed = FEEDS[key]
    result = FeedResult(key, fetched=datetime.now(timezone.utc).replace(tzinfo=None))
    if feed.needs_key and not abusech_key:
        result.error = "Needs a free abuse.ch key (auth.abuse.ch). Add it to .env or the IOC Enrichment sidebar."
        return result

    if key == "urlhaus":
        r, err = _get(feed.url, headers={**USER_AGENT, "Auth-Key": abusech_key})
    elif key == "threatfox":
        r, err = _post(feed.url, json={"query": "get_iocs", "days": 1},
                       headers={**USER_AGENT, "Auth-Key": abusech_key})
    else:
        r, err = _get(feed.url, headers=USER_AGENT)

    if r is None:
        result.error = f"Couldn't connect: {err[:120]}"
        return result
    if r.status_code in (401, 403):
        result.error = "Access refused: check the abuse.ch key." if feed.needs_key else f"Access refused ({r.status_code})."
        return result
    if r.status_code == 429:
        result.error = "Too many downloads; try again in a few minutes."
        return result
    if r.status_code != 200:
        result.error = f"Download failed (error {r.status_code})."
        return result

    try:
        if key == "feodo":
            result.entries = parse_ip_list(r.text, key, "Botnet C2")
        elif key == "blocklist_de_ssh":
            result.entries = parse_ip_list(r.text, key, "SSH attacker")
        elif key == "openphish":
            result.entries = parse_url_list(r.text, key, "Phishing")
        elif key == "urlhaus":
            result.entries = parse_urlhaus(r.json())
        elif key == "threatfox":
            result.entries = parse_threatfox(r.json())
    except ValueError:
        result.error = "The feed's answer couldn't be read."
    return result


# -------------------------------------------------------------------- merge
def merge(results: list[FeedResult]) -> list[Indicator]:
    """
    One entry per indicator. If two feeds list the same thing, it appears
    once, remembering both feeds, so "listed by 2 feeds" stands out.
    """
    merged: dict[tuple[str, str], Indicator] = {}
    for result in results:
        for ind in result.entries:
            key = (ind.type, ind.value.lower() if ind.type != "url" else ind.value)
            if key not in merged:
                merged[key] = Indicator(ind.value, ind.type, [], [], [], ind.first_seen)
            m = merged[key]
            for name, items in ((m.feeds, ind.feeds), (m.threats, ind.threats), (m.malware, ind.malware)):
                name.extend(x for x in items if x not in name)
            if ind.first_seen and (m.first_seen is None or ind.first_seen < m.first_seen):
                m.first_seen = ind.first_seen
    return sorted(merged.values(), key=lambda i: (-len(i.feeds), i.type, i.value))


def summary(indicators: list[Indicator]) -> dict:
    """Counts by type and by feed, and how many are on more than one feed."""
    by_type, by_feed = {}, {}
    for ind in indicators:
        by_type[ind.type] = by_type.get(ind.type, 0) + 1
        for f in ind.feeds:
            by_feed[f] = by_feed.get(f, 0) + 1
    return {"total": len(indicators), "by_type": by_type, "by_feed": by_feed,
            "multi_feed": sum(len(i.feeds) > 1 for i in indicators)}

