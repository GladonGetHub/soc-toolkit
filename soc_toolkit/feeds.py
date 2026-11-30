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
from urllib.parse import urlsplit

from .ioc import detect_type, is_private_ip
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
    malware: list = field(default_factory=list)     # malware family names (from ThreatFox)
    first_seen: datetime | None = None
    tags: list = field(default_factory=list)        # free-form labels (URLhaus): file type, host, lure...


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
        # URLhaus tags mix family names with other labels ("elf", "github", "VSCode"),
        # so they're kept as tags, not as malware families
        tags = [t for t in (item.get("tags") or []) if t]
        out.append(Indicator(url, "url", ["urlhaus"], [threat], [], _when(item.get("date_added")), tags[:5]))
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
            for name, items in ((m.feeds, ind.feeds), (m.threats, ind.threats), (m.malware, ind.malware),
                                (m.tags, ind.tags)):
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



# ------------------------------------------------------- part 2: matching
# Checking your own data against the merged list. Think of the merged list as
# a wanted-poster wall: part 2 walks your own visitors past it and points out
# anyone whose face is up there, and which stations put them up.

@dataclass
class Match:
    value: str
    type: str
    result: str                     # "Listed", "Same host", "Not listed", "Internal"
    hits: list = field(default_factory=list)       # the Indicators that matched
    note: str = ""                  # what the indicator did in your own data, if known


class FeedIndex:
    """The merged list arranged for fast look-ups: by exact value, and by website host for URLs."""

    def __init__(self, indicators: list[Indicator]):
        self.exact: dict[str, Indicator] = {}
        self.by_host: dict[str, list[Indicator]] = {}
        for ind in indicators:
            self.exact[ind.value if ind.type == "url" else ind.value.lower()] = ind
            if ind.type == "url":
                host = _host(ind.value)
                if host:
                    self.by_host.setdefault(host, []).append(ind)

    def lookup(self, value: str, kind: str) -> tuple[str, list[Indicator]]:
        """Return (result, matching entries) for one of your indicators."""
        if kind == "ip" and is_private_ip(value):
            return "Internal", []
        key = value if kind == "url" else value.lower()
        hits = [self.exact[key]] if key in self.exact else []
        if kind in ("ip", "domain"):
            # A listed URL on this address or website, e.g. http://1.2.3.4/bins/mirai
            hits += self.by_host.get(value.lower(), [])
            return ("Listed", hits) if hits else ("Not listed", [])
        if kind == "url":
            if hits:
                return "Listed", hits
            host = _host(value)
            related = [i for i in self.by_host.get(host, []) if i.value != value]
            if host in self.exact:
                related.insert(0, self.exact[host])
            return ("Same host", related) if related else ("Not listed", [])
        return ("Listed", hits) if hits else ("Not listed", [])


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def match_indicators(items: list[tuple[str, str]], index: FeedIndex) -> list[Match]:
    """Check a pasted list of (value, type) pairs against the feeds."""
    out = []
    for value, kind in items:
        if kind == "unknown":
            continue
        result, hits = index.lookup(value, kind)
        out.append(Match(value, kind, result, hits))
    return sorted(out, key=lambda m: RESULT_ORDER[m.result])


def match_log(report, index: FeedIndex) -> list[Match]:
    """
    Check every address in a login log (Module 3) against the feeds, and
    say what each one did in YOUR log next to what the feeds saw elsewhere.
    """
    from .logs import ip_summary
    out = []
    for row in ip_summary(report):
        ip = row["ip"]
        if detect_type(ip) != "ip":
            continue
        result, hits = index.lookup(ip, "ip")
        did = (f"{row['fails']} failed and {row['successes']} successful login"
               f"{'s' if row['fails'] + row['successes'] != 1 else ''} on {len(row['users'])} account"
               f"{'s' if len(row['users']) != 1 else ''}")
        out.append(Match(ip, "ip", result, hits, did))
    return sorted(out, key=lambda m: (RESULT_ORDER[m.result], -int(m.note.split()[0]) if m.note else 0))


RESULT_ORDER = {"Listed": 0, "Same host": 1, "Not listed": 2, "Internal": 3}


def explain(m: Match) -> str:
    """One plain-English line per match, for the table and the summary."""
    if m.result == "Internal":
        return "Internal address: public feeds don't list these."
    if m.result == "Not listed":
        return "Not on any feed. That doesn't prove it's safe; new attackers aren't listed yet."
    feeds = sorted({f for h in m.hits for f in h.feeds})
    threats = sorted({t for h in m.hits for t in h.threats})
    names = ", ".join(FEEDS[f].name for f in feeds)
    what = " and ".join(threats) if len(threats) <= 2 else ", ".join(threats[:-1]) + " and " + threats[-1]
    if m.result == "Same host":
        return f"The URL itself isn't listed, but its website is: {names} list{'s' if len(feeds) == 1 else ''} it for {what}."
    via_url = [h for h in m.hits if h.type == "url"] and m.type in ("ip", "domain")
    extra = " (a malware URL is hosted there)" if via_url and not [h for h in m.hits if h.type == m.type] else ""
    return f"Listed by {names} for {what}{extra}."
