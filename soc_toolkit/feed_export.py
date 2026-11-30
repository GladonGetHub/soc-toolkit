"""
Threat Feed Aggregator, part 3: exporting the merged list for a SIEM or firewall.

The merged list is the same whatever tool uses it; only the packaging
changes, like posting the same letter in different-sized envelopes. Each
function here writes the list in one tool's preferred format.

Exported values are REAL, not defanged: a SIEM has to match 185.220.101.55
exactly, and 185[.]220[.]101[.]55 would never match anything.
"""

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from .feeds import FEEDS, Indicator

HASHES = ("md5", "sha1", "sha256")


def choose(indicators: list[Indicator], types: set[str] | None = None, min_feeds: int = 1) -> list[Indicator]:
    """The entries to export: some types only, or only those on several feeds."""
    return [i for i in indicators
            if (not types or i.type in types) and len(i.feeds) >= min_feeds]


def _feed_names(ind: Indicator) -> str:
    return "; ".join(FEEDS[f].name for f in ind.feeds)


def _row(ind: Indicator) -> dict:
    return {
        "indicator": ind.value,
        "type": ind.type,
        "feeds": _feed_names(ind),
        "feed_count": len(ind.feeds),
        "threat": "; ".join(ind.threats),
        "malware": "; ".join(ind.malware),
        "tags": "; ".join(ind.tags),
        "first_seen": ind.first_seen.strftime("%Y-%m-%d %H:%M:%S") if ind.first_seen else "",
    }


# ----------------------------------------------------------- the formats
def to_csv(indicators: list[Indicator]) -> str:
    """A CSV lookup for Splunk, or a watchlist for Microsoft Sentinel."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(_row(Indicator("x", "ip")).keys()), lineterminator="\n")
    writer.writeheader()
    for ind in indicators:
        writer.writerow(_row(ind))
    return buf.getvalue()


def to_text(indicators: list[Indicator]) -> str:
    """One value per line: QRadar reference sets, firewall blocklists, most other tools."""
    return "\n".join(i.value for i in indicators) + ("\n" if indicators else "")


def _wazuh_key(value: str) -> str:
    # Wazuh CDB keys that contain ":" (URLs, IPv6) must be in quotes
    return f'"{value}"' if ":" in value else value


def to_wazuh(indicators: list[Indicator]) -> str:
    """A Wazuh CDB list: key:value, one per line."""
    lines = []
    for ind in indicators:
        label = (ind.threats[0] if ind.threats else "malicious").replace(":", " ").replace('"', "")
        lines.append(f"{_wazuh_key(ind.value)}:{label}")
    return "\n".join(lines) + ("\n" if lines else "")


ECS_TYPES = {"ip": None, "domain": "domain-name", "url": "url", "md5": "file", "sha1": "file", "sha256": "file"}


def to_elastic(indicators: list[Indicator], now: datetime | None = None) -> str:
    """
    Newline-delimited JSON using Elastic's threat indicator fields
    (threat.indicator.*), ready for the Bulk API or a file upload.
    """
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = []
    for ind in indicators:
        indicator = {
            "type": ("ipv6-addr" if ":" in ind.value else "ipv4-addr") if ind.type == "ip" else ECS_TYPES[ind.type],
            "provider": _feed_names(ind),
            "description": "; ".join(ind.threats),
            "marking": {"tlp": "CLEAR"},
        }
        if ind.first_seen:
            indicator["first_seen"] = ind.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ")
        if ind.type == "ip":
            indicator["ip"] = ind.value
        elif ind.type == "domain":
            indicator["url"] = {"domain": ind.value}
        elif ind.type == "url":
            indicator["url"] = {"full": ind.value}
        else:
            indicator["file"] = {"hash": {ind.type: ind.value}}
        doc = {"@timestamp": stamp,
               "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]},
               "threat": {"indicator": indicator, "feed": {"name": "SOC Toolkit merged feed"}}}
        if ind.malware or ind.tags:
            doc["tags"] = ind.malware + ind.tags
        lines.append(json.dumps(doc))
    return "\n".join(lines) + ("\n" if lines else "")


STIX_HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
NAMESPACE = uuid.UUID("6f1f8a3e-5c7b-4c1e-9a7f-2a9b0d3c4e51")   # makes ids repeatable


def _stix_pattern(ind: Indicator) -> str:
    value = ind.value.replace("\\", "\\\\").replace("'", "\\'")
    if ind.type == "ip":
        return f"[{'ipv6-addr' if ':' in ind.value else 'ipv4-addr'}:value = '{value}']"
    if ind.type == "domain":
        return f"[domain-name:value = '{value}']"
    if ind.type == "url":
        return f"[url:value = '{value}']"
    return f"[file:hashes.'{STIX_HASH_NAMES[ind.type]}' = '{value}']"


def to_stix(indicators: list[Indicator], now: datetime | None = None) -> str:
    """
    A STIX 2.1 bundle: the industry standard for sharing threat intelligence,
    read by MISP, OpenCTI, Microsoft Sentinel and most threat-intel platforms.
    """
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity_id = f"identity--{uuid.uuid5(NAMESPACE, 'SOC Toolkit')}"
    objects = [{"type": "identity", "spec_version": "2.1", "id": identity_id, "created": stamp,
                "modified": stamp, "name": "SOC Toolkit", "identity_class": "system"}]
    for ind in indicators:
        valid_from = ind.first_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z") if ind.first_seen else stamp
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(NAMESPACE, ind.type + ':' + ind.value)}",
            "created_by_ref": identity_id,
            "created": stamp,
            "modified": stamp,
            "name": f"{ind.type}: {ind.value}"[:250],
            "description": f"{'; '.join(ind.threats)}. Listed by {_feed_names(ind)}."
                           + (f" Malware: {', '.join(ind.malware)}." if ind.malware else ""),
            "indicator_types": ["malicious-activity"],
            "pattern": _stix_pattern(ind),
            "pattern_type": "stix",
            "valid_from": valid_from,
            "labels": [FEEDS[f].name for f in ind.feeds],
        })
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    return json.dumps(bundle, indent=2)


# ----------------------------------------------------- what each tool needs
FORMATS = {
    "splunk": {
        "label": "Splunk lookup (CSV)", "file": "threat_feed.csv", "mime": "text/csv",
        "make": to_csv, "types": None,
        "steps": [
            "In Splunk, go to Settings, then Lookups, then Lookup table files, and click New Lookup Table File.",
            "Upload threat_feed.csv and name it threat_feed.csv.",
            "Go to Lookup definitions, click New, name it threat_feed and pick threat_feed.csv.",
            "Run the search below. Change src_ip to the field name your data uses for the source address "
            "(often src or src_ip).",
        ],
        "query_label": "Splunk SPL: logins from addresses on the feed",
        "query": ('index=* sourcetype IN ("linux_secure", "WinEventLog:Security") src_ip=*\n'
                  '| lookup threat_feed indicator AS src_ip OUTPUT feeds threat malware\n'
                  '| where isnotnull(feeds)\n'
                  '| stats count AS attempts, values(user) AS accounts, latest(_time) AS last_seen\n'
                  '    BY src_ip, feeds, threat\n'
                  '| convert ctime(last_seen)\n'
                  '| sort - attempts'),
    },
    "sentinel": {
        "label": "Microsoft Sentinel watchlist (CSV)", "file": "threat_feed_watchlist.csv", "mime": "text/csv",
        "make": to_csv, "types": None,
        "steps": [
            "In Microsoft Sentinel, open Watchlist and click New.",
            "Name it ThreatFeed and alias ThreatFeed, then upload threat_feed_watchlist.csv.",
            "Choose indicator as the SearchKey column, then create it.",
            "Run the KQL below in Logs. Watchlists are best kept under a few thousand rows; tick "
            "'only entries on 2+ feeds' or pick IP addresses only to keep it small.",
        ],
        "query_label": "Sentinel KQL: Windows logons (failed and successful) from addresses on the feed",
        "query": ("let feed = _GetWatchlist('ThreatFeed')\n"
                  "    | project Indicator = tostring(SearchKey), feeds, threat;\n"
                  "SecurityEvent\n"
                  "| where TimeGenerated > ago(7d) and EventID in (4624, 4625)\n"
                  "| join kind=inner feed on $left.IpAddress == $right.Indicator\n"
                  "| summarize Attempts = count(), Accounts = make_set(TargetUserName),\n"
                  "    LastSeen = max(TimeGenerated) by IpAddress, feeds, threat\n"
                  "| sort by Attempts desc"),
    },
    "qradar": {
        "label": "IBM QRadar reference set (text, IPs)", "file": "threat_feed_ips.txt", "mime": "text/plain",
        "make": to_text, "types": {"ip"},
        "steps": [
            "In QRadar, go to Admin, then Reference Set Management, and click Add.",
            "Name it Threat Feed IPs with type IP, then save.",
            "Select it, click Import and choose threat_feed_ips.txt.",
            "Use it in a rule test such as 'when the source IP is contained in Threat Feed IPs', or the AQL below.",
        ],
        "query_label": "QRadar AQL: events from addresses on the feed",
        "query": ("SELECT sourceip, username, QIDNAME(qid) AS event, COUNT(*) AS events\n"
                  "FROM events\n"
                  "WHERE REFERENCESETCONTAINS('Threat Feed IPs', sourceip)\n"
                  "GROUP BY sourceip, username, qid\n"
                  "ORDER BY events DESC\n"
                  "LAST 24 HOURS"),
    },
    "elastic": {
        "label": "Elastic Security indicators (NDJSON)", "file": "threat_feed.ndjson", "mime": "application/x-ndjson",
        "make": to_elastic, "types": None,
        "steps": [
            "Each line is one indicator using Elastic's threat.indicator fields.",
            "Load it into an index such as logs-ti_soctoolkit-default, using Kibana's file upload or the Bulk API.",
            "In Security, create an Indicator match rule: source events with source.ip, and indicator index "
            "logs-ti_soctoolkit-default mapping source.ip to threat.indicator.ip.",
            "Or query it directly with the KQL below.",
        ],
        "query_label": "Kibana KQL: find the indicators once loaded",
        "query": 'threat.indicator.type : "ipv4-addr" and threat.indicator.provider : *Blocklist.de*',
    },
    "wazuh": {
        "label": "Wazuh CDB list", "file": "threat-feed", "mime": "text/plain",
        "make": to_wazuh, "types": {"ip", "domain"},
        "steps": [
            "Copy the file to /var/ossec/etc/lists/threat-feed on the Wazuh manager.",
            "Add <list>etc/lists/threat-feed</list> to the <ruleset> section of ossec.conf.",
            "Add the rule below to /var/ossec/etc/rules/local_rules.xml, then restart the manager.",
        ],
        "query_label": "Wazuh rule: alert on SSH login failures from addresses on the feed",
        "query": ('<group name="threat_feed,">\n'
                  '  <rule id="100200" level="10">\n'
                  '    <if_sid>5710,5716</if_sid>\n'
                  '    <list field="srcip" lookup="address_match_key">etc/lists/threat-feed</list>\n'
                  '    <description>SSH attempt from an address on the threat feed: $(srcip)</description>\n'
                  '    <mitre><id>T1110</id></mitre>\n'
                  '  </rule>\n'
                  '</group>'),
    },
    "firewall": {
        "label": "Firewall blocklist (text, IPs)", "file": "blocklist_ips.txt", "mime": "text/plain",
        "make": to_text, "types": {"ip"},
        "steps": [
            "Most firewalls can block a list of IPs from a text file or a web address: pfSense and OPNsense "
            "(URL table aliases), FortiGate (external threat feeds), and Linux ipset.",
            "On Linux, load it into an ipset and drop traffic from it, as below.",
            "Feeds change daily, so refresh the list regularly rather than blocking once.",
        ],
        "query_label": "Linux: block every address on the list",
        "query": ("sudo ipset create threat-feed hash:ip -exist\n"
                  "while read ip; do sudo ipset add threat-feed \"$ip\" -exist; done < blocklist_ips.txt\n"
                  "sudo iptables -I INPUT -m set --match-set threat-feed src -j DROP"),
    },
    "stix": {
        "label": "STIX 2.1 bundle (JSON)", "file": "threat_feed_stix.json", "mime": "application/json",
        "make": to_stix, "types": None,
        "steps": [
            "STIX 2.1 is the standard way to share threat intelligence between tools.",
            "Import the bundle into a threat-intel platform such as MISP or OpenCTI, or upload it to "
            "Microsoft Sentinel's Threat Intelligence page.",
            "Each indicator carries its pattern, its feeds, its threat and its first-seen date.",
        ],
        "query_label": "A single indicator inside the bundle looks like this",
        "query": None,
    },
}


def export(fmt: str, indicators: list[Indicator]) -> str:
    """The file contents for one format, only including the types that format takes."""
    spec = FORMATS[fmt]
    chosen = choose(indicators, spec["types"]) if spec["types"] else indicators
    return spec["make"](chosen)

