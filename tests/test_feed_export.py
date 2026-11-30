"""Tests for part 3: each export must be valid in its own format and hold real (not defanged) values."""

import csv
import io
import json
from datetime import datetime, timezone

from soc_toolkit.feed_export import FORMATS, choose, export, to_csv, to_elastic, to_stix, to_text, to_wazuh
from soc_toolkit.feeds import Indicator

NOW = datetime(2026, 11, 30, 16, 0, tzinfo=timezone.utc)
SEEN = datetime(2026, 11, 30, 6, 29)
ITEMS = [
    Indicator("103.153.68.126", "ip", ["blocklist_de_ssh", "threatfox"], ["SSH attacker", "Botnet C2"], ["Mirai"], SEEN),
    Indicator("bad-c2.example", "domain", ["threatfox"], ["Botnet C2"]),
    Indicator("http://198.51.100.7:8080/bins/mozi.m", "url", ["urlhaus"], ["Malware download"], [], SEEN, ["Mozi"]),
    Indicator("a" * 64, "sha256", ["threatfox"], ["Malware file"], ["AgentTesla"]),
    Indicator("2001:db8::66", "ip", ["blocklist_de_ssh"], ["SSH attacker"]),
]


def test_csv_lookup_has_real_values_and_all_columns():
    rows = list(csv.DictReader(io.StringIO(to_csv(ITEMS))))
    assert rows[0]["indicator"] == "103.153.68.126"            # real, not 103[.]153...
    assert rows[0]["feeds"] == "Blocklist.de SSH; ThreatFox" and rows[0]["feed_count"] == "2"
    assert rows[0]["first_seen"] == "2026-11-30 06:29:00"
    assert len(rows) == 5


def test_plain_text_and_type_filtering():
    assert to_text(choose(ITEMS, {"ip"})) == "103.153.68.126\n2001:db8::66\n"
    assert export("qradar", ITEMS) == export("firewall", ITEMS) == "103.153.68.126\n2001:db8::66\n"
    assert choose(ITEMS, None, min_feeds=2) == [ITEMS[0]]


def test_wazuh_quotes_keys_with_colons():
    lines = to_wazuh(ITEMS).splitlines()
    assert lines[0] == "103.153.68.126:SSH attacker"
    assert lines[4] == '"2001:db8::66":SSH attacker'
    assert export("wazuh", ITEMS).count("\n") == 3            # IPs and domains only


def test_elastic_ndjson_uses_threat_indicator_fields():
    docs = [json.loads(line) for line in to_elastic(ITEMS, NOW).splitlines()]
    assert docs[0]["threat"]["indicator"]["type"] == "ipv4-addr" and docs[0]["threat"]["indicator"]["ip"] == "103.153.68.126"
    assert docs[1]["threat"]["indicator"]["url"]["domain"] == "bad-c2.example"
    assert docs[2]["threat"]["indicator"]["url"]["full"].startswith("http://198.51.100.7")
    assert docs[3]["threat"]["indicator"]["file"]["hash"]["sha256"] == "a" * 64
    assert docs[4]["threat"]["indicator"]["type"] == "ipv6-addr"
    assert docs[0]["event"]["kind"] == "enrichment" and docs[0]["tags"] == ["Mirai"]


def test_stix_bundle_is_valid_and_repeatable():
    bundle = json.loads(to_stix(ITEMS, NOW))
    assert bundle["type"] == "bundle" and bundle["objects"][0]["type"] == "identity"
    ind = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert [o["pattern"] for o in ind] == [
        "[ipv4-addr:value = '103.153.68.126']", "[domain-name:value = 'bad-c2.example']",
        "[url:value = 'http://198.51.100.7:8080/bins/mozi.m']", f"[file:hashes.'SHA-256' = '{'a' * 64}']",
        "[ipv6-addr:value = '2001:db8::66']"]
    assert all(o["spec_version"] == "2.1" and o["pattern_type"] == "stix" for o in ind)
    assert ind[0]["valid_from"] == "2026-11-30T06:29:00.000Z"
    assert ind[0]["id"] == json.loads(to_stix(ITEMS, NOW))["objects"][1]["id"]     # same indicator, same id


def test_stix_escapes_quotes_in_urls():
    tricky = Indicator("http://x.example/it's", "url", ["openphish"], ["Phishing"])
    assert json.loads(to_stix([tricky], NOW))["objects"][1]["pattern"] == "[url:value = 'http://x.example/it\\'s']"


def test_every_format_has_instructions():
    for spec in FORMATS.values():
        assert spec["steps"] and spec["file"] and spec["label"]
