"""
Module 4: Threat Feed Aggregator

Download several free threat feeds, merge them into one list with duplicates
removed, and browse what's on it.

Part 1: collect and merge.
Part 2: check your own indicators and login logs against the feeds.
Part 3: exports for SIEMs and firewalls (Splunk, Sentinel, QRadar, Elastic, Wazuh, STIX 2.1),
each with setup steps and an example query.
Part 4: a summary of what's in the feeds, and a report for a ticket or shift handover.
"""

import hashlib
from datetime import datetime

import streamlit as st

from soc_toolkit import feed_export, feed_report, feeds, logs
from soc_toolkit.config import get_keys, is_public
from soc_toolkit.ioc import defang, is_private_ip, parse_iocs

st.title("📡 Threat Feed Aggregator")
st.write(
    "Download free threat feeds from several sources in one go and merge them into one list: known botnet "
    "servers, SSH attackers, phishing sites, malware downloads and attacker infrastructure. Duplicates are "
    "removed, and each entry shows every feed that lists it."
)

with st.expander("Where do the feeds come from?"):
    st.dataframe([{
        "Feed": f.name, "What it lists": f.lists,
        "Key": "Free abuse.ch key" if f.needs_key else "None",
        "Source": f.url.split("/")[2],
    } for f in feeds.FEEDS.values()], hide_index=True)
    st.caption("Each feed is downloaded straight from its publisher. Results are kept for 15 minutes, so "
               "clicking again doesn't hammer their servers. Please respect each feed's terms of use.")

public = is_public()
abusech_key = st.session_state.get("key_abuse.ch", "") if public else get_keys().get("abuse.ch", "")
if public:
    st.info("**Public version.** The feeds are public lists, and nothing of yours is sent to them. "
            "URLhaus and ThreatFox need a free abuse.ch key: add yours in the IOC Enrichment sidebar.")


@st.cache_data(ttl=900, show_spinner=False)
def download(key: str, fingerprint: str, _abusech_key: str) -> feeds.FeedResult:
    """Cache each download for 15 minutes. The key itself isn't stored (leading underscore)."""
    return feeds.fetch_feed(key, _abusech_key)


names = {k: f.name for k, f in feeds.FEEDS.items()}
chosen = st.multiselect("Feeds to download", list(feeds.FEEDS), default=list(feeds.FEEDS),
                        format_func=lambda k: names[k] + (" (needs abuse.ch key)" if feeds.FEEDS[k].needs_key
                                                          and not abusech_key else ""))

if st.button("Download feeds", type="primary", disabled=not chosen):
    fingerprint = hashlib.sha256(abusech_key.encode()).hexdigest()
    results = []
    bar = st.progress(0, text="Downloading...")
    for i, key in enumerate(chosen):
        bar.progress(i / len(chosen), text=f"Downloading {names[key]}...")
        results.append(download(key, fingerprint, abusech_key))
    bar.empty()
    st.session_state["feed_results"] = results

results = st.session_state.get("feed_results")
if results:
    st.divider()
    st.markdown("#### Feeds")
    st.dataframe([{
        "Feed": names[r.feed],
        "Status": f"⚠️ {r.error}" if r.error else "✅ Downloaded",
        "Entries": len(r.entries),
        "What it lists": feeds.FEEDS[r.feed].lists,
        "Downloaded at": f"{r.fetched:%d %b %H:%M} UTC" if r.fetched else "",
    } for r in results], hide_index=True)

    merged = feeds.merge(results)
    s = feeds.summary(merged)
    if not merged:
        st.warning("No entries were downloaded. Check the errors above.")
        st.stop()

    raw_total = sum(len(r.entries) for r in results)
    m = st.columns(6)
    m[0].metric("Unique indicators", f"{s['total']:,}")
    m[1].metric("IP addresses", f"{s['by_type'].get('ip', 0):,}")
    m[2].metric("Domains", f"{s['by_type'].get('domain', 0):,}")
    m[3].metric("URLs", f"{s['by_type'].get('url', 0):,}")
    m[4].metric("File hashes", f"{sum(s['by_type'].get(t, 0) for t in ('md5', 'sha1', 'sha256')):,}")
    m[5].metric("On 2+ feeds", f"{s['multi_feed']:,}")
    st.caption(f"{raw_total:,} entries downloaded; {raw_total - s['total']:,} were duplicates and have been "
               "merged. An indicator listed by more than one feed is stronger evidence, so those come first.")

    # ------------------------------------------------------ part 4: summary
    st.markdown("#### 📊 What's in today's feeds")
    left, right = st.columns(2)
    with left:
        st.markdown("**Threats**")
        threats = feed_report.threat_counts(merged)
        try:
            import altair as alt
            import pandas as pd

            chart = alt.Chart(pd.DataFrame(threats, columns=["Threat", "Indicators"])).mark_bar(color="#d62728").encode(
                x=alt.X("Indicators:Q", title="Indicators"),
                y=alt.Y("Threat:N", title=None, sort="-x"),
                tooltip=["Threat:N", alt.Tooltip("Indicators:Q", format=",")],
            ).properties(height=40 + 32 * len(threats))
            st.altair_chart(chart)
        except Exception:
            st.dataframe([{"Threat": t, "Indicators": n} for t, n in threats], hide_index=True)
        fresh = feed_report.freshness(merged)
        st.markdown("**How recent**")
        st.dataframe([{"First reported": k, "Indicators": v} for k, v in fresh.items() if v], hide_index=True)
    with right:
        st.markdown("**Most-listed malware families**")
        families = feed_report.top_malware(merged)
        if families:
            st.dataframe([{"Malware": name, "Indicators": n} for name, n in families], hide_index=True)
        else:
            st.caption("No malware families named in these feeds.")
        st.markdown("**Strongest indicators** (listed by the most feeds)")
        agreed = feed_report.most_agreed(merged, 8)
        if agreed:
            st.dataframe([{
                "Indicator (defanged)": i.value if i.type in ("md5", "sha1", "sha256") else defang(i.value),
                "Feeds": len(i.feeds),
                "Listed by": ", ".join(names[f] for f in i.feeds),
            } for i in agreed], hide_index=True)
        else:
            st.caption("No indicator is on more than one feed right now.")

    report_text = feed_report.build_feed_report(results, merged)
    with st.expander("📝 Feed summary for a ticket or shift handover"):
        st.caption("Feeds, totals, threats, top malware and the strongest indicators (defanged), with suggested "
                   "actions. Copy it with the icon at the top right of the box, or download it.")
        st.code(report_text, language=None, wrap_lines=True)
        st.download_button("Download summary (.txt)", report_text, file_name="threat_feed_summary.txt",
                           mime="text/plain")

    # ------------------------------------------------------------- browse
    st.markdown("#### Merged list")
    c1, c2, c3 = st.columns([1, 1, 2])
    TYPES = {"All types": None, "IP addresses": {"ip"}, "Domains": {"domain"}, "URLs": {"url"},
             "File hashes": {"md5", "sha1", "sha256"}}
    kind = c1.selectbox("Type", list(TYPES))
    feed_filter = c2.selectbox("Feed", ["All feeds", "On 2+ feeds"] + [names[r.feed] for r in results if r.entries])
    text = c3.text_input("Contains", placeholder="e.g. 185.220 or paypal")

    def keep(ind):
        if TYPES[kind] and ind.type not in TYPES[kind]:
            return False
        if feed_filter == "On 2+ feeds" and len(ind.feeds) < 2:
            return False
        if feed_filter not in ("All feeds", "On 2+ feeds") and feed_filter not in [names[f] for f in ind.feeds]:
            return False
        return not text or text.strip().lower() in ind.value.lower()

    shown = [i for i in merged if keep(i)]
    LIMIT = 2000
    st.dataframe([{
        "Indicator (defanged)": i.value if i.type in ("md5", "sha1", "sha256") else defang(i.value),
        "Type": i.type,
        "Feeds": ", ".join(names[f] for f in i.feeds),
        "Threat": ", ".join(i.threats),
        "Malware / tags": ", ".join(i.malware + i.tags),
        "First seen": f"{i.first_seen:%d %b %Y %H:%M}" if i.first_seen else "",
    } for i in shown[:LIMIT]], hide_index=True)
    st.caption(f"Showing {min(len(shown), LIMIT):,} of {len(shown):,} matching entries"
               + (" (the first 2,000)." if len(shown) > LIMIT else ".")
               + " Everything is defanged so nothing can be clicked.")

    # ------------------------------------------------- part 2: your own data
    st.divider()
    st.markdown("#### 🔍 Check your own data against the feeds")
    st.write("Find out which of your indicators, or which addresses in a login log, are already on a feed.")
    index = feeds.FeedIndex(merged)
    tab_paste, tab_log, tab_parser = st.tabs(["Paste indicators", "Upload a login log", "Log from Log Parser"])
    with tab_paste:
        pasted = st.text_area("Indicators (IPs, domains, URLs or hashes, one per line; defanged is fine)",
                              height=140, key="feed_check_text",
                              placeholder="185[.]220[.]101[.]55\nhxxp://bad[.]example/login\n8.8.8.8")
        if st.button("Check indicators", key="feed_check_paste"):
            items = parse_iocs(pasted)
            if not [i for i in items if i[1] != "unknown"]:
                st.warning("No IPs, domains, URLs or hashes found in that text.")
            else:
                st.session_state["feed_matches"] = ("indicators", feeds.match_indicators(items, index))
    with tab_log:
        log_file = st.file_uploader("Linux auth.log, or Windows Security events as XML or CSV",
                                    type=["log", "txt", "xml", "csv"], key="feed_check_log")
        st.caption("Every address in the log is checked; internal addresses stay on your machine.")
        if st.button("Check log", key="feed_check_upload", disabled=log_file is None):
            try:
                report = logs.parse_log(log_file.getvalue(), year=datetime.now().year)
            except Exception:
                report = None
            if not report or not report.events:
                st.warning("No login events found in that file. See the Log Parser page for supported formats.")
            else:
                st.session_state["feed_matches"] = ("log", feeds.match_log(report, index))
    with tab_parser:
        parsed = st.session_state.get("log_report")
        if parsed:
            st.write(f"The log you analysed on the Log Parser page: {parsed.log_type}, {len(parsed.events):,} "
                     f"login events from {len({e.ip for e in parsed.events})} addresses.")
            if st.button("Check this log", key="feed_check_parser"):
                st.session_state["feed_matches"] = ("log", feeds.match_log(parsed, index))
        else:
            st.caption("Analyse a log on the Log Parser page first, then come back here to check it.")

    found = st.session_state.get("feed_matches")
    if found:
        source, matches = found
        counts = {k: sum(m.result == k for m in matches) for k in feeds.RESULT_ORDER}
        c = st.columns(5)
        c[0].metric("Checked", len(matches))
        c[1].metric("🔴 On a feed", counts["Listed"])
        c[2].metric("🟠 Same website", counts["Same host"])
        c[3].metric("⚪ Not on a feed", counts["Not listed"])
        c[4].metric("🔵 Internal", counts["Internal"])
        ICON = {"Listed": "🔴 On a feed", "Same host": "🟠 Same website", "Not listed": "⚪ Not on a feed",
                "Internal": "🔵 Internal"}
        rows = []
        for m in matches:
            row = {"Result": ICON[m.result],
                   # Hashes can't be clicked, and internal addresses stay readable for searching your own tools
                   "Indicator (defanged)": m.value if m.type in ("md5", "sha1", "sha256") or
                   (m.type == "ip" and is_private_ip(m.value)) else defang(m.value),
                   "Type": m.type}
            if source == "log":
                row["In your log"] = m.note
            row.update({
                "Feeds": ", ".join(names[f] for f in sorted({f for h in m.hits for f in h.feeds})),
                "Malware / tags": ", ".join(sorted({x for h in m.hits for x in h.malware + h.tags}))[:80],
                "What it means": feeds.explain(m),
            })
            rows.append(row)
        st.dataframe(rows, hide_index=True)
        if counts["Listed"] and source == "log":
            n = counts["Listed"]
            st.success(f"{n} address{'es' if n != 1 else ''} that tried to log in to your server "
                       f"{'are' if n != 1 else 'is'} already known to other defenders. That's strong evidence the "
                       "activity was hostile, and worth blocking.")
        st.caption("A match only covers the feeds downloaded above, at the time they were downloaded. "
                   "\"Not on a feed\" doesn't mean safe: brand-new attackers aren't listed yet.")

    # ------------------------------------------------ part 3: export
    st.divider()
    st.markdown("#### 📤 Export for your SIEM or firewall")
    st.write("Download the merged list in the format your tool understands, with the steps to load it and an "
             "example query that flags events involving anything on the list.")
    formats = feed_export.FORMATS
    e1, e2 = st.columns([2, 3])
    fmt = e1.selectbox("Format", list(formats), format_func=lambda k: formats[k]["label"], key="export_format")
    spec = formats[fmt]
    TYPE_NAMES = {"ip": "IP addresses", "domain": "Domains", "url": "URLs", "md5": "MD5", "sha1": "SHA1",
                  "sha256": "SHA256"}
    if spec["types"]:
        e2.caption(f"This format takes {' and '.join(TYPE_NAMES[t] for t in sorted(spec['types']))} only.")
        types = None
    else:
        present = [t for t in TYPE_NAMES if s["by_type"].get(t)]
        picked = e2.multiselect("Types to include", present, default=present, format_func=lambda t: TYPE_NAMES[t],
                                key=f"export_types_{fmt}")
        types = set(picked)
    strong = st.checkbox("Only entries on 2 or more feeds (fewer false positives, smaller file)", key="export_strong")
    chosen = feed_export.choose(merged, types, 2 if strong else 1)
    if spec["types"]:
        chosen = feed_export.choose(chosen, spec["types"])
    if not chosen:
        st.warning("Nothing to export with these settings.")
    else:
        content = spec["make"](chosen)
        st.download_button(f"Download {spec['file']} ({len(chosen):,} entries)", content, file_name=spec["file"],
                           mime=spec["mime"], type="primary")
        st.caption("The file holds real, working values, not defanged ones, because your SIEM has to match them "
                   "exactly. Load it into your tool rather than opening links from it.")
        with st.expander(f"How to use it: {spec['label']}", expanded=True):
            st.markdown("\n".join(f"{n}. {step}" for n, step in enumerate(spec["steps"], start=1)))
            if spec["query"]:
                st.markdown(f"**{spec['query_label']}**")
                st.code(spec["query"], language=None, wrap_lines=True)
            else:
                import json
                first = [o for o in json.loads(content)["objects"] if o["type"] == "indicator"][:1]
                st.markdown(f"**{spec['query_label']}**")
                st.code(json.dumps(first[0], indent=2) if first else "", language="json")
        with st.expander("Preview the first lines"):
            st.code("\n".join(content.splitlines()[:12]), language=None)
