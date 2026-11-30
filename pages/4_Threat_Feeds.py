"""
Module 4: Threat Feed Aggregator

Download several free threat feeds, merge them into one list with duplicates
removed, and browse what's on it.

Part 1: collect and merge.
Part 2: check your own indicators and login logs against the feeds.
Coming next: exports for SIEMs (Splunk, Sentinel, QRadar, Elastic and others), and a summary.
"""

import hashlib
from datetime import datetime

import streamlit as st

from soc_toolkit import feeds, logs
from soc_toolkit.config import get_keys, is_public
from soc_toolkit.ioc import defang, parse_iocs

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
        "Malware / tags": ", ".join(i.malware),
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
                   "Indicator (defanged)": m.value if m.type in ("md5", "sha1", "sha256") else defang(m.value),
                   "Type": m.type}
            if source == "log":
                row["In your log"] = m.note
            row.update({
                "Feeds": ", ".join(names[f] for f in sorted({f for h in m.hits for f in h.feeds})),
                "Malware / tags": ", ".join(sorted({x for h in m.hits for x in h.malware}))[:80],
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
