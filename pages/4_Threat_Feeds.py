"""
Module 4: Threat Feed Aggregator

Download several free threat feeds, merge them into one list with duplicates
removed, and browse what's on it.

Part 1: collect and merge.
Coming next: search and match against your own data, exports for SIEMs
(Splunk, Sentinel, QRadar, Elastic and others), and a summary.
"""

import hashlib

import streamlit as st

from soc_toolkit import feeds
from soc_toolkit.config import get_keys, is_public
from soc_toolkit.ioc import defang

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
