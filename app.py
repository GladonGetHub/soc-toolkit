"""
SOC Toolkit: the menu.

Run with:  streamlit run app.py

This file only sets up the sidebar. Each page is its own file, and a new
module is added by adding one line to the list below.
"""

import streamlit as st

st.set_page_config(page_icon="🛡️", layout="wide")

pages = [
    st.Page("home.py", title="Home", icon="🛡️", default=True),
    st.Page("pages/1_IOC_Enrichment.py", title="IOC Enrichment", icon="🔎", url_path="IOC_Enrichment"),
    st.Page("pages/2_Phishing_Analyser.py", title="Phishing Email Analyser", icon="🎣", url_path="Phishing_Analyser"),
    st.Page("pages/3_Log_Parser.py", title="Log Parser", icon="📜", url_path="Log_Parser"),
    st.Page("pages/4_Threat_Feeds.py", title="Threat Feeds", icon="📡", url_path="Threat_Feeds"),
]
st.navigation(pages).run()
