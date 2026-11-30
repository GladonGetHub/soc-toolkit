# SOC Toolkit

A set of small tools that take repetitive work off a SOC analyst, built as one Streamlit web app that runs on your own machine.

> Work in progress. Modules are added one at a time, and each one is tested before the next is started.

**Try it online:** [gladon-soc-toolkit.streamlit.app](https://gladon-soc-toolkit.streamlit.app). No sign-up or install needed.

![IOC Enrichment results](docs/screenshots/module1/04_results_summary.png)

## Modules

| # | Module | What it does | Status |
|---|---|---|---|
| 1 | IOC Enrichment | Check IPs, domains, URLs and file hashes against 9 threat-intel sources in one go | ✅ Ready |
| 2 | Phishing Email Analyser | Check an email's sender, links and attachments for phishing | ✅ Ready |
| 3 | Log Parser | Find brute-force patterns in Windows and Linux logs | ✅ Ready |
| 4 | Threat Feed Aggregator | Merge free threat feeds and export them for any SIEM | ✅ Ready |
| 5 | Alert Triage Assistant | Enrich a SIEM alert and draft the case note | 🔜 Next |
| 6 | Shift Handover | Open incidents and notes for the next shift | Planned |
| 7 | Mini SOAR | Score an alert and run the response steps | Planned |
| 8 | Detection as Code | Test detection rules before they go live | Planned |

## Module 1: IOC Enrichment

Checking an indicator usually means opening VirusTotal, then AbuseIPDB, then OTX, then copying results into a ticket, one IOC at a time. This module asks up to 9 sources at once and gives one answer.

- Paste a list of indicators, including defanged ones like `194[.]165[.]16[.]11` or `hxxps://bad[.]site`
- It works out the type of each one (IP, domain, URL, MD5, SHA1, SHA256) and only asks the sources that can check that type
- Internal addresses (10.x, 172.16-31.x, 192.168.x) are flagged and never sent to outside services
- Each indicator gets one verdict (Malicious, Suspicious, Clean, Internal or Unknown) and a "flagged by" count such as **3 of 5**
- Results show defanged, so they're safe to paste into tickets, and can be downloaded as CSV
- Results are cached for an hour, and big batches are paced to stay inside the free VirusTotal limit

### Sources

| Source | Checks | Key | What it adds |
|---|---|---|---|
| VirusTotal | IP, domain, URL, hash | Free | Verdicts from ~90 security engines |
| AbuseIPDB | IP | Free | Community abuse reports |
| AlienVault OTX | IP, domain, URL, hash | Free | Threat reports ("pulses") and malware families |
| MalwareBazaar | Hash | Free (abuse.ch) | Known malware samples |
| URLhaus | URL, domain, IP | Free (abuse.ch) | Malware distribution sites |
| ThreatFox | IP, domain, URL, MD5, SHA256 | Free (abuse.ch) | C2 servers and attacker infrastructure |
| GreyNoise | IP | Optional | Mass internet scanners and known business services, to cut false positives |
| Shodan InternetDB | IP | None | Open ports, known CVEs and tags |
| CIRCL hashlookup | Hash | None | Known-good files, to cut false positives |

**Verdict logic:** each source gives a 0-100 score, or no opinion. The highest score wins: 50 or more is Malicious, 15 or more is Suspicious, anything lower is Clean. Two sources (GreyNoise and CIRCL) mainly say when something is *harmless*, which helps an analyst avoid escalating noise.

### Two ways to run it

| | Public website | Your own machine |
|---|---|---|
| Set-up | None, just open the link | Clone and install (below) |
| Sources | The 3 free no-key sources, plus any you unlock with your own keys | Every source you have a key for in `.env` |
| Your keys | Pasted in the sidebar, kept only for your browser session, never saved | Kept in `.env`, which never leaves your machine |
| Limits | 10 indicators per lookup, 50 per session | None (apart from each service's own limits) |

The app picks the mode by itself: if the server has keys in `.env` it runs privately, and if it has none it runs as the public version. The public website has no keys of mine on it, so visitors never share anyone else's quota.

**Privacy:** every indicator you check is sent to the services listed in the sidebar. Don't paste internal, client or incident data into the public version unless you're allowed to share it. Internal IP addresses are never sent anywhere.

### Screenshots

**Every source agrees on a Tor exit node.** AbuseIPDB has 311 reports at 100% confidence, VirusTotal flags it with 14 engines, OTX links it to 50 threat reports and GreyNoise has seen it attacking the internet today.

| | |
|---|---|
| ![VirusTotal and AbuseIPDB](docs/screenshots/module1/05_tor_ip_virustotal_abuseipdb.png) | ![OTX, GreyNoise and Shodan](docs/screenshots/module1/06_tor_ip_otx_greynoise_shodan.png) |

**A malware hash identified by two sources.** VirusTotal and MalwareBazaar both name it as Mirai, Linux botnet malware.

![Mirai hash](docs/screenshots/module1/07_hash_mirai_malwarebazaar.png)

**Internal addresses never leave the network.** 192.168.10.10 is flagged as internal and not sent to any outside service.

![Internal IP](docs/screenshots/module1/08_internal_ip.png)

<details>
<summary>More screenshots: tests, home page and input</summary>

![Tests passing](docs/screenshots/module1/01_tests_passing.png)
![Home page in live mode](docs/screenshots/module1/02_home_live_mode.png)
![Sources and input](docs/screenshots/module1/03_sources_and_input.png)

</details>

## Module 2: Phishing Email Analyser

Upload a suspicious email (`.eml`) or paste its source. The email is only read: links aren't visited, and attachments are never opened, run or saved.

**Sender details:** SPF, DKIM and DMARC results, brand impersonation ("PayPal" in the name but not PayPal's domain), fake addresses in the display name, replies redirected to another domain, fake authentication headers planted by the sender, and the route the email took, including the IP where it entered the internet.

**Links:** every link is pulled out and checked for text that doesn't match where it goes, lookalike domains (`paypa1.com`, `paypal-account-verify.com`), "@" tricks, bare IP addresses, shorteners, disguised characters, forms inside the email and links that download programs. All are shown defanged.

**Attachments:** each file's first bytes are read to find what it *really* is, whatever its name says. Flags programs (including ones renamed to `.pdf`), double extensions like `invoice.pdf.exe`, hidden reversed text in file names, Office macros, HTML attachments, disk images, shortcuts, password-protected archives, archives hiding programs and PDFs with JavaScript. Each file's MD5, SHA1 and SHA256 hashes are shown, ready to check in Module 1.

**Threat intelligence:** one button sends the IP the email came from, the link domains and the attachment hashes through Module 1's sources. A known-bad IP, website or file adds to the risk score with the source's own finding, such as *"AbuseIPDB: 100% abuse confidence"*. Only these indicators are sent, never the email. Internal and documentation addresses and reserved test domains are skipped.

Each red flag adds points to one risk score, using the same scale as Module 1, and comes with a plain-English reason. Two fictional sample emails are included to try it with.

**Case note:** one click gives a plain-text write-up ready to paste into a ticket, with the verdict, recommended actions, every red flag, the defanged indicators, attachment hashes and the threat-intel results. The Message-ID is kept exactly as sent, so it can be used to search other mailboxes for the same email.

### Screenshots

**A fake PayPal email, caught from every angle.** The sender details, the link and the attachment all give it away, and threat intelligence confirms the IP it came from is a known attacker: flagged by 4 of 4 sources, with AbuseIPDB at 100% abuse confidence. The attachment's hash is unknown to every source, so it's marked Unknown rather than Clean.

![Verdict and threat intelligence](docs/screenshots/module2/02_phishing_verdict_threat_intel.png)

**Every red flag comes with a plain-English reason**, grouped by where it was found: the sender details, the links, the attachments and threat intelligence.

![Red flags](docs/screenshots/module2/03_phishing_red_flags.png)

**What you see isn't where it goes.** The link text says paypal.com but really goes to a lookalike domain, and the "PDF" invoice is really a web page with a double extension. Nothing is clicked or opened.

![Links and attachments](docs/screenshots/module2/04_links_and_attachments.png)

**The case note**, ready to paste into a ticket: verdict, recommended actions, red flags and defanged indicators.

![Case note](docs/screenshots/module2/06_case_note.png)

**A genuine email for comparison:** SPF, DKIM and DMARC all pass, the link goes where it says, and the attached PDF really is a PDF.

![Genuine email](docs/screenshots/module2/07_genuine_email.png)

<details>
<summary>More screenshots: tests, authentication and route</summary>

![Tests passing](docs/screenshots/module2/01_tests_passing.png)
![Authentication and route](docs/screenshots/module2/05_authentication_and_route.png)

</details>

## Module 3: Log Parser

Upload a Linux `auth.log`, or Windows Security events from Event Viewer (XML) or a SIEM export (CSV), and find password attacks hidden among thousands of normal entries. Each finding has a severity, a plain-English reason and its MITRE ATT&CK technique.

| Finding | What it looks like | MITRE ATT&CK |
|---|---|---|
| **Success after failures** (Critical) | A login that works after 10+ failures in the hour before | T1078 Valid Accounts |
| **Brute force** | 10+ failures on one account from one address within 10 minutes | T1110.001 Password Guessing |
| **Password spraying** | One address trying 5+ real accounts, 3 or fewer guesses each | T1110.003 Password Spraying |
| **Distributed attack** | 5+ addresses failing on the same account within 30 minutes | T1110 Brute Force |
| **Username guessing** | 5+ attempts on accounts that don't exist (admin, test, oracle) | T1110.001 Password Guessing |
| **Lockouts** (Windows) | 3+ accounts locked out within 30 minutes; a single lockout is a Low note | T1110 Brute Force |

**Linux:** it reads both the classic syslog timestamps and the newer ISO style, and counts "message repeated N times" lines properly. **Windows:** it reads event IDs 4625 (failed), 4624 (successful) and 4740 (locked out), shows how each logon was attempted (RDP, network, at the keyboard), spots accounts that don't exist from the failure code, and skips Windows' own background logons. CSV column names from PowerShell and SIEMs such as Splunk (`EventCode`, `Account_Name`, `Source_Network_Address`) are recognised. It lists every source address and account with its failed and successful logins. A few typos followed by a successful login is normal and isn't flagged. Three fictional sample logs are included: a Linux attack, a normal Linux day and a Windows attack.

**Timeline:** a chart of failed logins, successful logins and lockouts over time, so each attack shows up as a spike. A dashed line marks where a login worked after an attack, and you can pick one address to see only its activity. The bar size adjusts to the log: 1 minute for a short log, up to a day for a long one.

**Threat intelligence:** one button checks the attacking internet addresses with Module 1's sources. A known attacker is added to the findings, with the source's own evidence, such as *"AbuseIPDB: 100% abuse confidence"*. Internal and documentation addresses are never sent out.

**Case note:** a plain-text write-up for the ticket, with the verdict, recommended actions matched to the severity, every finding with its MITRE ATT&CK technique, the addresses involved and the threat-intel results. Internet addresses are defanged; internal ones stay readable.

### Screenshots

**58 failed guesses, then a way in.** The Linux sample log hides five attacks among normal logins. Threat intelligence confirms the address that got in is a known attacker: flagged by 3 of 4 sources, with AbuseIPDB at 100% abuse confidence.

![Verdict and threat intelligence](docs/screenshots/module3/02_verdict_threat_intel.png)

**Every finding has a reason and a MITRE ATT&CK technique**, from the critical successful login down to username guessing.

![Findings](docs/screenshots/module3/03_findings.png)

**The attack at a glance.** Each red spike is an attack: brute force at 09:15, spraying at 10:00, a distributed attack at 11:00 and username guessing at 12:10. The dashed line marks the moment the attacker got in, with the address and account.

![Timeline](docs/screenshots/module3/04_timeline.png)

**One address, minute by minute.** Filtered to the attacker: a steady 9 to 12 guesses a minute (a script, not a person), then a successful login at 09:19.

![Timeline for the attacker](docs/screenshots/module3/05_timeline_attacker.png)

**The same checks on Windows.** Event Viewer's Security events, with RDP brute force, password spraying and 4 account lockouts. The same address attacked both servers.

![Windows attack](docs/screenshots/module3/07_windows_attack.png)

<details>
<summary>More screenshots: tests and case note</summary>

![Tests passing](docs/screenshots/module3/01_tests_passing.png)
![Case note](docs/screenshots/module3/06_case_note.png)

</details>

## Module 4: Threat Feed Aggregator

Download free threat feeds from several publishers in one click and merge them into one list. Duplicates are removed, and every entry shows each feed that lists it; an indicator on two or more feeds is stronger evidence, so those come first.

| Feed | What it lists | Key |
|---|---|---|
| Feodo Tracker (abuse.ch) | Botnet command-and-control servers | None |
| Blocklist.de SSH | Addresses caught attacking SSH | None |
| OpenPhish | Live phishing websites | None |
| URLhaus (abuse.ch) | Websites spreading malware | Free abuse.ch key |
| ThreatFox (abuse.ch) | Attacker infrastructure and malware from the last 24 hours | Free abuse.ch key |

The merged list can be filtered by type, by feed or by text, and everything is shown defanged. Downloads are cached for 15 minutes so the publishers' servers aren't hammered, and a feed that fails doesn't stop the others.

**Check your own data:** paste a list of indicators (defanged is fine), upload a login log, or reuse the log already analysed on the Log Parser page, and see which entries are already on a feed. Each match says which feeds list it and why. For a log, it also shows what the address did on your server, for example *"58 failed and 1 successful logins: listed by Blocklist.de SSH and ThreatFox"*. An IP or domain hosting a listed malware URL counts as a match, a URL on a listed website is flagged as "same website", and internal addresses are never matched against public feeds.

**Export for any SIEM or firewall:** the same merged list, packaged for each tool, with the steps to load it and an example query.

| Tool | Format | Example included |
|---|---|---|
| Splunk | CSV lookup | SPL search: logins from addresses on the feed |
| Microsoft Sentinel | CSV watchlist | KQL: Windows logons (4624/4625) from addresses on the feed |
| IBM QRadar | Reference set (IPs, one per line) | AQL search using `REFERENCESETCONTAINS` |
| Elastic Security | NDJSON with `threat.indicator.*` fields | Indicator match rule setup and a KQL query |
| Wazuh | CDB list | A rule alerting on SSH failures from listed addresses (MITRE T1110) |
| Firewalls | IP blocklist (one per line) | Linux `ipset` and `iptables` commands |
| Threat-intel platforms | STIX 2.1 bundle | Imports into MISP, OpenCTI or Sentinel's Threat Intelligence |

Exports can be limited to certain indicator types, or to entries on two or more feeds for fewer false positives. Exported values are real, not defanged, because the SIEM must match them exactly.

**Summary:** what's in today's feeds at a glance: a chart of threats, how recently entries were first reported, the most-listed malware families (named by ThreatFox, so labels like `github` or `VSCode` aren't mistaken for malware), and the strongest indicators, those listed by the most feeds. A plain-text summary with suggested actions is ready to paste into a ticket or shift handover.

### Screenshots

**Tested.** All 112 unit tests pass, including 22 for this module, before the app starts.

![Tests passing](docs/screenshots/module4/01_tests_passing.png)

**Five feeds, one list.** Feodo Tracker, Blocklist.de, OpenPhish, URLhaus and ThreatFox downloaded live in one click: about 6,900 entries merged into one de-duplicated list.

![Feeds downloaded](docs/screenshots/module4/02_feeds_downloaded.png)

**Today's threat landscape at a glance.** Thousands of addresses attacking SSH, IoT botnets such as Mirai and Mozi, and info-stealers spread through fake-update tricks like ClearFake. The strongest indicators are those several independent feeds agree on.

![What's in today's feeds](docs/screenshots/module4/03_todays_feeds.png)

**The merged list.** Every entry with its type, the feeds that list it, the threat and malware family, and when it was first seen. Everything is defanged so nothing can be clicked by accident.

![Merged list](docs/screenshots/module4/04_merged_list.png)

**Is it on a feed?** Paste any indicators, defanged or not, or check a whole login log. Here one address is listed by two feeds as an SSH attacker and Mirai botnet server, while Google's 8.8.8.8 isn't on any.

![Check your own data](docs/screenshots/module4/05_check_your_data.png)

**Ready for your SIEM.** The same list exported for Microsoft Sentinel as a watchlist, with the steps to load it and a KQL query that flags logons from listed addresses. Ticking "2+ feeds" cuts thousands of entries down to the few that independent sources agree on.

![Export for Sentinel](docs/screenshots/module4/06_export_sentinel.png)

**Shift handover summary.** Feeds, totals, threats, top malware and the strongest indicators, with suggested actions, in plain text ready to paste into a ticket.

![Feed summary](docs/screenshots/module4/07_feed_summary.png)

## Getting started

You need Python 3.10 or newer.

**Linux / macOS**

```bash
git clone https://github.com/GladonGetHub/soc-toolkit.git
cd soc-toolkit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

**Windows**

```bash
git clone https://github.com/GladonGetHub/soc-toolkit.git
cd soc-toolkit
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

Built and tested on Ubuntu with Python 3.14.

The app opens in your browser at http://localhost:8501.

**API keys (optional):** without keys the app runs as the public version, with the free no-key sources. To switch on every source, copy `.env.example` to `.env` and add your free keys from [VirusTotal](https://www.virustotal.com), [AbuseIPDB](https://www.abuseipdb.com), [AlienVault OTX](https://otx.alienvault.com) and [abuse.ch](https://auth.abuse.ch). Any combination works; the app uses whichever keys are set. The `.env` file is ignored by git, so keys never reach GitHub.

**Tests:**

```bash
pytest
```

## Project structure

```
soc-toolkit/
├── app.py                   the menu (sidebar)
├── home.py                  home page
├── pages/
│   ├── 1_IOC_Enrichment.py  module 1 screen
│   ├── 2_Phishing_Analyser.py  module 2 screen
│   ├── 3_Log_Parser.py      module 3 screen
│   └── 4_Threat_Feeds.py    module 4 screen
├── soc_toolkit/
│   ├── ioc.py               detect, refang and defang indicators
│   ├── sources.py           one class per threat-intel source
│   ├── enrich.py            combines source scores into a verdict
│   ├── phishing.py          email headers: who really sent it
│   ├── links.py             email links: where they really go
│   ├── attachments.py       email attachments: what the files really are
│   ├── email_analyser.py    combines headers, links and attachments into one risk score
│   ├── email_intel.py       checks the email's IP, domains and hashes with module 1
│   ├── case_note.py         writes the ticket-ready case note
│   ├── logs.py              reads login logs and detects password attacks
│   ├── log_intel.py         threat intel and the case note for login logs
│   ├── feeds.py             downloads, merges and matches against free threat feeds
│   ├── feed_export.py       exports the merged feeds for SIEMs, firewalls and STIX 2.1
│   ├── feed_report.py       summarises the feeds and writes the handover report
│   ├── lookup.py            shared lookups: caching, limits and pacing
│   ├── display.py           shows email text safely (nothing clickable)
│   └── config.py            loads API keys, picks private or public mode
├── samples/                 fictional emails and logs to try modules 2 and 3 with
├── tests/                   112 unit tests (no API keys needed)
├── docs/                    how it works, and screenshots
├── .streamlit/config.toml   5 MB upload limit
├── .env.example             template for your API keys
└── requirements.txt
```

## Author

Gladon, SOC Analyst · MSc Cyber Security · [LinkedIn](https://www.linkedin.com/in/ugonmagladon)
