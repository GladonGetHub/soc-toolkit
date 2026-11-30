# How Module 1 works

A plain-English tour of the code, in the order the data flows through it.

## The big picture

Think of the module as a mail room:

1. **Sorting** (`ioc.py`): letters arrive in a messy pile. We clean them up and sort them by type.
2. **Asking around** (`sources.py`): for each letter, we ask the experts who know about that type.
3. **Deciding** (`enrich.py`, `verdict`): we combine their answers into one word.
4. **Showing** (`pages/1_IOC_Enrichment.py`): we lay the results out on screen and let you export them.

```
pasted text ─► parse_iocs() ─► sources ─► verdict() ─► table + CSV
                 (ioc.py)     (sources.py)  (enrich.py)
```

## 1. `soc_toolkit/ioc.py`: cleaning and sorting

**`refang()`** undoes defanging. Analysts write `194[.]165[.]16[.]11` so nobody clicks it by accident; the APIs need the real value back.

**`detect_type()`** decides what each indicator is, in this order:
- Does Python's `ipaddress` library accept it? Then it's an **IP**.
- Does it start with `http://` or `https://`? Then it's a **URL**.
- Is it only hex characters (0-9, a-f) of length 32, 40 or 64? Then it's an **MD5, SHA1 or SHA256** hash.
- Does it look like `name.tld`? Then it's a **domain**.

The order matters. A hash is also "just letters and numbers", so we check the strict patterns first.

**`is_private_ip()`** spots internal addresses. We never send those to outside services, because that would leak information about your network and the services know nothing about them anyway. We list the ranges ourselves because Python's built-in check also treats documentation ranges like `203.0.113.0/24` as private, and those often appear in attack examples.

**`parse_iocs()`** splits the pasted text on new lines, commas, spaces or semicolons, refangs each piece, detects its type and removes duplicates.

## 2. `soc_toolkit/sources.py`: asking the experts

Each source is a small class with the same shape: a `name`, a `supports` set (which IOC types it can check) and a `lookup()` method that returns a `Result` with a 0-100 score. Because they all look alike, adding a source means writing one class and listing it in `config.py`. Nothing else changes. That's how this module grew from 2 sources to 9 without changing how the page asks them.

Think of the sources as three kinds of witness:

**"I know it's bad"** (give high scores)
- **VirusTotal:** runs the indicator past ~90 security engines. We read how many said malicious and scale it to 0-100; even a handful agreeing is a strong signal, so 15 of 90 engines gives 50.
- **AbuseIPDB:** community reports of abusive IPs. It already gives a 0-100 confidence score, so we use it as it is.
- **MalwareBazaar, URLhaus, ThreatFox** (abuse.ch, one key): curated lists of known malware samples, malware download sites and attacker servers. Being listed at all is strong evidence, so they score high. ThreatFox stores IPs as `ip:port`, so we check the IP part matches exactly; otherwise `1.2.3.4` would wrongly match `1.2.3.45`.

**"People have written about it"**
- **AlienVault OTX:** counts threat reports ("pulses") that mention the indicator. Popular safe things such as Google DNS appear in lots of reports too (malware uses them), so it takes 10+ reports to score Malicious, and OTX's own "whitelisted" flag sets the score to 0. **No reports at all means "no opinion", not "clean"**: brand-new malware and phishing sites have no reports either, so silence proves nothing.

**"It's probably fine"** (cut false positives)
- **GreyNoise:** tells you if an IP is a mass internet scanner hitting everyone, or a known business service like Google. That's background noise, not a targeted attack.
- **CIRCL hashlookup:** tells you if a file hash belongs to a known-good file, such as a genuine Windows DLL.
- **Shodan InternetDB:** lists open ports and known CVEs on an IP. That describes *exposure*, not guilt, so it only affects the verdict if Shodan tags the IP as `c2`, `malware` or `compromised`.

A score of `None` means "no data" or "no opinion", and it doesn't pull the verdict either way.

**Error handling:** if a service is down, rate-limited (429) or rejects the key (401/403), the result says so in plain English and the other sources carry on.

**Demo** returns sample answers for the IPs from the TWP Splunk project. The tests use it, because it needs no internet.

## 3. `verdict()`: one word per indicator

The highest score from any source wins:

The page also shows **"Flagged by: 3 of 5"**: how many sources scored it Malicious, out of those that had an opinion. One source shouting is worth checking; five agreeing is near-certain.

| Score | Verdict |
|---|---|
| 50 or more | 🔴 Malicious |
| 15 to 49 | 🟠 Suspicious |
| under 15 | 🟢 Clean |
| no data | ⚪ Unknown |
| internal IP | 🔵 Internal |

Why the highest and not the average? If one trusted source says "this is a known C2 server", an average with two "no data" answers would hide it. In a SOC you'd rather check a false alarm than miss a real one.

## 4. `config.py`: keeping keys secret, and picking the mode

API keys are like passwords. They live in a `.env` file that `.gitignore` keeps off GitHub. `load_dotenv()` reads that file when the app starts.

The same code runs in two places, and `is_public()` tells them apart with one question: *does this server have any keys?*

- **Yes: private mode.** It's your own machine. Every source with a key is switched on and there are no limits.
- **No: public mode.** It's the public website. Everyone gets the free no-key sources, and each visitor can paste their own keys into the sidebar.

Think of it like a library computer. Anyone can sit down and use the free catalogue, but to get into a paid database you log in with your own card, and you're logged out when you leave. Nobody uses the librarian's card.

Visitor keys live in `st.session_state`, which belongs to one browser tab and disappears when it closes. They're never written to disk.

The public version also has limits, 10 indicators per lookup and 50 per session, so one visitor can't use up the free services for everyone else.

## 5. `pages/1_IOC_Enrichment.py`: the screen

Streamlit turns a Python script into a web page. Every time you click something, the script runs again from the top. Two tricks handle that:

- **`@st.cache_data(ttl=3600)`** remembers each lookup for an hour, so clicking around doesn't burn your API quota. On the public site the cache is shared by all visitors, so the cache key includes a one-way fingerprint (SHA-256) of the visitor's keys. A visitor without a VirusTotal key can never be handed a result that someone else's VirusTotal key paid for. The keys themselves are passed as `_keys`; the leading underscore tells Streamlit not to store them.
- **`st.session_state`** keeps the results on screen between reruns.

The free VirusTotal key allows 4 lookups a minute, so batches bigger than 4 wait 60 seconds after every 4 lookups.

## 6. `tests/`: proving it works

`pytest` runs 112 checks (25 for Module 1, 38 for Module 2, 27 for Module 3, 22 for Module 4): refanging, type detection, internal ranges, de-duplication, verdict thresholds, how we read each source's response, and which sources switch on in private and public mode (including that visitor keys are ignored on a private machine). The source tests use fake responses in the same format as the real APIs, so they run without keys or internet.

## Questions an interviewer might ask

**Why not send internal IPs to VirusTotal?**
It leaks your network layout to a third party, and the services know nothing about private addresses anyway.

**Why does the highest score win instead of the average?**
Missing a real threat costs far more than checking a false alarm.

**How do you handle API rate limits?**
Results are cached for an hour, and large batches are paced to 4 lookups a minute.

**Why include sources that mostly say "it's fine"?**
False positives waste analyst time. GreyNoise and CIRCL help you close noise quickly, so time goes to real threats.

**What if two sources disagree?**
The highest score wins, and the "flagged by" count shows how strong the agreement is. The analyst then opens the details to judge.

**How do you stop people abusing the public version?**
There are no keys of mine on the server, so there's nothing of mine to steal or use up. Visitors bring their own keys, and there are limits per lookup and per session.

**What would you add next?**
Bulk import from a CSV, and saving results to a case.

---

# How Module 2 works (part 1: headers)

## The big picture

Think of an email as a letter in an envelope.

- The **From** line is what the sender wrote on the front. Anyone can write "PayPal" there, just as anyone can write "From: the King" on an envelope.
- The **Received** headers are the **postmarks**. Every mail server the email passes through stamps it, so they show the real route.
- **SPF, DKIM and DMARC** are the **security checks** the receiving mail server did on arrival, and it writes the results in the **Authentication-Results** header.

`soc_toolkit/phishing.py` reads all of this and lists what an analyst would look for by hand. It only reads the email: links aren't visited and attachments aren't opened.

## The three checks, in plain English

| Check | The question it answers | Envelope version |
|---|---|---|
| **SPF** | Is the sending server allowed to send for this domain? | Was it posted from one of the company's own post offices? |
| **DKIM** | Is the email signed, and unchanged since it was sent? | Is the wax seal intact? |
| **DMARC** | Does SPF or DKIM back up the From address the reader actually sees? | Does the seal match the name on the front, and what does the company say to do if it doesn't? |

SPF and DKIM can both pass for an attacker's *own* domain. DMARC is the one that ties them to the From address, which is why a DMARC fail scores highest.

## Why only the top Authentication-Results header counts

Headers are added from the **top down**. The receiving server adds its results above everything that arrived with the email. A phisher can put `dmarc=pass` in their own headers before sending, but it will always sit **below** the real one. So we trust only the top header, and if a lower one claims a pass that the real one doesn't, we flag it as a **fake authentication header**.

## Red flags and their points

Same scale as Module 1: **50+ Likely phishing**, **15+ Suspicious**, below that **No red flags found**. Points add up, up to a maximum of 100.

| Red flag | Points | Why it matters |
|---|---|---|
| DMARC failed | 40 | The From address isn't backed by SPF or DKIM |
| Pretends to be a brand | 35 | "PayPal" in the name, but the domain isn't PayPal's |
| Fake address in the display name | 30 | `"service@paypal.com" <alert@evil.example>`: many apps only show the name |
| SPF failed | 30 | The server isn't allowed to send for that domain |
| DKIM failed | 25 | The signature is broken: forged or changed |
| Replies go to a different domain | 25 | Classic in invoice fraud and CEO fraud: you reply to the attacker |
| Fake authentication header | 20 | Someone planted a fake "pass" |
| SPF soft fail | 15 | The domain says this server probably shouldn't send its mail |
| SPF or DKIM missing | 10 | No proof either way |
| Return-Path on a different domain | 10 | Normal for newsletters, so low on its own |

**Brand check:** the brand must be the *exact* company name in the domain. `paypal.co.uk` passes, while `paypal-account-verify.com` and `gmail.com` don't. A lookalike domain containing the brand name is one of the most common tricks, so "contains paypal" isn't good enough.

**Where it entered the internet:** the route is read from the bottom (the sender's end) up, and the first public IP is where the email entered the internet. Internal addresses such as `10.x` are skipped. That's the IP to check in Module 1.

## What headers can't tell you

A genuine, fully authenticated email can still be dangerous if the sender's real account was hacked. That's why part 2 checks the **links**, and part 3 will check the **attachments**.

## Questions an interviewer might ask

**SPF passed, so it's genuine, right?**
Not necessarily. SPF checks the hidden Return-Path domain, not the From address the reader sees. An attacker can pass SPF for their own domain. DMARC is the check that links it to the visible From.

**How can a phisher fake headers?**
They can write any header they like *before* sending, including a fake Authentication-Results. They can't control what the receiving server adds on top, which is why we trust only the top one.

**Why might a genuine email fail DMARC?**
Forwarding and mailing lists can break SPF and DKIM. That's why the tool shows the reasons, not just a score, so the analyst can judge.

---

# How Module 2 works (part 2: links)

## The big picture

Almost every phishing email wants a click. The trick is that what you **see** isn't always where a link **goes**. In HTML, a link has two parts:

```html
<a href="https://paypal-account-verify.example/login">https://www.paypal.com/myaccount</a>
       └── where it really goes ──────────────────┘ └── what you see ─────────────┘
```

Think of a shop sign that says "Bank" over the door of a different building. Your mail app shows you the sign. You'd only see the real address by hovering over the link, and on a phone you can't hover at all.

`soc_toolkit/links.py` reads the email's HTML the way a browser would, collects every link's real address and visible text, and checks each one. **No link is ever visited.**

## The checks

| Red flag | Points | Example | Why it matters |
|---|---|---|---|
| Text doesn't match where it goes | 40 | shows `paypal.com`, goes to `evil.example` | The most common phishing trick |
| "@" trick | 35 | `https://paypal.com@evil.example` | Browsers ignore everything before the @ |
| Lookalike domain | 30 | `paypa1.com`, `paypal-account-verify.com` | Made to read like a brand at a glance |
| Form inside the email | 30 | a password box in the email itself | Real companies never collect details this way |
| Link downloads a program | 25 | `invoice.pdf.exe` | Runs code when opened |
| Bare IP address | 25 | `http://203.0.113.50/login` | Genuine companies use names, not numbers |
| Disguised characters | 25 | `xn--80ak6aa92e.com` (reads as "apple.com" in Cyrillic letters) | Letters from other alphabets that look like ours |
| Shortened link | 15 | `bit.ly/3abc` | Hides the real destination |
| Not encrypted | 5 | `http://` | Not proof on its own |

Each **kind** of problem counts once per email. Ten shortened links still score 15, not 150, but the explanation says "10 links like this".

**Lookalike check.** Swapped characters are put back first (`0` becomes `o`, `1` becomes `l`, `rn` becomes `m`), so `paypa1` reads as `paypal` and `rnicrosoft` as `microsoft`. Short brand names only match as a whole word, so `ups` doesn't match `groupsales` and `apple` doesn't match `pineapple`. Real company domains such as `googleapis.com` or `amazonaws.com` are recognised as genuine.

**Newsletter trackers.** Mailing services like Mailchimp send every link through their own click counter first, so the text says the company's site but the link goes via `list-manage.com`. That's normal marketing email, so it isn't counted as a mismatch.

## Showing email text safely

The page is built with Markdown, which turns any email address or web address into a clickable link. Text from a suspicious email must never become clickable, so `display.py` defangs addresses (`service@paypal[.]com`) and links (`hxxps://...`) and stops any formatting characters. That last part matters because an attacker could put `[Click me](https://evil.example)` in their display name, hoping it shows up as a real link in the analyst's own tool.

## Questions an interviewer might ask

**How would you check a link without clicking it?**
Read the real address from the HTML, compare it with the visible text, and look the domain up in threat intelligence. Never open it on your own machine. If you must see the page, use a sandbox such as urlscan.io or an isolated VM.

**Why is a mismatched link worse than a shortened one?**
A shortener hides the destination, but plenty of genuine companies use them. A link whose text names one site but goes to another is deliberately misleading, so it scores higher.

**What did you do about false positives?**
Real company domains are recognised, newsletter trackers aren't counted as mismatches, short brand names only match whole words, and every red flag shows its reason so the analyst can judge.

---

# How Module 2 works (part 3: attachments)

## The big picture

A file's name is just the label on a parcel. Anyone can write "invoice.pdf" on a box with a program inside. What a file **really** is shows in its first few bytes, its **magic number**, like the shape of what's in the box:

| First bytes | What it really is |
|---|---|
| `%PDF` | PDF document |
| `MZ` | Windows program |
| `PK` | ZIP file (also Word, Excel and PowerPoint files, which are ZIPs inside) |
| `D0 CF 11 E0` | Old-style Office file (.doc, .xls) |
| `L 00 00 00` | Windows shortcut (.lnk) |
| `CD001` (at byte 32769) | Disk image (.iso) |

`soc_toolkit/attachments.py` reads each attachment's bytes **in memory** to find its real type, checks the name, and works out its hashes. Nothing is opened, run, unpacked or saved to disk. For ZIP files it reads only the list of names inside, the way you'd read a parcel's packing slip without opening the box.

## The checks

| Red flag | Points | Example | Why it matters |
|---|---|---|---|
| Attachment is a program | 50 | `update.exe`, `invoice.js` | Runs code the moment it's opened |
| Attachment is a shortcut | 45 | `Invoice.lnk` | A shortcut can run any command |
| Archive hides a program | 45 | `files.zip` containing `invoice.pdf.exe` | Gets the program past filters that only check the outer file |
| Double file extension | 40 | `invoice.pdf.exe` | Windows hides the last part, so you see "invoice.pdf" |
| Reversed text in the name | 40 | `invoice[hidden character]fdp.exe`, shown as `invoiceexe.pdf` | An invisible character makes "exe.pdf" display backwards |
| Office file with macros | 40 | `.docm`, or a `.docx` containing `vbaProject.bin` | The classic "Enable content" trap |
| File type disguised | 35 | `invoice.pdf` whose bytes start with `MZ` | The name lies about what the file is |
| Disk image attached | 35 | `.iso`, `.img` | Files inside often escape scanning |
| HTML file attached | 30 | `Invoice_8841.pdf.html` | Shows a fake login page from your own computer, with no link to block |
| Password-protected archive | 30 | locked `.zip`, password in the email | Email security can't look inside |
| PDF with active content | 25 | PDF containing `/JavaScript` or `/Launch` | Ordinary invoices don't need code |

As with links, each kind of problem counts once per email.

## Hashes: a file's fingerprint

A hash is worked out from every byte of a file. Change one byte and the hash changes completely, so the same hash means the same file. Malware databases such as VirusTotal and MalwareBazaar store the hashes of known malware, so you can ask "have you seen this file before?" **without anyone opening it**. That's why the page shows MD5, SHA1 and SHA256 for each attachment. SHA256 is the one to use; MD5 and SHA1 are shown because older tools still ask for them.

## Questions an interviewer might ask

**How do you know what a file really is without opening it?**
Read its first bytes, its magic number. A Windows program always starts with `MZ`, whatever it's called.

**Why are HTML attachments dangerous? They're just web pages.**
Opening one shows a page stored on your own computer. It can look exactly like a Microsoft login page, and because there's no link in the email, link filters have nothing to catch. This is often called HTML smuggling.

**Why do attackers zip files with a password?**
Email scanners can't open a locked archive, so the malware gets through. The password is usually written in the email, which is itself a warning sign.

**A user has already opened the attachment. What do you do?**
Isolate the machine from the network, check the hash in threat intelligence, look in the EDR or SIEM for what ran afterwards, reset the user's passwords if it was a fake login page, and search for the same email in other mailboxes.

---

# How Module 2 works (part 4: threat intelligence)

## The big picture

Parts 1 to 3 judge an email by **how it's built**, like a detective examining a letter for forged stamps and a fake signature. Part 4 is the detective **asking around**: has anyone seen this sender before? This website? This file?

That's what Module 1 already does, so Module 2 reuses it rather than repeating it. `soc_toolkit/email_intel.py` gathers the indicators from the email and hands them to the same 9 sources. The shared lookup code (caching, public limits, VirusTotal pacing) lives in `soc_toolkit/lookup.py`, which both pages use.

## What gets checked, and what doesn't

| Checked | Not checked |
|---|---|
| The IP where the email entered the internet | Internal addresses (10.x, 192.168.x and so on), which would leak your network layout |
| The domain of every link | Documentation IPs such as 198.51.100.x, which only appear in examples |
| The SHA256 of every attachment | Reserved test names such as `.example`, which can't exist on the internet |
| | The email itself, its text or its attachments' contents |

Only the indicators leave the machine, and only when the analyst clicks the button.

## How results change the score

| Threat intel verdict | Points | Example red flag |
|---|---|---|
| Malicious | 50 | **Sent from a known-bad IP:** AbuseIPDB, 100% abuse confidence |
| Suspicious | 20 | **Link goes to a suspicious website** |

A **known genuine file** in CIRCL's database is shown as a good sign. If nothing is known bad, the page says so, but adds that **new phishing sites often aren't listed yet**. A clean lookup isn't proof of safety; it only means nobody has reported it so far.

## Questions an interviewer might ask

**Why not just look everything up automatically?**
Every lookup tells a third party what you're investigating, and free API quotas are small. A deliberate button keeps the analyst in control of what leaves the network.

**The domain is clean in VirusTotal but the email still looks like phishing. What do you trust?**
The evidence in the email. Attackers register fresh domains for each campaign, so threat intel often lags by hours or days. A brand-new lookalike domain with no reputation is itself suspicious.

**Why do you skip internal IPs?**
Sending them out reveals how your network is laid out, and outside services know nothing about private addresses anyway.

---

# How Module 2 works (the case note)

## Why it exists

Finding phishing is half the job. The other half is writing it up so the next person (the team lead, the next shift, the incident responder) can act without redoing the analysis. `soc_toolkit/case_note.py` builds that write-up as **plain text**, so it pastes cleanly into any ticketing system.

## What's in it

| Section | What it contains |
|---|---|
| Verdict | The verdict and risk score |
| Recommended action | What to do next, matched to the verdict |
| Email | Subject, sender, Reply-To, Return-Path, recipient, date, Message-ID, SPF/DKIM/DMARC and the sending IP |
| Red flags | Every red flag with its points, area and reason, highest first |
| Indicators | Sending IP, domains, full URLs and each attachment's name, real type, SHA256 and MD5 |
| Threat intelligence | Each lookup's verdict and top finding, if the check was run |
| Analyst notes | A blank space for your own notes |

## The two rules

1. **Nothing is clickable.** Ticketing systems often turn web and email addresses into links, and someone might click one by accident. Every link, address and domain is defanged, so `paypal-account-verify.com` becomes `paypal-account-verify[.]com`.
2. **Except what you need to search with.** The Message-ID and subject are kept exactly as sent, because you'll paste them into a mailbox search (for example in Microsoft 365 Content Search) to find and remove every copy of the email. Hashes don't need defanging; they can't be clicked.

## The recommended actions

For **Likely phishing**, the steps follow a standard phishing response:
1. Don't click or open anything.
2. **Block** the sender's domain and IP at the email gateway, and the link domains at the web proxy.
3. **Search and remove** the same email from every mailbox.
4. **Check who clicked**, in proxy and endpoint logs.
5. If anyone typed a password: **reset it, end their sessions and check for new mailbox rules**. Attackers often add a rule that hides replies from the real user.

## Questions an interviewer might ask

**You've confirmed a phishing email. What do you do?**
Contain first: block the sender and links, and pull the email from every mailbox. Then scope: who received it, who clicked, who entered details. Then remediate: reset passwords, end sessions, check mailbox rules and MFA changes. Finally, write it up, which is what the case note is for.

**Why defang indicators in a ticket?**
So nobody clicks them by accident, including tools that preview links automatically.

**Why keep the Message-ID as it is?**
It's the most reliable way to find every copy of the same email across mailboxes. Changing it would break the search.

---

# How Module 3 works (part 1: Linux login logs)

## The big picture

Every login attempt on a Linux server leaves a line in `/var/log/auth.log`, like a signature in a building's visitor book:

```
Nov 16 09:14:02 web01 sshd[4517]: Failed password for admin from 185.220.101.55 port 54963 ssh2
Nov 16 09:19:56 web01 sshd[5038]: Accepted password for admin from 185.220.101.55 port 56782 ssh2
```

One failed login is a typo. Fifty-eight in six minutes from the same address is a machine guessing, and the `Accepted` line at the end means the guess worked. Real logs have thousands of lines, mostly normal (cron jobs, sessions opening and closing). `soc_toolkit/logs.py` reads the book and points at the suspicious pages.

It works in two steps:
1. **Parse:** pick out the SSH login lines and turn each one into an event: time, account, address, failed or successful.
2. **Detect:** look for the patterns an analyst hunts for by hand.

## The five patterns

| Pattern | Everyday version | Rule |
|---|---|---|
| **Brute force** | Trying every key on a keyring in one door | One address, one account, 10+ failures in 10 minutes |
| **Password spraying** | Trying one key in every door on the street, so no single door raises an alarm | One address, 5+ real accounts, 3 or fewer tries each, within 30 minutes |
| **Distributed attack** | A gang taking turns at the same door | 5+ addresses failing on one account within 30 minutes |
| **Username guessing** | Asking for people who don't work there | 5+ attempts on accounts the server doesn't have |
| **Success after failures** | The door finally opens | A login that works within an hour of 10+ failures from the same address, or on the same account |

The last one is **Critical**, because it means the attacker probably got in. It's mapped to **T1078 Valid Accounts**: from then on, the attacker is using a real account.

## How "within 10 minutes" is counted

The parser uses a **sliding window**. Picture a 10-minute-wide frame sliding along the timeline: at each event, the frame's right edge moves to that event, and any events older than 10 minutes drop out of the left edge. The biggest number of events ever inside the frame is the busiest burst. Counting this way means a slow trickle of failures spread over a day doesn't look like an attack, but a burst does.

For spraying and distributed attacks, the frame counts **different** accounts or addresses rather than attempts, with a running tally of what's inside the frame. That keeps it fast: 20,000 failed logins take well under a second.

## Avoiding false alarms

- **Typos aren't attacks.** Bob failing twice and then logging in isn't flagged, because it's under every threshold.
- **Spraying needs real accounts.** Guesses at accounts that don't exist get their own "username guessing" finding instead of also counting as spraying.
- **No double counting.** sshd writes "Invalid user oracle" and then "Failed password for invalid user oracle" for the same attempt; only the second is counted.
- **"message repeated 3 times"** lines, where syslog collapses identical lines, count as 3 attempts, not 1.

## Things about logs worth knowing

- **Classic syslog lines have no year** ("Nov 16 09:14:02"), so the page asks which year the log is from. Newer Ubuntu releases use full ISO timestamps (`2026-11-16T09:14:02.123456+00:00`), which the parser also reads.
- **Where to find it:** `/var/log/auth.log` on Ubuntu and Debian, `/var/log/secure` on Red Hat and CentOS, or `journalctl -u ssh` on systems that use the journal.

## Questions an interviewer might ask

**What's the difference between brute force and password spraying?**
Brute force tries many passwords on one account and soon trips account lockout. Spraying tries one or two common passwords across many accounts, so each account sees only a failure or two and nothing locks.

**You see a successful login after hundreds of failures. What do you do?**
Treat the account as compromised: disable it or reset the password, block the address, end its sessions, and check what it did after logging in (commands run, files changed, new accounts or SSH keys added, connections to other servers).

**How would you stop SSH brute force in the first place?**
Turn off password logins and use SSH keys, don't allow root to log in directly, put SSH behind a VPN or allow-list, and use a tool like fail2ban to block addresses after repeated failures.

**How does this relate to a SIEM?**
It's the same logic as a SIEM detection rule, such as a Splunk search that counts failures by source and account over a time window, written from first principles. Building it by hand shows how the rule works and where its thresholds come from.

---

# How Module 3 works (part 2: Windows logs)

## The big picture

Windows doesn't keep a text file like `auth.log`. It records a numbered **Security event** for every logon, each with named fields. Three numbers matter here:

| Event ID | Meaning | Linux equivalent |
|---|---|---|
| **4625** | An account failed to log on | `Failed password` |
| **4624** | An account logged on successfully | `Accepted password` |
| **4740** | An account was locked out | (none by default) |

The fields that matter are **TargetUserName** (the account), **IpAddress** (where it came from) and **LogonType** (how they tried to get in). Once those are read, every event becomes the same kind of login event as a Linux line, so **the same five checks work on both**. That's the point of separating "parse" from "detect": a new log type only needs a new reader.

## Logon types: how they tried to get in

| Type | Meaning | Why it matters |
|---|---|---|
| 2 | At the keyboard | Someone physically at the machine |
| 3 | Network | File shares and most remote services. Spraying often shows up here |
| 10 | RDP (Remote Desktop) | A classic brute-force target when RDP is open to the internet |
| 0, 4, 5 | System, batch, service | Windows' own background logons, which are skipped |

## Reading the failure reason

A 4625 has a **SubStatus** code that says why it failed:

| Code | Meaning |
|---|---|
| `0xC000006A` | Right account, wrong password |
| `0xC0000064` | The account doesn't exist, so it counts as **username guessing** |
| `0xC0000234` | The account is locked |

## Skipping the noise

A Windows server logs on to itself all day long. These are skipped, or they'd hide the real logons:
- the **SYSTEM**, **LOCAL SERVICE** and **NETWORK SERVICE** accounts
- computer accounts, which end in **$** (`FS01$`)
- desktop window manager sessions (`DWM-1`, `UMFD-0`)
- logon types **0, 4 and 5** (system, batch, service)

## Lockouts

One lockout (4740) is usually someone forgetting a recently changed password, so it's noted as **Low**. **Three or more accounts locked within 30 minutes** is a different story: that's what a spraying or brute-force attack looks like from the defender's side, so it's **High**. The 4740 event also names the **caller computer**, the machine the bad attempts came from, which is often the fastest way to find the attacker's foothold.

## Getting the log out

- **Event Viewer:** Windows Logs, then Security, then **Filter Current Log** with `4624,4625,4740`, then **Save Filtered Log File As**, choosing **XML**. The `.evtx` format is binary and isn't read here; XML is the same data in text form.
- **A SIEM export:** CSV from Splunk or similar. Different tools name the same field differently (`EventCode` or `EventID`, `Account_Name` or `TargetUserName`, `Source_Network_Address` or `IpAddress`), so the reader recognises the common names.
- **Encoding:** Windows tools often save in UTF-16, which looks like gibberish if read as normal text, so the file's first bytes are checked first.

## Questions an interviewer might ask

**Which Windows event IDs would you watch for brute force?**
4625 for failures, 4624 for successes (especially logon type 10 from outside the network), and 4740 for lockouts. On a domain controller, 4771 (Kerberos pre-authentication failed) and 4776 (NTLM credential validation) show the same attacks against domain accounts.

**What does a 4625 with SubStatus 0xC0000064 tell you?**
The account name doesn't exist, so the attacker is guessing usernames, not just passwords.

**Several accounts were locked out at once. What do you check?**
The caller computer in the 4740 events, the 4625s from that source in the minutes before, and whether any 4624 from the same source succeeded. If one did, that account may be compromised.

---

# How Module 3 works (part 3: the timeline)

## Why a chart

A table of 5,000 login events hides an attack; a chart shows it at a glance. Normal activity is a few short bars spread through the working day. A brute-force attack is a tall red spike, and a green bar straight after it is the moment the attacker got in. The chart marks that moment with a dashed line.

## How it's built

1. **Buckets.** Time is cut into equal slices, and each slice counts its failed logins, successful logins and (for Windows) lockouts. `logs.timeline()` does the counting.
2. **Choosing the bucket size.** A 10-minute log needs 1-minute bars; a month of logs needs daily bars. The smallest size from 1, 5, 15, 30 or 60 minutes, or 3, 6 or 24 hours, that keeps the chart to 150 bars or fewer is picked automatically.
3. **Empty buckets are kept.** Quiet periods show as gaps, which is what makes a burst stand out. Leaving them out would squash the timeline and hide the shape of the attack.
4. **One address at a time.** The "Show logins from" box filters the chart to one address, to see exactly when an attacker started, paused and got in.

## Questions an interviewer might ask

**How would you spot a slow brute-force attack that stays under the threshold?**
Widen the time window: a few attempts an hour from one address won't trip a 10-minute rule, but over a week it's hundreds. On a timeline it shows as a steady stripe of red rather than a spike.

**Why mark the success after the failures rather than every success?**
Most successful logins are normal. The one that comes straight after a burst of failures from the same place is the one that matters.

---

# How Module 3 works (part 4: threat intelligence and the case note)

## Asking the rest of the internet

The log shows what an address did to **your** server. Threat intelligence shows whether the rest of the internet has seen it doing the same elsewhere. An address reported thousands of times for SSH attacks is a scanner or botnet. An address no source has heard of might be an employee who forgot their password. That difference changes how fast you act.

`soc_toolkit/log_intel.py` picks the addresses to check:
1. Addresses named in a finding come first, worst finding first.
2. Then the busiest other addresses with failed logins, up to 10 in all.
3. **Internal** addresses (10.x, 192.168.x and so on) are never sent out, because they'd reveal your network and outside services know nothing about them.
4. **Documentation** addresses (192.0.2.x, 198.51.100.x, 203.0.113.x) are skipped, because they only appear in examples.
5. **Computer names**, such as the caller computer in a Windows lockout, aren't IP addresses, so they're left out.

The lookups use the same shared code as Modules 1 and 2 (`lookup.py`): the same caching, public limits and VirusTotal pacing. A **Malicious** result becomes a **High** finding and a **Suspicious** one a **Medium** finding, each carrying the source's own evidence.

## The case note

A plain-text write-up for the ticket:

| Section | What it holds |
|---|---|
| Verdict | The worst severity found, and how many findings |
| Recommended action | Steps matched to the verdict (below) |
| Log | Type, period covered, login counts and server names |
| Findings | Each with its severity, MITRE ATT&CK technique and reason |
| Addresses | Failed and successful logins, accounts tried, first and last seen |
| Threat intelligence | Each address's verdict and top finding |
| Analyst notes | A blank space for your own notes |

**Internet addresses are defanged** (`185[.]220[.]101[.]55`), so a ticketing system can't turn them into links. **Internal addresses stay as they are**, because you'll want to search for them in your own tools.

## The recommended actions

For a **likely compromise** (a login that worked after an attack), the steps follow standard incident response:
1. **Contain:** reset or disable the account, end its sessions and block the address.
2. **Investigate:** find out what happened after the login. On Linux: shell history, new users, new SSH keys, cron jobs and outbound connections. On Windows: new local admins, services, scheduled tasks and RDP sessions.
3. **Scope:** search other servers' logs for the same address and account.
4. **Harden:** SSH keys instead of passwords, no direct root or Administrator login, MFA, and RDP only through a VPN.

## Questions an interviewer might ask

**An address has 500 failed logins but threat intel has never heard of it. What does that tell you?**
Either it's new (attackers rotate addresses constantly) or it's targeted rather than a mass scanner. Unknown doesn't mean safe; the behaviour in your own log is the stronger evidence.

**Why not send every address in the log to VirusTotal?**
Free quotas are small, internal addresses would leak your network layout, and most addresses in a log are normal users. Checking the ones involved in findings first gives the most value per lookup.

---

# How Module 4 works (part 1: collecting and merging feeds)

## The big picture

Security groups publish free lists of known-bad indicators every day. Each one lives in a different place, uses its own format, and updates on its own schedule. Checking them by hand is like reading five newspapers to find one story. `soc_toolkit/feeds.py` fetches them, reads each format, and merges them into one list.

## The feeds

| Feed | What it lists | Format | Key |
|---|---|---|---|
| **Feodo Tracker** | Botnet command-and-control servers | Text: one IP per line, `#` comments | None |
| **Blocklist.de SSH** | Addresses caught attacking SSH, the same attacks Module 3 finds | Text: one IP per line | None |
| **OpenPhish** | Live phishing websites | Text: one URL per line | None |
| **URLhaus** | Websites spreading malware | JSON from the URLhaus API | Free abuse.ch key |
| **ThreatFox** | Attacker IPs, domains, URLs and file hashes from the last 24 hours | JSON from the ThreatFox API | Free abuse.ch key |

Since mid-2025, abuse.ch asks for a free key on its APIs and exports, so URLhaus and ThreatFox use the same `ABUSECH_API_KEY` as Module 1.

## Reading each format

Each feed has its own small parser that turns its format into the same kind of entry: a value, a type (IP, domain, URL or hash), the feed, the threat and, where known, the malware family and first-seen date. Some details matter:
- **Comments and junk are skipped.** Text feeds have `#` header lines, and anything that isn't a valid IP or URL is ignored.
- **ThreatFox lists IPs with a port** (`185.220.101.55:443`), so the port is removed to match the other feeds.
- **"Unknown malware"** isn't a family name, so it's left out rather than shown as if it were one.

## Merging

Two feeds often list the same thing. Merging keeps **one entry per indicator** and remembers **every feed that listed it**. That matters because independent agreement is stronger evidence: an address that Blocklist.de saw attacking SSH **and** ThreatFox lists as a botnet server is far more certain than either alone. Entries on two or more feeds are sorted to the top.

## Being a good neighbour

The feeds are free, run by small teams. Downloads are **cached for 15 minutes**, so clicking again doesn't download again (abuse.ch asks for no more than one fetch every 5 minutes). The app identifies itself with a User-Agent, and a feed that fails, for example from a timeout or a missing key, is reported without stopping the rest.

## Questions an interviewer might ask

**Why use several feeds instead of one?**
Each feed sees different attacks from a different vantage point. Combining them covers more, and agreement between independent feeds raises confidence.

**What are the risks of blocking everything on a feed?**
False positives: shared hosting and cloud addresses get reused, so a blocked IP might later belong to something legitimate. Feeds also age quickly, so entries should expire, and important blocks should be checked before they're applied.

---

# How Module 4 works (part 2: checking your own data)

## The big picture

Part 1 built a wall of wanted posters: one merged list from five feeds. Part 2 walks **your own visitors** past that wall and points out anyone whose face is on it, and which stations put the poster up.

You can check three things:
1. **A pasted list** of IPs, domains, URLs or hashes. Defanged values like `185[.]220[.]101[.]55` are fine, because they're refanged first.
2. **A login log you upload:** Linux auth.log or Windows Security events, read by the same code as Module 3.
3. **The log you already analysed** on the Log Parser page, so you don't need to upload it twice.

## How matching works

The merged list is arranged into a **look-up table** (`FeedIndex`), like the index at the back of a book, so each check is instant, even against thousands of entries.

| You check | It matches if... | Result |
|---|---|---|
| An IP or domain | It's on a feed, **or** a listed malware URL is hosted on it (`http://1.2.3.4/bins/mirai`) | 🔴 On a feed |
| A URL | That exact URL is on a feed | 🔴 On a feed |
| A URL | The URL isn't, but its **website** is | 🟠 Same website |
| A file hash | That exact hash is on a feed | 🔴 On a feed |
| An internal IP | Never matched: public feeds don't list private addresses | 🔵 Internal |

Capital letters don't matter for domains and hashes, but they do for URLs, because the path part of a URL can be case-sensitive.

## Your log plus the feeds: the strongest evidence

For a log, each address shows **what it did on your server** next to **what the feeds saw elsewhere**:

> **185.220.101.55:** 58 failed and 1 successful logins on 1 account. Listed by Blocklist.de SSH and ThreatFox for Botnet C2 and SSH attacker.

Your log alone says something attacked you. The feeds alone say an address is bad somewhere. **Together** they say a known attacker attacked **you**. That's what turns "suspicious" into "block it now".

## Questions an interviewer might ask

**An address in your logs is on a blocklist. Is that enough to block it?**
Usually, for an address attacking you from the internet, yes, especially if more than one feed lists it. Check it isn't a shared service you rely on (a cloud provider or mail service) before blocking widely.

**An attacker in your logs is on no feed. What does that tell you?**
Either it's new (attackers rotate addresses constantly), or the attack is aimed at you rather than at everyone. "Not listed" never means safe; your own log is the evidence.

---

# How Module 4 works (part 3: exporting for a SIEM or firewall)

## The big picture

The merged list is the same whatever uses it; only the packaging changes, like posting the same letter in different-sized envelopes. `soc_toolkit/feed_export.py` writes the list in each tool's preferred format, and the page shows the steps to load it and a query that uses it.

## Why the exports aren't defanged

Everywhere else in the toolkit, indicators are defanged so nobody clicks them by accident. Exports are the one exception: a SIEM has to match `185.220.101.55` exactly, and `185[.]220[.]101[.]55` would never match anything. The files are meant to be loaded into a tool, not opened and clicked through.

## The formats

| Tool | What it's called there | Format | How the tool uses it |
|---|---|---|---|
| **Splunk** | Lookup table | CSV | `lookup threat_feed indicator AS src_ip` adds the feed details to matching events |
| **Microsoft Sentinel** | Watchlist | CSV (`indicator` is the SearchKey) | `_GetWatchlist('ThreatFeed')`, joined to `SecurityEvent` on the IP |
| **IBM QRadar** | Reference set | Text, one IP per line | `REFERENCESETCONTAINS('Threat Feed IPs', sourceip)` in rules and AQL |
| **Elastic Security** | Threat indicators | NDJSON with ECS `threat.indicator.*` fields | An Indicator match rule maps `source.ip` to `threat.indicator.ip` |
| **Wazuh** | CDB list | `key:value` lines (keys with `:` quoted) | `<list field="srcip" lookup="address_match_key">` in a rule |
| **Firewalls** | Blocklist | Text, one IP per line | `ipset` plus an `iptables` DROP rule, or a URL-table alias |
| **Threat-intel platforms** | STIX 2.1 indicators | JSON bundle | Imported into MISP, OpenCTI or Sentinel's Threat Intelligence |

## STIX 2.1 in one paragraph

STIX is the shared language of threat intelligence. Each indicator is a small JSON object with a **pattern** saying what to match, such as `[ipv4-addr:value = '103.153.68.126']` or `[file:hashes.'SHA-256' = '…']`, plus when it became valid, what kind of threat it is and who said so. The IDs are made from the indicator's value, so the same indicator always gets the same ID and re-importing doesn't create duplicates.

## Choosing what to export

- **Types:** a firewall can't block a file hash, so IP-only formats export IPs only.
- **Only entries on 2+ feeds:** fewer false positives and a much smaller file, which suits Sentinel watchlists (best kept small) and blocking.

## Questions an interviewer might ask

**How would you get a threat feed into Splunk and use it?**
Load it as a lookup table, define a lookup, then enrich events with it in a search (`| lookup threat_feed indicator AS src_ip OUTPUT feeds threat`) or schedule that search as an alert.

**What's the difference between a watchlist and threat intelligence in Sentinel?**
A watchlist is a simple table you join in KQL. Sentinel's threat intelligence store holds STIX indicators with expiry dates and confidence, and analytics rules can match against it automatically.

**What's the risk of blocking a whole feed at the firewall?**
False positives: shared and cloud addresses get reused. Prefer entries seen by more than one feed, refresh the list regularly so stale entries drop off, and alert before you block where you can.

---

# How Module 4 works (part 4: the summary)

## The big picture

After collecting, checking and exporting, an analyst wants the headline: **what's in today's feeds?** `soc_toolkit/feed_report.py` works out four things and writes them up.

| Question | How it's answered |
|---|---|
| What kinds of threat? | Indicators counted per threat (Botnet C2, SSH attacker, Phishing…). One indicator can count under two threats |
| Which malware is busiest? | Malware family names counted, most first |
| What can we trust most? | Indicators listed by the most feeds |
| How fresh is it? | When each indicator was first reported: last 24 hours, 1 to 7 days, older, or no date |

## Cleaning up malware names

URLhaus **tags** are free-form labels. Some are family names (`Mirai`), but many describe the file (`elf`, `32-bit`), where it was hosted (`github`) or what it pretended to be (`VSCode`). The first live run put "github" and "VSCode" at the top of the malware chart, which was wrong.

So the toolkit now keeps two separate fields: **malware**, the family names ThreatFox gives for each entry, and **tags**, the URLhaus labels. ThreatFox's names are treated as the list of real families, and a URLhaus tag only counts as a family when it matches one of them. "Mirai" counts; "github" and "VSCode" don't. Names are matched without regard to capitals, so `Mirai` and `mirai` are one family. The tags still show in the tables, just not as malware.

## The handover report

A plain-text summary for a ticket or shift handover: each feed's status, the totals, the threats, the top malware families, the strongest indicators (defanged) and suggested actions. Suggested actions follow the alert-wide, block-narrow approach: **block** the indicators several feeds agree on, **alert** on the full list for an analyst to check, and **refresh daily**.

## Questions an interviewer might ask

**How would you decide which indicators to block automatically?**
Only those with strong agreement (several independent feeds) and recent activity. Everything else goes to alerting, where an analyst can judge it.

**Why does freshness matter?**
Attackers abandon infrastructure quickly. An IP that hosted malware a month ago may now belong to someone innocent, so old, single-source entries are the most likely false positives.
