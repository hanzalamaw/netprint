# ChatGPT prompts for the Home-Lab Network Fingerprinter

PROMPT 1 is a from-scratch build prompt (use it if you want ChatGPT to rebuild or extend the project).
PROMPTS 2-6 are follow-ups. Paste each into ChatGPT (GPT-5 / o-series with Code Interpreter or "Python" tool enabled,
so it can create and test the files and hand you a .zip).

=====================================================================================================
## PROMPT 1 - FULL BUILD
=====================================================================================================

You are a senior Python network-security engineer and teacher. Build a COMPLETE, WORKING, TESTED project called
"Home-Lab Network Fingerprinter" for a university Computer Networks lab (course CSC 319, IoBM Karachi). Deliver it as
a downloadable .zip containing every file, plus a README with exact run instructions. Do not give me pseudo-code or
snippets: give full code that runs. Actually run and test the code in your sandbox (generate synthetic .pcap files with
Scapy to test) and show me the test output before you give me the zip.

### 1. Project goal
A Python system that identifies and classifies devices on an AUTHORIZED home-lab Wi-Fi network (my own devices only)
as one of: smartphone, laptop, smart_tv, iot. It must (a) estimate a category and a confidence score per device,
(b) flag devices not in a known-device baseline, (c) compute a privacy exposure scorecard, (d) report classification
performance (accuracy, precision, recall, F1, confusion matrix), and (e) show everything in a web dashboard running on
localhost in my browser.

### 2. Environment and constraints
- Windows 10/11 primarily (must also work on macOS/Linux), Python 3.10+, pure local, no cloud services, no paid APIs.
- Packet capture is done by me with Wireshark and saved as .pcap or .pcapng. Your code reads those files offline with
  Scapy (PcapReader, streaming, so large files do not blow memory). Also provide an OPTIONAL capture.py that records
  traffic with Scapy sniff() and has a --list option to show interfaces.
- Libraries allowed: scapy, pandas, numpy, scikit-learn, matplotlib, streamlit, joblib. Nothing else unless essential.
- ETHICS: only authorized networks; never decrypt traffic; never read encrypted payloads; metadata only; no active
  attacks, no ARP spoofing, no scanning. Put an ethics banner in the dashboard and README.
- I must be able to run: pip install -r requirements.txt, then python scripts and "streamlit run app.py".

### 3. Capture setup the code must assume (explain it in the README)
On normal Wi-Fi a laptop only sees its own traffic plus broadcast/multicast. So the lab uses the Windows Mobile Hotspot
(laptop acts as the router) or a mirrored switch port so other devices' DHCP/DNS/TLS traffic is visible. Devices are
reconnected during capture so the DHCP handshake is recorded.

### 4. Feature extraction (fp/extract.py)
Treat each Ethernet source MAC as a device. Per device (optionally per time window of N seconds) extract, using Scapy:
- MAC OUI vendor lookup. Auto-load Wireshark's "manuf" file if present (C:\Program Files\Wireshark\manuf, env var,
  or data/manuf) with a small built-in fallback table. Detect randomized MACs through the locally-administered bit
  (second-least-significant bit of the first octet).
- DHCP (BOOTP/DHCP): option 55 parameter request list (exact ordered list), option 12 hostname, option 60 vendor class
  id, message types. Mark a MAC that sends DHCP OFFER/ACK as router/infrastructure (category "router/infra").
- IP TTL samples -> median -> initial TTL guess rounded up to 32/64/128/255.
- DNS queries (UDP/53): domain counts. DoT (853) packet count.
- mDNS (UDP/5353): split into services the device ADVERTISES (answers) vs services it QUERIES; parse PTR targets.
- SSDP (UDP/1900): SERVER, USER-AGENT, ST, NT header values.
- TLS ClientHello SNI parsed manually from TCP/443 payload bytes (no TLS library). QUIC (UDP/443) packet count.
- HTTP (TCP 80/8080): Host and User-Agent headers. Cleartext protocol usage (ftp 21, telnet 23, smtp 25, pop3 110,
  imap 143).
- Counts: packets, bytes, ARP, encrypted vs unencrypted packets.
Handle scapy version differences in DNS qd/an/ar (list vs packet chain). Never crash on malformed packets.
Provide merge_records() to combine many windows/sessions of the same MAC into one record.

### 5. Classification engine (fp/tokens.py, fp/rules.py, fp/model.py)
Hybrid approach:
1. Convert each device record into a bag of text tokens (rand_mac/global_mac, vendor_<name>, ttl_<n>,
   opt55_all_<ordered list>, opt55_<each option>, vc_<word>, hn_<hostname keyword>, mdns_<service>, mdnsq_<service>,
   ssdp_<word>, ssdpst_<device type>, dns_<registrable domain>, proto_* flags).
2. Explainable rule layer: a table of (rule text, category, weight 0-1, any-of tokens, all-of tokens). Combine rules per
   category with noisy-OR. Return human-readable reasons. Examples: DHCP vendor class "MSFT 5.0" -> laptop 0.7;
   TTL 128 -> laptop 0.35; hostname contains iphone/galaxy/pixel -> smartphone 0.85; mDNS _googlecast._tcp -> smart_tv
   0.5; SSDP MediaRenderer -> smart_tv 0.5; vendor Espressif/Tuya -> iot 0.8; mDNS _hap._tcp -> iot 0.7;
   randomized MAC + TTL 64 -> smartphone 0.2.
3. ML layer: CountVectorizer(token_pattern=r"\S+", binary=True) + RandomForestClassifier(n_estimators=300,
   class_weight="balanced", random_state=42) trained on my labeled captures.
4. Blend: final = (1-bw)*ML + bw*normalized_rules with bw = 0.5*max(rule score). If no trained model exists, use rules
   only with confidence = rule strength x share of evidence (a lone weak rule must NOT show 100%).
5. Confidence = top class probability. Below a configurable threshold (default 0.45) report "uncertain" and keep the
   best guess separately. Uncertain results must be reported as uncertain, never as guaranteed.

### 6. Ground truth and evaluation (train.py)
- labels.csv with columns mac,name,category (categories exactly smartphone, laptop, smart_tv, iot). Labels are used
  ONLY for training/evaluation and display names, never for prediction.
- Evaluation must be honest: if there are 2+ capture sessions use LeaveOneGroupOut with the session as the group; with
  only one session fall back to StratifiedKFold on time windows and print a clear WARNING that it is optimistic.
- Report: accuracy for hybrid, ML-only, rules-only; per-class precision/recall/F1; confusion matrix (also saved as
  confusion_matrix.png with matplotlib, Agg backend); uncertain rate at the threshold; class counts; number of
  devices/records. Save eval.json and the trained model (joblib).
- CLI options: --captures, --labels, --window, --threshold. Clear error messages if no files/labels/MAC mismatch.

### 7. Unknown-device detection (fp/baseline.py, detect.py)
- baseline.json maps MAC -> {name, category, added}. Commands: --init-baseline --captures DIR, --pcap FILE (check),
  --approve MAC --name --category, --show.
- For every MAC not in the baseline output an alert: MAC, vendor, predicted category + confidence + reasons,
  "detection time" = seconds from capture start to the device's first packet, and a note when the MAC is randomized
  (could be a known phone with a rotated address). Append alerts to alerts.json.

### 8. Privacy exposure scorecard (fp/privacy.py)
Per device 0-100 heuristic: 40*unencrypted_ratio + 10 if plain DNS used + 20*min(unique_domains/50,1) +
20*min(tracker_domains/5,1) + 10 if cleartext protocols seen. Bands: Low <30, Medium 30-60, High >60. Include a small
built-in tracker/analytics domain list (doubleclick.net, google-analytics.com, googletagmanager.com, facebook.net,
app-measurement.com, appsflyer.com, etc.), top contacted domains, encrypted vs unencrypted packet counts. State clearly
that the score shows OBSERVABLE exposure, not proof of personal-data leakage.

### 9. Dashboard (app.py, Streamlit, http://localhost:8501)
Sidebar: data source (my captures folder / synthetic sample data / upload .pcap), multiselect of capture files,
confidence-threshold slider, baseline buttons (create from selected captures, clear). Top metrics: devices seen,
unknown devices, uncertain count, model type. Tabs:
1. Inventory - table (name, MAC, vendor, randomized flag, TTL, category, confidence progress bar, known, privacy band,
   reasons) + bar chart of category counts.
2. Alerts - unknown devices with predicted category, confidence, detection delay, reasons, approve-to-baseline button.
3. Evaluation - Train button (labels path, window seconds), accuracy metrics, confusion matrix figure, per-class table.
4. Privacy - scores table + bar chart, per-device top domains and encrypted vs unencrypted chart, tracker list.
5. Device detail - raw extracted features (DHCP, TTL, mDNS, SSDP, DNS, SNI) and the "why" for the prediction.
6. About - method, limitations, ethics.
Use st.cache_data keyed on file mtimes, handle empty states gracefully, no crashes when no model/baseline/captures exist.

### 10. Synthetic test data (make_sample_data.py)
Generate fake but realistic .pcap files with Scapy (DHCP discover/offer, ARP, DNS, TLS ClientHello with real SNI bytes,
HTTP GET, mDNS, SSDP) for 8 devices (iPhone with randomized MAC, Android phone, Windows laptop, MacBook, Samsung TV,
Chromecast, ESP smart plug, smart bulb), 4 sessions + 1 extra session containing an unknown Raspberry Pi, plus
labels.csv. Print a loud warning that this data is FAKE and its ~100% accuracy means nothing for the final report.

### 11. Project structure
app.py, train.py, classify.py, detect.py, capture.py, make_sample_data.py, requirements.txt, README.md,
labels_template.csv, captures/ (empty, for my pcaps), sample_data/, data/, models/, output/, and a package fp/ with
config.py, oui.py, extract.py, tokens.py, rules.py, model.py, baseline.py, privacy.py, pipeline.py.

### 12. Quality bar and acceptance criteria
- Clean, commented, typed where useful, no dead code, no hard-coded absolute paths.
- Every script has --help. Friendly error messages.
- README: Windows setup (Python, Wireshark + Npcap, venv, pip), Mobile Hotspot capture steps, how to find device MACs,
  labels.csv format, every command in order, troubleshooting table, limitations.
- Limitations section must honestly mention: MAC randomization, encrypted DNS/ECH, QUIC, TTL ambiguity between
  iOS/Android/macOS/Linux, small datasets, rotating MACs.
- YOU MUST RUN: make_sample_data.py, train.py, detect.py (init + unknown alert), classify.py, and a headless smoke test of
  app.py (streamlit.testing.v1.AppTest) and paste the outputs. Fix every bug before delivering.
- Finish by giving me the .zip download link, the exact commands to run in order, and a 5-line summary of what each
  module does.

=====================================================================================================
## PROMPT 2 - DEBUG HELPER (paste when something breaks)
=====================================================================================================
I'm running the Home-Lab Network Fingerprinter on Windows 11, Python <version>. Running `<command>` gives this error:
<paste the FULL traceback>. Here is the relevant file: <paste file>. Explain the root cause in two sentences, give the
minimal fix as a unified diff, and tell me how to verify it. Do not rewrite unrelated code.

=====================================================================================================
## PROMPT 3 - IMPROVE ACCURACY ON MY REAL DATA
=====================================================================================================
Here is the output of my train.py run on real captures: <paste output>. Here are the per-device feature dumps for the
devices that were misclassified: <paste from the dashboard "Device detail" tab>. Analyse why each was misclassified
(randomized MAC, missing DHCP, shared fingerprints...), propose at most 5 new tokens or rules with weights, show the
exact code changes in fp/tokens.py and fp/rules.py, and explain how I should re-test without leaking test data into
training (leave-one-session-out). Do not tune rules by looking at the confusion matrix of the same data I report.

=====================================================================================================
## PROMPT 4 - ADD FEATURES (pick any)
=====================================================================================================
Extend the project, keeping the current architecture and tests passing: (a) a "Live mode" tab that tails a growing
pcap every 10 seconds and shows new devices in real time; (b) DHCP-fingerprint lookup against a local Fingerbank-style
CSV; (c) export of a PDF/HTML report with the topology, inventory, confusion matrix and privacy scorecard;
(d) per-device timeline of first/last seen. Give full changed files only, plus updated README sections.

=====================================================================================================
## PROMPT 5 - FINAL REPORT WRITER
=====================================================================================================
Write the final report (approx. 12 pages) for the project "Home-Lab Network Fingerprinter", CSC 319, IoBM.
Group: Ashita Kumari, Harsha Kumari, Syeda Sundus Suleman. Supervisor: Abdul Haseeb. Sections: Introduction, Objectives,
Network topology (describe the diagram), Methodology (capture, features, rules, ML, baseline, privacy score), Results
(use ONLY these real numbers: <paste train.py output, alerts, privacy scores>), Discussion of failures, Limitations,
Ethics, Future work, Conclusion. Do not invent any numbers; if a number is missing write [MISSING]. Keep wording honest:
uncertain identifications are reported as uncertain, never guaranteed.

=====================================================================================================
## PROMPT 6 - VIVA / PRESENTATION PREP
=====================================================================================================
Act as the examiner for this project. Ask me 25 hard viva questions (networking fundamentals: DHCP, ARP, DNS, mDNS,
SSDP, TTL, TLS SNI, MAC randomization; ML: leave-one-session-out vs random split, overfitting with few devices;
ethics). After each question wait for my answer, grade it out of 5, and show a model answer. Start with question 1.
