# Home-Lab Network Fingerprinter

> **Cloud deployment update (December 2026):** This source package now includes a Streamlit Community Cloud entrypoint (`streamlit_app.py`) for sample and PCAP upload analysis, plus a Windows 10/11 local capture agent (`agent_entry.py`, `agent_server.py`) for Live Wi-Fi Capture. Follow [`DEPLOY_STREAMLIT.md`](DEPLOY_STREAMLIT.md) for the full GitHub + Streamlit deployment and Windows installer steps. The original React/3D + FastAPI local dashboard remains available through `python run.py`.
IoBM · Computer Networks Lab (CSC 319) · Fall 2026

Identifies and classifies devices on an **authorized** home-lab network (smartphone / laptop / smart TV / IoT)
from observable metadata, gives a **confidence score**, flags **unknown devices**, builds a **privacy exposure
scorecard**, and shows everything in a **React + 3D web dashboard on localhost**.

```
Wireshark (.pcap)  ->  Scapy feature extraction  ->  Rules + RandomForest  ->  Streamlit dashboard
                       (MAC, DHCP opt 55/12/60,       confidence score         http://localhost:8501
                        TTL, DNS, SNI, mDNS, SSDP)    unknown-device alerts
                                                      privacy scorecard
```

> Only capture on networks you own or have permission to test. The tool never decrypts traffic or reads payloads.

---------------------------------------------------------------------------------------------------

## 1. One-time setup (Windows)

1. Install **Python 3.10+** from python.org (tick *"Add python.exe to PATH"*).
2. Install **Wireshark** (tick **Npcap** during install). Run Wireshark as Administrator when capturing.
3. Open a terminal in this folder and run:

```bat
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```
(macOS/Linux: `source venv/bin/activate`)

**Better vendor names (optional but recommended):** copy Wireshark's `manuf` file
(`C:\Program Files\Wireshark\manuf`) to `data\manuf`. It is also auto-detected at its default install path.

---------------------------------------------------------------------------------------------------

## 2. Quick demo with SYNTHETIC data (2 minutes, no devices needed)

```bat
python make_sample_data.py
python train.py --captures sample_data/captures --labels sample_data/labels.csv
python detect.py --init-baseline --captures sample_data/captures --labels sample_data/labels.csv
python detect.py --pcap sample_data/new_device_session.pcap
python run.py
```
In the dashboard switch the top-right toggle to **Sample (fake)**. You'll see the inventory, an unknown-device
alert (the "Raspberry Pi"), the confusion matrix and the privacy scorecard.

**The sample data is fake.** It scores ~100% because it was generated from the same patterns the rules look for.
Use it only to check that everything runs. Your report needs numbers from REAL captures.

---------------------------------------------------------------------------------------------------

## 3. Real workflow (what you do for the project)

### 3.1 Build the lab so you can actually SEE other devices
On a normal Wi-Fi network your laptop only sees its own traffic plus broadcast/multicast (Wi-Fi encrypts each client's traffic with its own key, and Windows can't use monitor mode on most cards). You still catch broadcast DHCP, ARP, mDNS and SSDP from other devices, but NOT their DNS/TLS. To see everyone's DNS/TLS:

* **Windows Mobile Hotspot:** *Settings > Network & internet > Mobile hotspot > On* (share from Cellular or Ethernet).
  Connect your phone, other laptop, smart TV / IoT devices to it. Your laptop is now the router and sees all traffic.
* In Wireshark, select the `Local Area Connection* N` adapter that shows a **live traffic line** once the hotspot is on.
* (Optional) A managed switch with a mirror (SPAN) port also works.
* Ignore the gear-icon entries (Cisco remote capture, SSH remote capture, Wi-Fi remote capture...) - those are for remote devices.

### 3.2 Capture
1. Start capturing (leave the capture filter empty).
2. **Disconnect and reconnect each device to the hotspot** - DHCP happens at connect time and is your best fingerprint.
3. Use each device for a few minutes (browse, open apps, leave TVs/IoT idle so they send mDNS/SSDP).
4. *File > Save As* -> **pcap** format -> `captures/session1.pcap`.
5. Repeat for **3-5 sessions** (different times). More sessions = a more honest accuracy number.

Useful Wireshark display filters: `dhcp`, `dns`, `mdns`, `ssdp`, `arp`, `tls.handshake.type == 1`.
Optional Scapy capture: `python capture.py --list` then `python capture.py --iface "Wi-Fi" --seconds 120 --out captures/session1.pcap`.

### 3.3 Write the ground-truth file
Copy `labels_template.csv` to `labels.csv` and fill in **your own devices' MAC addresses** (find them in Wireshark:
*Statistics > Endpoints > Ethernet*, or in each phone's Wi-Fi details - use the *private* MAC the phone shows for that network).

```csv
mac,name,category
aa:bb:cc:dd:ee:01,Hanzala iPhone,smartphone
aa:bb:cc:dd:ee:02,Ashita laptop,laptop
aa:bb:cc:dd:ee:03,Living room TV,smart_tv
aa:bb:cc:dd:ee:04,Smart plug,iot
```
Categories must be exactly: `smartphone`, `laptop`, `smart_tv`, `iot`.

### 3.4 Train + evaluate
```bat
python train.py --captures captures --labels labels.csv
```
Prints accuracy, precision/recall/F1 per class and the confusion matrix, and saves
`output/eval.json`, `output/confusion_matrix.png`, `models/model.joblib`.

* With 2+ capture sessions it uses **leave-one-session-out** testing (each session is unseen when tested) - the honest option.
* Too little data? `--window 60` splits each capture into 60-second windows for more training rows
  (the tool warns you that single-session window testing is optimistic).

### 3.5 Inventory + privacy scorecard
```bat
python classify.py --captures captures --labels labels.csv
```
(`--labels` is used ONLY to show friendly names. Classification never looks at it.)

### 3.6 Unknown-device alerts
```bat
:: 1) capture with ONLY your known devices online, then freeze that as the baseline
python detect.py --init-baseline --captures captures --labels labels.csv
:: 2) later, check a fresh capture (e.g. a friend joins the hotspot)
python detect.py --pcap captures/new_capture.pcap
:: 3) if the device is yours, approve it
python detect.py --approve aa:bb:cc:dd:ee:09 --name "Friend phone" --category smartphone
```
Detection time = seconds from capture start to the new device's first packet (put it in your report).

### 3.7 Dashboard
```bat
python run.py
```
Opens **http://localhost:8000** (React + 3D). Pages: 3D Overview (click nodes), Devices (name + label each device,
saved to labels.csv), Alerts, Privacy, Model (train + confusion matrix), Captures (drag-drop .pcap).
Workflow: drop captures -> click a device -> give it a name + category -> *Save & mark as known* -> Model -> *Train*.

## 3.8 The four modes (pills at the top right of the dashboard)
| Pill | What it does |
|---|---|
| **Live (Wireshark)** | NetPrint launches Wireshark's capture engine (`dumpcap`) and streams its packets live. "Open Wireshark window" shows the same adapter in Wireshark's GUI. Needs Wireshark installed (set `WIRESHARK_DIR` if it is not in `C:\Program Files\Wireshark`). |
| **Live (Direct)** | NetPrint sniffs the adapter itself with Scapy + Npcap. Includes a *Demo replay* adapter for testing without admin. |
| **File Capture** | Tick which `.pcap/.pcapng` files from `captures/` to analyze. "Add .pcap" uploads; "Rescan" picks up files you copied in. |
| **Sample Data** | Synthetic captures that prove the pipeline works (never use for results). |

Live steps: run the terminal **as Administrator** > `python run.py` > Mobile Hotspot on, join devices > choose a live pill >
pick the adapter marked star (192.168.137.1) > **Start** > reconnect each device (catches DHCP). Every live session is saved to
`captures/live_<time>.pcap` so you can label devices and train on it later. Big captures are parsed once and cached in `output/cache`.

Viva preparation: open `docs/CN_Viva_Guide.html` in a browser and press Ctrl+P to save it as a PDF.

---------------------------------------------------------------------------------------------------

## 4. How the classifier works

1. **Features per device (MAC):** vendor from OUI + *locally administered* bit (randomized MAC), DHCP option 55
   (parameter request list), option 12 (hostname), option 60 (vendor class), initial-TTL guess (64/128/255),
   DNS names, TLS SNI, HTTP Host, mDNS advertised/queried services, SSDP SERVER/USER-AGENT/ST.
2. **Rule layer** (`fp/rules.py`): explainable evidence, e.g. `vc_msft -> laptop (+0.70)`. Rules combine with noisy-OR.
3. **ML layer** (`fp/model.py`): bag-of-tokens -> RandomForest (300 trees) trained on your labeled captures.
4. **Hybrid score:** ML probabilities blended with rule evidence (rules get up to 50% say). The top class + its
   score = **confidence**. Below the threshold (default 0.45) the device is reported **uncertain** instead of guessed.
5. **Router/AP** is auto-detected (it answers DHCP) and shown as `router/infra`.

## 5. Privacy scorecard (0-100, heuristic)
unencrypted share of traffic (40) + plain-text DNS (10) + breadth of contacted domains (20) + known ad/analytics
domains (20) + cleartext protocols like telnet/ftp/pop3 (10). Bands: Low < 30, Medium 30-60, High > 60.
It reports **observable exposure**, not proof of data leakage.

## 6. Known limitations (put these in your report)
* MAC randomization (iOS 14+, Android 10+) hides the vendor; DHCP/mDNS/DNS must carry the classification.
* Encrypted DNS (DoH/DoT) and QUIC hide names; TLS ClientHello with ECH or split across packets hides SNI.
* TTL cannot separate iOS/Android/macOS/Linux (all start at 64).
* Randomized MACs can rotate, so a "new" MAC may be a known phone.
* Few devices = noisy accuracy. Report counts next to percentages.

## 7. Project layout
```
server.py + run.py  API + launcher       fp/extract.py   Scapy pcap -> per-device features
train.py            train + evaluate               fp/tokens.py    features -> tokens
classify.py         inventory + privacy CSV/JSON   fp/rules.py     explainable rules
detect.py           baseline + unknown alerts      fp/model.py     hybrid classifier + evaluation
capture.py          optional Scapy capture         fp/baseline.py  known-device baseline
make_sample_data.py synthetic pcaps (testing)      fp/privacy.py   privacy scorecard
labels_template.csv ground-truth template          fp/oui.py       MAC vendor lookup
captures/           PUT YOUR .pcap FILES HERE      prompts/        ChatGPT build + extension prompts
```

## 7b. Editing the front end (optional)
The built UI is already in `web/dist`, so you do NOT need Node. To modify it: `cd web && npm install && npm run build`
(or `npm run dev` with the Python server running for hot reload). Source: `web/src/App.jsx`, `Scene.jsx`, `styles.css`.

## 8. Troubleshooting
| Problem | Fix |
|---|---|
| Wireshark shows no Wi-Fi adapter | Reinstall with Npcap, run as Administrator, check `ncpa.cpl` that Wi-Fi is enabled |
| Only see my own laptop | Use Mobile Hotspot (section 3.1) |
| `Labeled but never seen` | MAC in labels.csv doesn't match the capture. Phones use a private MAC per network - copy the one shown in the phone's Wi-Fi details |
| Everything is `uncertain` | Train a model, capture the DHCP handshake (reconnect devices), lower the threshold in the dashboard |
| `ModuleNotFoundError` | Activate the venv: `venv\Scripts\activate`, then `pip install -r requirements.txt` |
| Scapy can't open a pcapng | Re-save from Wireshark as **pcap** |
