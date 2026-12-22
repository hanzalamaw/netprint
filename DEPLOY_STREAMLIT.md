# NetPrint — Streamlit Cloud + Windows Live Capture

This package adds a Streamlit-hosted dashboard while keeping the original NetPrint fingerprinting modules and the original React/FastAPI localhost dashboard in `web/` and `server.py`.

## Architecture

- **Streamlit Cloud:** sample-data demonstrations and uploaded PCAP/PCAPNG analysis.
- **Windows 10/11 NetPrint Agent:** local-only service on `127.0.0.1:8765`. It enumerates adapters, runs Scapy/Npcap or Wireshark `dumpcap`, and performs classification on the laptop.
- **Browser connection:** the Live Capture panel makes requests from the hosted HTTPS page to the user's loopback agent. The agent binds only to `127.0.0.1`, restricts CORS to Streamlit origins, and requires a random pairing token.
- **Wireshark:** if installed, NetPrint detects `dumpcap.exe` and `Wireshark.exe`, captures through `dumpcap`, and can launch the Wireshark GUI on the selected adapter. Direct capture uses Scapy + Npcap.

The cloud server does not receive raw live packets. The local browser panel reads summary data from the local agent. Uploaded PCAP files are processed by the Streamlit server.

## A. Deploy the website

Streamlit Community Cloud deploys from a GitHub repository. It does not take a ZIP file directly as the app source.

1. Extract this ZIP on your computer.
2. Create a **new public GitHub repository** (or use a private repository with Streamlit's GitHub access configured).
3. Upload the **contents** of this ZIP to the repository root. `streamlit_app.py`, `requirements.txt`, `fp/`, `sample_data/`, and `server.py` must be at the root level — do not leave them nested inside another folder.
4. Open <https://share.streamlit.io/> and sign in with GitHub.
5. Create an app and select your repository, branch `main`, and entrypoint file `streamlit_app.py`.
6. Deploy. The hosted app supports Sample Demo and Upload PCAP immediately.

The app runs on Streamlit Community Cloud's Linux host. That host cannot access the browser visitor's Windows Wi-Fi adapter; Live Capture uses the separate local agent described below.

## B. Build the Windows installer automatically

The ZIP includes `.github/workflows/build-windows-agent.yml`. GitHub Actions builds the Windows executable and Inno Setup installer on a Windows runner, so you do not need Windows build tools installed locally.

1. After uploading the files to GitHub, open the repository's **Actions** tab.
2. Enable Actions if GitHub asks.
3. Open **Build Windows NetPrint Agent**. It runs automatically after a push to `main`; you can also select **Run workflow**.
4. When the run finishes successfully, open the repository's **Releases** page. The workflow publishes `NetPrintAgentSetup.exe` in the release named **NetPrint Windows Agent (latest build)**.

The installer is unsigned. Windows SmartScreen may show an unfamiliar-app warning. Only run the build from your own repository after checking the source.

## C. Add the installer download button to Streamlit

After the first GitHub Release exists, use this download URL (replace the owner and repository):

`https://github.com/YOUR_GITHUB_USERNAME/YOUR_REPOSITORY/releases/latest/download/NetPrintAgentSetup.exe`

In Streamlit Community Cloud:

1. Open your app's **Settings → Secrets**.
2. Add:

```toml
NETPRINT_AGENT_DOWNLOAD_URL = "https://github.com/YOUR_GITHUB_USERNAME/YOUR_REPOSITORY/releases/latest/download/NetPrintAgentSetup.exe"
```

3. Save the secret and reboot the app. The Windows Agent download button will appear in **Live Wi-Fi Capture**.

## D. Windows prerequisites and install

The NetPrint installer bundles the local Python application and its Python dependencies. It does **not** redistribute Wireshark or the Npcap kernel driver. Those are third-party system components with their own installer and licence terms. The installer offers a checked-by-default optional task that uses Windows Package Manager (`winget`) to launch the official Wireshark installer interactively; when Windows Package Manager is unavailable, it opens the official download page.

For the Wireshark backend:

1. Run `NetPrintAgentSetup.exe`. Leave **Install Wireshark and Npcap from the official package** checked if you do not already have them.
2. In the Wireshark setup wizard, keep **Npcap** selected. If Wireshark is already installed without Npcap, modify/reinstall it with Npcap selected or install Npcap separately from <https://npcap.com/>.
3. Launch **NetPrint Local Capture Agent** from the Start Menu or desktop after setup finishes.
4. Approve the Windows UAC administrator prompt. The capture driver needs the relevant Windows permissions.
5. Keep the agent's console window open. It prints a random pairing token. Do not share this token.

For **Direct Scapy / Npcap**, Wireshark's GUI is not required, but Npcap is required. The agent detects Wireshark automatically when present, including registered custom install folders.

## E. Start a live capture

1. Open the deployed NetPrint HTTPS link in the same computer's Chrome or Edge browser.
2. Go to **Live Wi-Fi Capture**.
3. Paste the pairing token displayed in the local NetPrint Agent console, then click **Connect agent**.
4. If Chrome/Edge asks for Local Network Access, allow this site to connect to devices on your local network. The request is from the secure `https://` Streamlit page to the local `127.0.0.1` agent.
5. Choose **Wireshark / dumpcap** or **Direct Scapy / Npcap**.
6. Select the correct interface. On a Windows Mobile Hotspot lab, select the adapter that is actually carrying hotspot traffic (commonly a `Local Area Connection*` adapter, not necessarily the Wi-Fi client adapter).
7. Click **Start live capture**. Reconnect test devices to generate DHCP/ARP/mDNS evidence. Stop capture when finished.
8. **Open in Wireshark** launches Wireshark on the selected interface when the Wireshark backend is selected and Wireshark is installed.

The agent writes capture files and its pairing token under `%LOCALAPPDATA%\NetPrint`. It listens on loopback only; it is not a network server for other devices. The agent uses rules by default. To use a Random Forest model trained in the cloud app, download **Export trained model for Windows Agent** from the Upload PCAP page and copy `model.joblib` to `%LOCALAPPDATA%\NetPrint\models\model.joblib`, then restart the agent. Cloud and laptop model files are not synced automatically.

## Important capture limitations

- A normal Wi-Fi client adapter usually cannot see every other wireless client's unicast packets. Windows driver/adapter support for monitor mode varies. A Windows Mobile Hotspot or a mirrored switch port gives a better home-lab view.
- Promiscuous mode is not the same as monitor mode. NetPrint does not bypass Wi-Fi encryption.
- MAC randomization, encrypted DNS, TLS, QUIC, limited DHCP evidence and small training sets can reduce classification confidence.
- `unknown` means the MAC is not in the saved baseline; it does not mean malicious.
- Streamlit Community Cloud storage is ephemeral. The deployed app is suitable for a semester-project demonstration, but it is not a permanent database. Export important labels/results before the app restarts.

## Local development (optional)

```bash
python -m venv .venv
# Windows CMD:
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run streamlit_app.py
```

The original React/3D dashboard is still available for local use with its original FastAPI backend:

```bash
pip install -r requirements-agent.txt
python run.py
```

That original local dashboard runs at `http://127.0.0.1:8000`. The cloud app entrypoint is `streamlit_app.py`.
