# NetPrint — React 3D frontend + Streamlit hosting + Windows live-capture agent

## What changed in this build

The hosted app now renders the **original React + Three.js frontend** from `web/dist`, served by Streamlit static-file serving under `static/netprint/`. The Streamlit Python file is only a full-screen host shell; it no longer replaces the dashboard with Streamlit widgets.

The original React frontend is preserved. Its existing `/api/*` calls are redirected in the hosted static entry page to `http://127.0.0.1:8765`, where the local Windows agent runs the original FastAPI backend. The API is protected by the per-installation pairing token.

This means Sample Data, PCAP upload, the 3D overview, device inventory, alerts, privacy, training, Wireshark/dumpcap, and direct Scapy/Npcap capture all execute through the local agent on the user's computer. The Streamlit server does not access the visitor's Wi-Fi adapter.

## Deploy/update on Streamlit Community Cloud

1. Extract this ZIP.
2. Replace the files in your existing `hanzalamaw/netprint` GitHub repository with the extracted contents. Preserve the root layout; `streamlit_app.py` must remain in the repository root.
3. Ensure the new `static/netprint/index.html` and `static/netprint/assets/` folder are committed. These files are essential for the original 3D frontend.
4. Commit and push. Streamlit Community Cloud should redeploy automatically from `main`.
5. Keep the existing app URL and entrypoint `streamlit_app.py`.

Streamlit static serving must remain enabled in `.streamlit/config.toml`.

## Build the Windows installer

The GitHub Actions workflow `.github/workflows/build-windows-agent.yml` compiles `NetPrintAgent.exe` on a Windows runner and creates `NetPrintAgentSetup.exe`. It packages sample PCAPs and the original web build. The installer offers the official Wireshark/Npcap package as an optional prerequisite.

In GitHub, open **Actions → Build Windows NetPrint Agent**. When the run is green, open **Releases** and download `NetPrintAgentSetup.exe`.

The frontend's installer link points to:

`https://github.com/hanzalamaw/netprint/releases/latest/download/NetPrintAgentSetup.exe`

## How a user connects

1. Open the Streamlit-hosted NetPrint page on the Windows laptop.
2. Download and install NetPrint Agent; approve the Windows driver/UAC prompts as needed.
3. Launch NetPrint Agent and keep its console open. Copy the one-time pairing token shown there.
4. Paste the token into the connection panel in the hosted 3D dashboard.
5. Allow the browser's Local Network / Loopback permission if prompted.
6. Use Sample Data, File Capture, Live (Wireshark), or Live (Direct) from the original dashboard.

The token is stored in browser session storage for that tab. The API binds to `127.0.0.1` only and rejects unauthenticated `/api/*` requests.

## Local development

- Frontend: `cd web && npm install && npm run build`
- Backend: `python run.py` (default local API at `http://127.0.0.1:8000`)
- Hosted/local agent: `python agent_entry.py` (local agent at `http://127.0.0.1:8765`)

## Important capture limitations

- Live capture runs on the computer where NetPrint Agent is installed, not on Streamlit Cloud.
- Wireshark mode requires Wireshark/dumpcap and Npcap on Windows. Direct mode requires Npcap.
- The user must approve Npcap installation and Windows permissions. Installer does not silently install the capture driver.
- Normal Wi-Fi client mode may not expose other clients' unicast traffic. A Windows Mobile Hotspot or mirrored switch port can provide better lab visibility.
- Capture only networks you own or are authorized to test. NetPrint fingerprints observable metadata; it does not decrypt TLS or inspect encrypted payloads.

## Runtime data

Agent capture files, labels, model, baseline, and token are stored under `%LOCALAPPDATA%\NetPrint` on Windows. Sample PCAPs are bundled read-only. Streamlit Cloud is only used to host the frontend shell and static assets; it is not used as a database.
