"""NetPrint cloud dashboard: sample data, PCAP upload analysis, and local-agent live capture.

Live capture is performed by the user's installed Windows agent, never by Streamlit Cloud.
"""
from __future__ import annotations

import hashlib
import os
import tempfile
import uuid
from pathlib import Path

import pandas as pd
import streamlit as st

# Use the app container's temporary writable area for model/label/cache files.
# Streamlit Community Cloud storage is ephemeral; no database is required.
os.environ.setdefault("NETPRINT_DATA_DIR", str(Path(tempfile.gettempdir()) / "netprint_streamlit_runtime"))

from fp import config as C
from fp import model as M
from fp.cache import cached_extract
from fp.extract import extract_many
from fp.model import train as train_model
from fp.pipeline import load_labels
from server import make_payload, upsert_label

st.set_page_config(page_title="NetPrint | Network Fingerprinter", page_icon="📡", layout="wide")

st.markdown(
    """
    <style>
      .block-container {padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1500px;}
      .np-hero {padding: 1.2rem 1.5rem; border: 1px solid rgba(128,145,170,.28); border-radius: 18px;
        background: linear-gradient(120deg, rgba(23,37,61,.96), rgba(25,46,75,.82)); color: #f7f9fc; margin-bottom: 1rem;}
      .np-hero h1 {margin: 0 0 .25rem 0; font-size: 2rem;}
      .np-hero p {margin: 0; color: #c2cede;}
      .np-note {padding: .8rem 1rem; border-radius: 12px; background: rgba(50,110,170,.08);
        border: 1px solid rgba(70,130,190,.25); margin: .5rem 0 1rem 0;}
      .np-muted {color: #77849a; font-size: .9rem;}
      div[data-testid="stMetric"] {border: 1px solid rgba(128,145,170,.22); padding: .8rem 1rem; border-radius: 13px;}
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    '<div class="np-hero"><h1>NetPrint</h1><p>Home-Lab Network Fingerprinter · Computer Networks · CSC 319</p></div>',
    unsafe_allow_html=True,
)

with st.sidebar:
    st.markdown("## Workspace")
    page = st.radio("Choose a mode", ["Sample Demo", "Upload PCAP", "Live Wi-Fi Capture"], index=0)
    threshold = st.slider("Classification confidence threshold", 0.20, 0.90, C.DEFAULT_THRESHOLD, 0.05)
    st.divider()
    st.caption("Capture only on networks you own or have permission to test.")
    st.caption("NetPrint analyses observable packet metadata. It does not decrypt traffic or inspect encrypted payloads.")


def show_payload(payload: dict, *, source: str, paths: list[Path] | None = None, allow_training: bool = False):
    stats = payload.get("stats", {})
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Devices", stats.get("devices", 0))
    k2.metric("Known", stats.get("known", 0))
    k3.metric("Unknown alerts", stats.get("unknown", 0))
    k4.metric("Uncertain", stats.get("uncertain", 0))
    k5.metric("Packets", f"{stats.get('packets', 0):,}")
    k6.metric("Avg. privacy score", stats.get("avg_privacy", 0))

    devices = payload.get("devices", [])
    if not devices:
        st.info("No devices were extracted from this capture. Try another PCAP or capture more network activity.")
        return

    st.subheader("Device inventory")
    df = pd.DataFrame([
        {
            "Device": d.get("name", "Unknown"),
            "MAC": d.get("mac", ""),
            "Vendor": d.get("vendor") or "Unknown",
            "Category": d.get("category", "uncertain"),
            "Best guess": d.get("best_guess", ""),
            "Confidence": round(float(d.get("confidence", 0)) * 100, 1),
            "Packets": d.get("packets", 0),
            "Randomized MAC": bool(d.get("randomized", False)),
            "Privacy score": d.get("privacy", {}).get("privacy_score", 0),
        }
        for d in devices
    ])
    st.dataframe(df, use_container_width=True, hide_index=True)

    left, right = st.columns([1.05, 1])
    with left:
        st.subheader("Classification distribution")
        counts = df["Category"].value_counts().rename_axis("Category").to_frame("Devices")
        st.bar_chart(counts)
    with right:
        st.subheader("Unknown-device alerts")
        alerts = payload.get("alerts", [])
        if alerts:
            st.dataframe(pd.DataFrame(alerts), use_container_width=True, hide_index=True)
        else:
            st.caption("No unknown-device alerts were generated from the current baseline.")

    st.subheader("Privacy exposure scorecard")
    privacy_df = pd.DataFrame([
        {"Device": d.get("name", "Unknown"), "Score": d.get("privacy", {}).get("privacy_score", 0),
         "Band": d.get("privacy", {}).get("privacy_band", "Low"),
         "Encrypted packets": d.get("privacy", {}).get("encrypted_pkts", 0),
         "Unencrypted packets": d.get("privacy", {}).get("unencrypted_pkts", 0),
         "Unique domains": d.get("privacy", {}).get("unique_domains", 0)}
        for d in devices
    ])
    st.dataframe(privacy_df, use_container_width=True, hide_index=True)
    st.caption("Privacy score is a heuristic based on observable metadata, not proof of data leakage.")

    with st.expander("Inspect device evidence and label devices"):
        for d in devices:
            with st.container(border=True):
                st.markdown(f"**{d.get('name', 'Unknown')}** · `{d.get('mac', '')}`")
                st.caption(f"Vendor: {d.get('vendor') or 'Unknown'} · TTL: {d.get('ttl') or 'Unknown'} · IPs: {', '.join(d.get('ips', [])) or 'Unknown'}")
                f = d.get("features", {})
                st.write({"DHCP hostname": f.get("hostname"), "DHCP vendor class": f.get("vendor_class"),
                          "mDNS": f.get("mdns"), "SSDP": f.get("ssdp"), "Reasons": d.get("reasons", [])})
                if allow_training and source == "captures":
                    c1, c2, c3 = st.columns([1.2, 1.5, 1])
                    label_name = c1.text_input("Device name", value=d.get("name", ""), key=f"name_{d['mac']}")
                    opts = ["", *C.CATEGORIES]
                    current = d.get("true_label", "")
                    label_category = c2.selectbox("Ground-truth category", opts,
                        index=opts.index(current) if current in opts else 0, key=f"cat_{d['mac']}")
                    if c3.button("Save label", key=f"save_{d['mac']}", use_container_width=True):
                        if not label_category:
                            st.error("Choose a ground-truth category before saving.")
                        else:
                            upsert_label(C.LABELS_PATH, d["mac"], label_name, label_category)
                            st.session_state.pop("upload_signature", None)
                            st.success("Label saved to the current app session.")

    if allow_training and paths:
        st.divider()
        st.subheader("Train the classifier")
        st.caption("Label at least two device categories using real captures. Streamlit Cloud storage is temporary; export your labels if you need to keep them.")
        labels, _ = load_labels(C.LABELS_PATH)
        labels = {mac: category for mac, category in labels.items() if category in C.CATEGORIES}
        if C.LABELS_PATH.exists():
            st.download_button("Export labels.csv", C.LABELS_PATH.read_bytes(), file_name="labels.csv", mime="text/csv")
        if st.button("Train Random Forest + rules", type="primary", disabled=not bool(labels)):
            with st.spinner("Extracting capture features and training the model…"):
                try:
                    recs = extract_many(paths)
                    ev = train_model(recs, labels, threshold=threshold)
                    st.success(f"Training completed. {ev.get('n_records', 0)} labeled records across {ev.get('n_devices', 0)} devices.")
                    if "accuracy_hybrid" in ev:
                        st.metric("Hybrid validation accuracy", f"{ev['accuracy_hybrid']:.1%}")
                        st.json({k: ev[k] for k in ("method", "classes", "class_counts", "accuracy_hybrid", "accuracy_ml_only", "accuracy_rules_only", "uncertain_rate") if k in ev})
                    else:
                        st.warning(ev.get("warning", "More capture sessions are needed for validation."))
                    # The local Windows agent has its own data directory; export the trained model
                    # so it can be copied there when live classification should use the ML layer.
                    if C.MODEL_PATH.exists():
                        st.download_button("Export trained model for Windows Agent", C.MODEL_PATH.read_bytes(),
                                           file_name="model.joblib", mime="application/octet-stream")
                except Exception as exc:  # show actionable library/data errors
                    st.error(f"Training failed: {exc}")
        elif not labels:
            st.info("No saved device labels yet. Expand a device above and assign its real category first.")

    if payload.get("model") == "rules":
        st.info("Rules-only mode is active. Train with labeled real captures to enable the Random Forest + rules hybrid model.")
    st.caption("A randomized/private MAC can make one physical device appear as a new device. Unknown does not automatically mean malicious.")


if page == "Sample Demo":
    st.markdown("### Synthetic sample mode")
    st.markdown('<div class="np-note">This bundled data is synthetic. It demonstrates the pipeline and dashboard; do not report its scores as real-world accuracy.</div>', unsafe_allow_html=True)
    sample_paths = sorted((C.SAMPLE_DIR / "captures").glob("*.pcap"))
    new_device = C.SAMPLE_DIR / "new_device_session.pcap"
    if new_device.exists():
        sample_paths.append(new_device)
    if st.button("Load sample analysis", type="primary") or "sample_payload" not in st.session_state or st.session_state.get("sample_threshold") != threshold:
        with st.spinner("Reading bundled sample captures…"):
            try:
                recs = [r for path in sample_paths for r in cached_extract(path)]
                st.session_state["sample_payload"] = make_payload("sample", recs, threshold,
                    files=[{"name": p.name, "size": p.stat().st_size} for p in sample_paths])
                st.session_state["sample_threshold"] = threshold
            except Exception as exc:
                st.error(f"Could not load bundled sample captures: {exc}")
    payload = st.session_state.get("sample_payload")
    if payload:
        show_payload(payload, source="sample", allow_training=False)

elif page == "Upload PCAP":
    st.markdown("### Analyse a Wireshark capture")
    st.write("Upload one or more `.pcap`, `.pcapng` or `.cap` files. The uploaded capture is analysed by the Python fingerprinting engine running with this Streamlit app.")
    uploaded = st.file_uploader("Choose capture files", type=["pcap", "pcapng", "cap"], accept_multiple_files=True)
    if uploaded:
        session_id = st.session_state.setdefault("upload_session_id", uuid.uuid4().hex)
        folder = Path(tempfile.gettempdir()) / "netprint_streamlit" / session_id
        folder.mkdir(parents=True, exist_ok=True)
        paths: list[Path] = []
        signature_parts = []
        for item in uploaded:
            blob = item.getvalue()
            digest = hashlib.sha256(blob).hexdigest()[:16]
            safe_name = Path(item.name).name
            path = folder / f"{digest}_{safe_name}"
            if not path.exists() or path.stat().st_size != len(blob):
                path.write_bytes(blob)
            paths.append(path)
            signature_parts.append(f"{item.name}:{len(blob)}:{digest}")
        signature = "|".join(signature_parts) + f"|thr={threshold:.2f}"
        if st.session_state.get("upload_signature") != signature:
            with st.spinner("Extracting packet metadata and classifying devices…"):
                try:
                    recs = [r for p in paths for r in cached_extract(p)]
                    st.session_state["upload_payload"] = make_payload("captures", recs, threshold,
                        files=[{"name": Path(p.name).name, "size": p.stat().st_size} for p in paths])
                    st.session_state["upload_signature"] = signature
                    st.session_state["upload_paths"] = [str(p) for p in paths]
                except Exception as exc:
                    st.error(f"Could not parse the uploaded capture: {exc}")
        payload = st.session_state.get("upload_payload")
        if payload:
            st.success(f"Analysed {len(uploaded)} capture file(s).")
            show_payload(payload, source="captures", paths=[Path(p) for p in st.session_state.get("upload_paths", [])], allow_training=True)
    else:
        st.info("No capture uploaded yet. You can save a capture in Wireshark using File → Save As, then upload it here.")

else:
    st.markdown("### Live Wi-Fi capture from your Windows laptop")
    st.markdown(
        '<div class="np-note"><b>How it works:</b> Streamlit hosts this page. The NetPrint Agent on your Windows 10/11 laptop talks to your browser over localhost and runs the capture locally. The cloud server does not and cannot capture the visitor’s Wi-Fi adapter.</div>',
        unsafe_allow_html=True,
    )
    download_url = os.environ.get("NETPRINT_AGENT_DOWNLOAD_URL", "").strip()
    if not download_url:
        try:
            download_url = str(st.secrets.get("NETPRINT_AGENT_DOWNLOAD_URL", "")).strip()
        except Exception:
            download_url = ""
    c1, c2 = st.columns([1, 2])
    with c1:
        if download_url:
            st.link_button("⬇ Download NetPrint Agent for Windows", download_url, type="primary", use_container_width=True)
        else:
            st.button("⬇ Windows Agent download link not configured", disabled=True, use_container_width=True)
    with c2:
        st.caption("The Windows installer is built by the included GitHub Actions workflow. After the first Release is created, set the Streamlit secret NETPRINT_AGENT_DOWNLOAD_URL to its download URL (instructions in README).")

    live_capture_html = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;color:#e8eef7;background:#0c1423}
.wrap{border:1px solid #2b3c55;border-radius:16px;padding:18px;background:#101c2e}.head{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap}
h2{font-size:18px;margin:0}.muted{color:#a5b4c8}.row{display:flex;gap:10px;align-items:end;flex-wrap:wrap;margin:14px 0}
.field{display:flex;flex-direction:column;gap:5px;flex:1;min-width:170px}label{font-size:12px;color:#9eafc6}input,select{background:#0b1422;border:1px solid #344862;color:#f4f7fb;border-radius:9px;padding:10px;min-height:39px;width:100%}
button{border:0;border-radius:9px;padding:10px 14px;font-weight:650;background:#2563eb;color:#fff;cursor:pointer}button.alt{background:#26374d}button.stop{background:#b42336}button:disabled{opacity:.45;cursor:not-allowed}
.status{padding:9px 12px;border-radius:9px;background:#1d2b40;color:#c9d5e5;margin:12px 0}.status.ok{background:#123b31;color:#a7f3d0}.status.bad{background:#48202b;color:#fecdd3}
.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin:14px 0}.card{padding:12px;border:1px solid #2a3c54;border-radius:11px;background:#132138}.card b{display:block;font-size:21px}.card span{font-size:12px;color:#9fb0c7}
.tablewrap{overflow:auto;border:1px solid #2b3c55;border-radius:10px}table{border-collapse:collapse;width:100%;min-width:700px;font-size:12px}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #26374d}th{color:#a9b8ce;background:#16253b}tr:last-child td{border-bottom:0}.badge{padding:3px 7px;border-radius:99px;background:#223b5b;color:#c9ddff;white-space:nowrap}
@media(max-width:650px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.wrap{padding:12px}}
</style></head><body><div class="wrap">
<div class="head"><div><h2>NetPrint Local Capture Agent</h2><div class="muted">Capture runs on this laptop · Windows 10 / 11</div></div><span class="badge" id="agentver">Agent not connected</span></div>
<div class="row"><div class="field" style="flex:2"><label>PAIRING TOKEN (shown in the NetPrint Agent console window)</label><input id="token" type="password" autocomplete="off" placeholder="Paste the local agent token here"></div><button id="connect">Connect agent</button></div>
<div id="status" class="status">Start the NetPrint Agent on your laptop, then enter its pairing token.</div>
<div class="row"><div class="field"><label>CAPTURE BACKEND</label><select id="backend"><option value="wireshark">Wireshark / dumpcap</option><option value="direct">Direct Scapy / Npcap</option></select></div>
<div class="field" style="flex:2"><label>NETWORK INTERFACE</label><select id="iface"><option value="">Connect to load interfaces</option></select></div>
<button class="alt" id="refresh" disabled>Refresh adapters</button></div>
<div class="row"><button id="start" disabled>● Start live capture</button><button id="stop" class="stop" disabled>■ Stop</button><button id="clear" class="alt" disabled>Clear session</button><button id="openws" class="alt" disabled>Open in Wireshark</button><button id="trust" class="alt" disabled>Trust current devices</button></div>
<div class="cards"><div class="card"><b id="pps">0</b><span>Packets / second</span></div><div class="card"><b id="total">0</b><span>Packets captured</span></div><div class="card"><b id="devicecount">0</b><span>Devices observed</span></div><div class="card"><b id="elapsed">0s</b><span>Capture duration</span></div></div>
<div class="muted" id="pcap" style="margin:5px 0 12px">No capture file created yet.</div>
<h3 style="font-size:15px;margin:16px 0 8px">Live device fingerprinting</h3><div class="tablewrap"><table><thead><tr><th>Device</th><th>MAC</th><th>Category</th><th>Confidence</th><th>Packets</th><th>Vendor</th><th>Privacy</th></tr></thead><tbody id="devices"><tr><td colspan="7" class="muted">Connect the agent to begin.</td></tr></tbody></table></div>
<h3 style="font-size:15px;margin:16px 0 8px">Capture events</h3><div id="events" class="muted">No events yet.</div>
<p class="muted" style="font-size:11px;margin:16px 0 0">Only capture networks you own or have permission to test. Use the Windows hotspot or a mirrored port to observe other devices. Normal Wi-Fi client mode often cannot see other clients’ unicast traffic.</p>
</div>
<script>
(() => {
 const BASE='http://127.0.0.1:8765'; const THRESHOLD=0.45; let token='', connected=false, timer=null, latest=null;
 const el=id=>document.getElementById(id), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 function status(msg,kind=''){el('status').className='status '+kind;el('status').textContent=msg;}
 async function request(path,opts={}){const r=await fetch(BASE+path,{...opts,targetAddressSpace:'loopback',cache:'no-store',headers:{'Content-Type':'application/json','X-NetPrint-Token':token,...(opts.headers||{})}});let data;try{data=await r.json()}catch{data={detail:r.statusText}}if(!r.ok)throw new Error(data.detail||data.message||r.statusText);return data;}
 function enable(on){['refresh','start','stop','clear','trust'].forEach(id=>el(id).disabled=!on);el('openws').disabled=!on||el('backend').value!=='wireshark';}
 async function loadInterfaces(){const mode=el('backend').value;const list=await request('/interfaces?backend='+mode);el('iface').innerHTML='';list.forEach(x=>{const o=document.createElement('option');o.value=x.name;o.textContent=(x.recommended?'★ ':'')+x.description+' ['+x.name+']'+(x.ip?' · '+x.ip:'');el('iface').appendChild(o)});if(!list.length)el('iface').innerHTML='<option value="">No interfaces found</option>';}
 async function connect(){token=el('token').value.trim();if(!token){status('Paste the pairing token printed by NetPrint Agent.','bad');return;}try{const h=await fetch(BASE+'/health',{targetAddressSpace:'loopback',cache:'no-store'});if(!h.ok)throw new Error('Local agent health check failed.');const info=await h.json();await loadInterfaces();connected=true;el('agentver').textContent='Connected · v'+info.version;enable(true);status('Connected to the local agent. Select your Wi-Fi / hotspot interface and start capture.','ok');await poll();}catch(e){connected=false;enable(false);el('agentver').textContent='Agent not connected';status(e.message+' Check that NetPrint Agent is running and that the browser is allowed to access local network devices.','bad');}}
 function render(data){latest=data;const live=data.live||{},stats=data.stats||{};el('pps').textContent=live.pps??0;el('total').textContent=Number(live.total||0).toLocaleString();el('devicecount').textContent=stats.devices??0;el('elapsed').textContent=(live.elapsed??0)+'s';el('pcap').textContent=live.pcap?'Saved locally: '+live.pcap:'Capture file saving is disabled or not started.';
 const rows=(data.devices||[]).filter(d=>d.category!=='router/infra').map(d=>`<tr><td>${esc(d.name)}</td><td>${esc(d.mac)}</td><td><span class="badge">${esc(d.category)}</span></td><td>${Math.round((d.confidence||0)*100)}%</td><td>${Number(d.packets||0).toLocaleString()}</td><td>${esc(d.vendor||'Unknown')}</td><td>${esc(d.privacy?.privacy_band||'—')} · ${esc(d.privacy?.privacy_score??0)}</td></tr>`).join('');el('devices').innerHTML=rows||'<tr><td colspan="7" class="muted">No device packets observed yet. Reconnect devices to generate DHCP / ARP / mDNS evidence.</td></tr>';
 const events=live.events||[];el('events').innerHTML=events.length?events.slice(0,12).map(x=>`<div style="padding:5px 0;border-bottom:1px solid #26374d">${esc(x.t)}s · ${esc(x.text)}</div>`).join(''):'No events yet.';
 if(live.error)status(live.error,'bad');else if(live.running)status('LIVE CAPTURE RUNNING · '+(live.backend==='wireshark'?'Wireshark / dumpcap':'Direct Npcap / Scapy'),'ok');else status('Agent connected. Capture is stopped.','ok');el('stop').disabled=!live.running;el('start').disabled=!!live.running||!connected;}
 async function poll(){if(!connected)return;try{const d=await request('/live/state?threshold='+THRESHOLD.toFixed(2));render(d)}catch(e){status(e.message,'bad')}}
 async function action(path,body={}){try{const d=await request(path,{method:'POST',body:JSON.stringify(body)});if(path==='/live/start')status('Capture starting…','ok');else await poll();return d}catch(e){status(e.message,'bad');}}
 el('connect').addEventListener('click',connect);el('refresh').addEventListener('click',()=>loadInterfaces().then(()=>status('Adapter list refreshed.','ok')).catch(e=>status(e.message,'bad')));
 el('backend').addEventListener('change',async()=>{if(!connected)return;try{await loadInterfaces();el('openws').disabled=el('backend').value!=='wireshark';status('Adapter list refreshed for the selected backend.','ok')}catch(e){status(e.message,'bad')}});
 el('start').addEventListener('click',()=>{const iface=el('iface').value;if(!iface){status('Select a network interface first.','bad');return;}action('/live/start',{iface,backend:el('backend').value,save:true}).then(()=>poll())});
 el('stop').addEventListener('click',()=>action('/live/stop'));el('clear').addEventListener('click',()=>action('/live/clear'));
 el('trust').addEventListener('click',()=>action('/live/trust').then(()=>status('Current devices added to the local trusted baseline.','ok')));
 el('openws').addEventListener('click',()=>action('/open-wireshark',{iface:el('iface').value}));
 el('backend').addEventListener('change',()=>{el('openws').disabled=!connected||el('backend').value!=='wireshark'});
 try{navigator.permissions?.query({name:'loopback-network'}).then(p=>{if(p.state==='denied')status('Browser permission for Loopback Network is denied. Open this site’s browser permissions and change Loopback Network to Allow.','bad');}).catch(()=>{});}catch(e){}
 timer=setInterval(poll,1600);window.addEventListener('beforeunload',()=>{if(timer)clearInterval(timer)});
})();
</script></body></html>"""
    live_capture_html = live_capture_html.replace("const THRESHOLD=0.45;", f"const THRESHOLD={threshold:.2f};")
    st.iframe(live_capture_html, height=850)
    st.caption("If the browser blocks the localhost connection, allow Loopback Network / Local Network Access for this Streamlit site in Chrome/Edge. The pairing token is stored on your laptop in your user profile; do not share it.")

st.divider()
st.caption("NetPrint · CSC 319 Computer Networks · Metadata-based device fingerprinting · Authorized home-lab use only")
