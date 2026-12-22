import React, { useCallback, useEffect, useRef, useState } from "react";
import Scene from "./Scene.jsx";
import { api, CAT, CAT_LABEL, fmtBytes, fmtTime } from "./api.js";

const col = (c) => CAT[c] || CAT.uncertain;
const bandCol = (b) => (b === "Low" ? "#34d399" : b === "Medium" ? "#fbbf24" : "#ef4444");

function Ring({ value, size = 64, color, label, sub }) {
  const r = size / 2 - 6, c = 2 * Math.PI * r;
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
      <circle cx={size / 2} cy={size / 2} r={r} stroke="rgba(255,255,255,.1)" strokeWidth="6" fill="none" />
      <circle cx={size / 2} cy={size / 2} r={r} stroke={color} strokeWidth="6" fill="none" strokeLinecap="round"
        strokeDasharray={`${c * Math.min(1, value)} ${c}`} transform={`rotate(-90 ${size / 2} ${size / 2})`} style={{ transition: "stroke-dasharray .8s" }} />
      <text x="50%" y={sub ? "47%" : "54%"} textAnchor="middle" fill="#fff" fontSize={size / 4.2} fontWeight="700">{label}</text>
      {sub && <text x="50%" y="66%" textAnchor="middle" fill="#8b9ab3" fontSize={size / 7.5}>{sub}</text>}
    </svg>
  );
}
const Spark = ({ data, color, h = 44 }) => {
  if (!data?.length) return null;
  const m = Math.max(...data, 1), w = 300;
  const pts = data.map((v, i) => `${(i / Math.max(1, data.length - 1)) * w},${h - (v / m) * (h - 4) - 2}`).join(" ");
  return (<svg viewBox={`0 0 ${w} ${h}`} width="100%" height={h} preserveAspectRatio="none">
    <polyline points={`0,${h} ${pts} ${w},${h}`} fill={color + "22"} stroke="none" />
    <polyline points={pts} fill="none" stroke={color} strokeWidth="2" /></svg>);
};
const Bars = ({ items, color, max }) => {
  const m = max || Math.max(1, ...items.map((i) => i[1]));
  return items.map(([k, v]) => (<div key={k} style={{ marginBottom: 7 }}>
    <div className="row" style={{ border: 0, padding: "0 0 3px" }}><span className="mono" style={{ color: "#cbd5e1" }}>{k}</span><span>{v}</span></div>
    <div className="bar"><i style={{ width: (v / m) * 100 + "%", background: color }} /></div></div>));
};

function DeviceCard({ d, cats, onSave, source }) {
  const [name, setName] = useState(d.name), [cat, setCat] = useState(d.true_label || (d.category in CAT && d.category !== "uncertain" && d.category !== "router/infra" ? d.category : ""));
  useEffect(() => { setName(d.named ? d.name : ""); setCat(d.true_label || (["smartphone", "laptop", "smart_tv", "iot"].includes(d.category) ? d.category : "")); }, [d.mac]);
  const c = col(d.category), f = d.features;
  return (
    <div className="fade">
      <div className="card" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 14, alignItems: "center" }}>
          <Ring value={d.confidence} color={c} label={Math.round(d.confidence * 100) + "%"} sub="confidence" size={78} />
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: 17, fontWeight: 700, overflow: "hidden", textOverflow: "ellipsis" }}>{d.name}</div>
            <span className="chip c" style={{ color: c }}>{CAT_LABEL[d.category]}</span>
            {d.category === "uncertain" && <span className="chip">{d.kind ? "likely " + CAT_LABEL[d.kind] : "identifying…"}</span>}
            {d.first_seen_s != null && <span className="chip">joined at {d.first_seen_s}s</span>}
            {d.identified_s != null && <span className="chip" style={{ color: "#34d399" }}>identified in {d.identified_s}s</span>}
            {d.known ? <span className="chip" style={{ color: "#34d399" }}>● known</span> : <span className="chip" style={{ color: "#fbbf24" }}>○ not in baseline</span>}
          </div>
        </div>
        <div style={{ marginTop: 10 }}>{d.reasons.map((r, i) => <span className="chip" key={i}>{r}</span>)}</div>
      </div>
      <div className="card" style={{ marginBottom: 12 }}>
        <h3>Identity</h3>
        {[["MAC", d.mac], ["Vendor", d.vendor || (d.randomized ? "hidden (randomized MAC)" : "unknown")], ["IP", d.ips.join(", ") || "-"],
          ["Initial TTL", d.ttl ?? "-"], ["Packets / data", `${d.packets.toLocaleString()} · ${fmtBytes(d.bytes)}`],
          ["ML vs rules", d.ml_conf != null ? `${Math.round(d.ml_conf * 100)}% / ${Math.round((d.rule_conf || 0) * 100)}%` : "rules only"]].map(([k, v]) =>
          <div className="row" key={k}><span>{k}</span><span className="mono">{String(v)}</span></div>)}
        <div style={{ marginTop: 8 }}><Spark data={d.activity} color={c} /></div>
      </div>
      {d.category !== "router/infra" && (
        <div className="card" style={{ marginBottom: 12 }}>
          <h3>Name &amp; label this device</h3>
          <input className="inp" placeholder="e.g. Hanzala iPhone" value={name} onChange={(e) => setName(e.target.value)} />
          <select className="inp" value={cat} onChange={(e) => setCat(e.target.value)}>
            <option value="">category (ground truth, for training)</option>
            {cats.map((x) => <option key={x} value={x}>{CAT_LABEL[x]}</option>)}
          </select>
          <button className="btn" onClick={() => onSave({ source, mac: d.mac, name, category: cat, known: true })}>Save &amp; mark as known</button>
        </div>)}
      <div className="card">
        <h3>Fingerprint signals</h3>
        {f.hostname && <div className="row"><span>DHCP hostname</span><span className="mono">{f.hostname}</span></div>}
        {f.vendor_class && <div className="row"><span>DHCP vendor class</span><span className="mono">{f.vendor_class}</span></div>}
        {f.opt55?.length > 0 && <div className="row"><span>DHCP opt 55</span><span className="mono">{f.opt55.join(",")}</span></div>}
        {f.mdns.length > 0 && <div style={{ margin: "8px 0" }}><span style={{ color: "#8b9ab3" }}>mDNS advertises</span><br />{f.mdns.map((x) => <span className="chip" key={x}>{x}</span>)}</div>}
        {f.ssdp.length > 0 && <div style={{ margin: "8px 0" }}><span style={{ color: "#8b9ab3" }}>SSDP</span><br />{f.ssdp.map((x) => <span className="chip" key={x}>{x}</span>)}</div>}
        <div style={{ marginTop: 8 }}>{Object.entries(f.proto).filter(([, v]) => v).map(([k, v]) => <span className="chip" key={k}>{k.toUpperCase()} {v.toLocaleString()}</span>)}</div>
        {f.dns.length > 0 && <><h3 style={{ marginTop: 14 }}>Top DNS names</h3><Bars items={f.dns.slice(0, 8)} color={c} /></>}
      </div>
    </div>
  );
}

function Overview({ data, sel, setSel, save, source, trust }) {
  const clients = data.devices.filter((d) => d.category !== "router/infra");
  const gw = data.devices.find((d) => d.category === "router/infra");
  const d = data.devices.find((x) => x.mac === sel);
  const counts = {}; clients.forEach((x) => (counts[x.category] = (counts[x.category] || 0) + 1));
  const stageRef = useRef(), [full, setFull] = useState(false);
  useEffect(() => {
    const h = () => setFull(document.fullscreenElement === stageRef.current);
    document.addEventListener("fullscreenchange", h);
    return () => document.removeEventListener("fullscreenchange", h);
  }, []);
  const toggleFull = () => (document.fullscreenElement ? document.exitFullscreen() : stageRef.current?.requestFullscreen?.());
  return (
    <>
      {data.stats.baseline === 0 && clients.length > 0 && (
        <div className="banner"><span style={{ fontSize: 22 }}>🛡️</span><div style={{ flex: 1 }}><b>No baseline yet.</b> Tell NetPrint which devices are yours so it can flag strangers. Capture while only your own devices are online, then trust them.</div>
          <button className="btn" onClick={trust}>Trust all current devices</button></div>)}
      <div className="grid2">
        <div className="card stage" ref={stageRef}>
          <Scene devices={data.devices} gatewayName={gw?.name} selected={sel} onSelect={setSel} alerts={data.alerts} />
          <button className="fsbtn" onClick={toggleFull} title="Toggle full screen (Esc to exit)">{full ? "✕ Exit full screen" : "⛶ Full screen"}</button>
          {full && d && (
            <div className="fs-panel">
              <button className="x" onClick={() => setSel(null)} title="Close">✕</button>
              <DeviceCard d={d} cats={data.categories} onSave={save} source={source} />
            </div>)}
          <div className="hint">drag · scroll · click a node</div>
          <div className="legend">{Object.keys(CAT).map((k) => <span key={k}><i className="dot" style={{ background: CAT[k] }} />{CAT_LABEL[k]}</span>)}<span><i className="dot" style={{ background: "#ef4444" }} />Unknown</span></div>
        </div>
        <div style={{ overflow: "auto", maxHeight: "calc(100vh - 250px)" }}>
          {d ? <DeviceCard d={d} cats={data.categories} onSave={save} source={source} /> : (
            <div className="card fade">
              <h3>Device mix</h3>
              {Object.keys(counts).length === 0 && <div style={{ color: "#8b9ab3" }}>No client devices found. Capture on the hotspot adapter and reconnect devices so DHCP is recorded.</div>}
              {Object.entries(counts).map(([k, v]) => <div key={k} style={{ marginBottom: 10 }}>
                <div className="row" style={{ border: 0 }}><span style={{ color: col(k) }}>{CAT_LABEL[k]}</span><span>{v}</span></div>
                <div className="bar"><i style={{ width: (v / clients.length) * 100 + "%", background: col(k) }} /></div></div>)}
              <h3 style={{ marginTop: 18 }}>Insights</h3>
              {gw && <div className="chip">Gateway detected: {gw.ips[0]}</div>}
              <div className="chip">{clients.filter((x) => x.randomized).length} of {clients.length} use randomized MACs</div>
              {data.alerts.length > 0 && <div className="chip" style={{ color: "#ef4444" }}>{data.alerts.length} unknown device(s)</div>}
              <div className="chip">Model: {data.model === "hybrid" ? "rules + ML" : "rules only (train for hybrid)"}</div>
            </div>)}
        </div>
      </div>
    </>
  );
}

function Devices({ data, sel, setSel, save, source }) {
  const d = data.devices.find((x) => x.mac === sel);
  return (
    <div className="grid2">
      <div className="card" style={{ overflow: "auto" }}>
        <table><thead><tr><th>Device</th><th>Category</th><th>Confidence</th><th>Vendor</th><th>MAC</th><th>Privacy</th></tr></thead><tbody>
          {data.devices.map((x) => (
            <tr key={x.mac} className={"r" + (x.mac === sel ? " sel" : "")} onClick={() => setSel(x.mac)}>
              <td><b>{x.name}</b><br /><span style={{ color: "#8b9ab3", fontSize: 12 }}>{x.ips[0]} {x.randomized && "· randomized MAC"}</span></td>
              <td><span className="chip c" style={{ color: col(x.category) }}>{x.category === "uncertain" && x.kind ? "likely " + CAT_LABEL[x.kind] : CAT_LABEL[x.category]}</span></td>
              <td style={{ width: 130 }}><div className="bar"><i style={{ width: x.confidence * 100 + "%", background: col(x.category) }} /></div><span style={{ fontSize: 11, color: "#8b9ab3" }}>{Math.round(x.confidence * 100)}%</span></td>
              <td>{x.vendor || "-"}</td><td className="mono">{x.mac}</td>
              <td>{x.category !== "router/infra" && <span style={{ color: bandCol(x.privacy.privacy_band) }}>{x.privacy.privacy_band} · {x.privacy.privacy_score}</span>}</td>
            </tr>))}
        </tbody></table>
      </div>
      <div style={{ overflow: "auto", maxHeight: "calc(100vh - 220px)" }}>{d ? <DeviceCard d={d} cats={data.categories} onSave={save} source={source} /> : <div className="card" style={{ color: "#8b9ab3" }}>Select a device</div>}</div>
    </div>
  );
}

function Alerts({ data, save, source, trust }) {
  if (!data.stats.baseline) return <div className="banner"><span style={{ fontSize: 22 }}>🛡️</span><div style={{ flex: 1 }}>Alerts need a baseline of known devices first.</div><button className="btn" onClick={trust}>Trust all current devices</button></div>;
  if (!data.alerts.length) return <div className="card" style={{ textAlign: "center", padding: 50 }}><div style={{ fontSize: 40 }}>✅</div><h2 style={{ margin: "8px 0" }}>All clear</h2><span style={{ color: "#8b9ab3" }}>Every device in these captures is in your baseline.</span></div>;
  return (<div className="cards">{data.alerts.map((a) => (
    <div className="card fade" key={a.mac} style={{ borderColor: "rgba(239,68,68,.5)" }}>
      <div style={{ display: "flex", justifyContent: "space-between" }}><b style={{ fontSize: 16 }}>🚨 {a.name}</b><span className="chip c" style={{ color: col(a.category) }}>{CAT_LABEL[a.category]} · {Math.round(a.confidence * 100)}%</span></div>
      <div className="row"><span>MAC</span><span className="mono">{a.mac}</span></div>
      <div className="row"><span>First seen</span><span>{a.delay_s}s after capture start ({a.capture})</span></div>
      {a.randomized && <div style={{ color: "#fbbf24", margin: "8px 0" }}>Randomized MAC: could be a known phone that rotated its address.</div>}
      <div>{a.reasons.map((r, i) => <span className="chip" key={i}>{r}</span>)}</div>
      <button className="btn" style={{ marginTop: 10 }} onClick={() => save({ source, mac: a.mac, name: a.name, category: "", known: true })}>It's mine: approve</button>
    </div>))}</div>);
}

function Privacy({ data }) {
  const clients = data.devices.filter((d) => d.category !== "router/infra");
  if (!clients.length) return <div className="card">No client devices yet.</div>;
  return (<div className="cards">{clients.map((d) => { const p = d.privacy, tot = p.encrypted_pkts + p.unencrypted_pkts || 1; return (
    <div className="card fade" key={d.mac}>
      <div style={{ display: "flex", gap: 14, alignItems: "center", marginBottom: 10 }}>
        <Ring value={p.privacy_score / 100} color={bandCol(p.privacy_band)} label={p.privacy_score} sub={p.privacy_band} size={78} />
        <div><b>{d.name}</b><br /><span style={{ color: "#8b9ab3", fontSize: 12 }}>{p.unique_domains} domains · {p.tracker_domains.length} trackers</span></div>
      </div>
      <div className="bar" style={{ height: 10, display: "flex" }}><i style={{ width: (p.encrypted_pkts / tot) * 100 + "%", background: "#34d399" }} /><i style={{ width: (p.unencrypted_pkts / tot) * 100 + "%", background: "#ef4444" }} /></div>
      <div style={{ fontSize: 11, color: "#8b9ab3", margin: "4px 0 10px" }}><span style={{ color: "#34d399" }}>● encrypted {p.encrypted_pkts.toLocaleString()}</span> &nbsp; <span style={{ color: "#ef4444" }}>● cleartext {p.unencrypted_pkts.toLocaleString()}</span></div>
      {p.tracker_domains.length > 0 && <div style={{ marginBottom: 8 }}>{p.tracker_domains.map((t) => <span className="chip" key={t} style={{ color: "#f472b6" }}>{t}</span>)}</div>}
      <Bars items={p.top_domains.slice(0, 6)} color={col(d.category)} />
    </div>); })}
    <div className="card" style={{ gridColumn: "1/-1", color: "#8b9ab3", fontSize: 12 }}>Score 0-100 = unencrypted share (40) + plain DNS (10) + domain breadth (20) + known ad/analytics domains (20) + cleartext protocols (10). It measures <b>observable exposure</b>, not proof of leakage.</div>
  </div>);
}

function Model({ data, train, busy }) {
  const ev = data.eval;
  return (<>
    <div className="banner" style={{ borderColor: "rgba(34,211,238,.4)", background: "rgba(34,211,238,.06)" }}><div style={{ flex: 1 }}>Label devices (name + category) in the <b>Devices</b> tab, then train. Use 2+ capture sessions for an honest leave-one-session-out score.</div>
      <button className="btn" disabled={busy} onClick={train}>{busy ? "Training…" : "Train model"}</button></div>
    {!ev ? <div className="card" style={{ color: "#8b9ab3" }}>No evaluation yet.</div> : (<>
      <div className="kpis">{[["Accuracy (hybrid)", ev.accuracy_hybrid], ["ML only", ev.accuracy_ml_only], ["Rules only", ev.accuracy_rules_only], ["Uncertain rate", ev.uncertain_rate]].map(([k, v]) =>
        v != null && <div className="card kpi" key={k}><b>{(v * 100).toFixed(1)}%</b><span>{k}</span></div>)}</div>
      <div className="card" style={{ marginBottom: 14, color: ev.method.includes("WARNING") ? "#fbbf24" : "#8b9ab3" }}>{ev.method} · {ev.n_records} records · {ev.n_devices} devices</div>
      {ev.confusion_matrix && <div className="grid2" style={{ gridTemplateColumns: "1fr 1fr" }}>
        <div className="card"><h3>Confusion matrix (rows = actual)</h3>
          <div className="hm" style={{ gridTemplateColumns: `80px repeat(${ev.classes.length},1fr)` }}>
            <div className="h" />{ev.classes.map((c) => <div className="h" key={c}>{c}</div>)}
            {ev.confusion_matrix.map((row, i) => [<div className="h" key={"l" + i} style={{ textAlign: "right" }}>{ev.classes[i]}</div>,
              ...row.map((v, j) => <div key={i + "-" + j} style={{ background: `rgba(34,211,238,${i === j ? 0.15 + 0.7 * (v / Math.max(1, ...row)) : v ? 0.5 : 0.04})`, color: v ? "#fff" : "#475569" }}>{v}</div>)])}
          </div></div>
        <div className="card"><h3>Per-class metrics</h3>{ev.classes.map((c) => { const r = ev.report[c]; return (<div key={c} style={{ marginBottom: 12 }}>
          <div className="row" style={{ border: 0 }}><b style={{ color: col(c) }}>{CAT_LABEL[c]}</b><span className="mono">P {r.precision.toFixed(2)} · R {r.recall.toFixed(2)} · F1 {r["f1-score"].toFixed(2)}</span></div>
          <div className="bar"><i style={{ width: r["f1-score"] * 100 + "%", background: col(c) }} /></div></div>); })}</div></div>}
    </>)}</>);
}

function Captures({ data, reload, setToast, source }) {
  const [over, setOver] = useState(false), ref = useRef();
  const up = async (files) => { try { await api.upload(files); setToast("Uploaded. Analyzing…"); reload(); } catch (e) { setToast(e.message); } };
  return (<>
    {source === "captures" && <div className={"drop" + (over ? " over" : "")} onClick={() => ref.current.click()}
      onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); up(e.dataTransfer.files); }}>
      <div style={{ fontSize: 34 }}>⇪</div><b>Drop .pcap / .pcapng files here</b><br />or click to browse (or copy them into the <span className="mono">captures/</span> folder)
      <input ref={ref} type="file" multiple accept=".pcap,.pcapng,.cap" hidden onChange={(e) => up(e.target.files)} /></div>}
    <div className="card" style={{ marginTop: 14 }}><h3>Loaded captures ({source})</h3>
      {data.files.length === 0 && <span style={{ color: "#8b9ab3" }}>No captures yet.</span>}
      {data.files.map((f) => <div className="row" key={f.name}><span className="mono" style={{ color: "#e6edf7" }}>{f.name}</span><span>{fmtBytes(f.size)} {source === "captures" && <button className="btn ghost" style={{ padding: "2px 10px", marginLeft: 8 }} onClick={async () => { await api.del(f.name); reload(); }}>remove</button>}</span></div>)}</div>
    <div className="card" style={{ marginTop: 14 }}><h3>Capture checklist</h3>
      <div>1. Turn on Windows Mobile Hotspot and join your devices.<br />2. In Wireshark capture on the <b>Local Area Connection*</b> adapter that has 192.168.137.1.<br />3. <b>Disconnect and reconnect each device</b> during capture (records DHCP: the best fingerprint).<br />4. Save as pcap/pcapng, drop it here, label devices, train.</div></div>
  </>);
}


const MODES = [["wireshark", "Live (Wireshark)"], ["direct", "Live (Direct)"], ["file", "File Capture"], ["sample", "Sample Data"]];
const STEPS = {
  direct: ["Run the terminal AS ADMINISTRATOR, activate the venv, python run.py (Npcap must be installed).",
    "Turn on Windows Mobile Hotspot and join your phones / devices.",
    "Pick the adapter marked ★ (IP 192.168.137.1) and press Start. NetPrint sniffs it directly with Scapy.",
    "Disconnect and reconnect each device so DHCP is caught: names and categories appear within seconds."],
  wireshark: ["Wireshark must be installed: NetPrint starts Wireshark's own capture engine (dumpcap) and streams its packets live.",
    "Turn on Windows Mobile Hotspot and join your phones / devices.",
    "Pick the adapter marked ★ (same adapter list Wireshark shows) and press Start.",
    "Press “Open Wireshark window” to watch the very same traffic in Wireshark's GUI side by side.",
    "Disconnect and reconnect each device so DHCP is caught."],
};

function LiveControls({ mode, live, ifaces, iface, setIface, start, stop, clear, loadingStart, openWs }) {
  const L = live?.live, running = L?.running, ws = mode === "wireshark";
  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
        <span className={"rec" + (running ? " on" : "")} /><b>{running ? "LIVE" : "Idle"}</b>
        <span className="chip">{ws ? "engine: Wireshark (dumpcap)" : "engine: Scapy direct"}</span>
        <select className="inp" style={{ maxWidth: 420, margin: 0 }} value={iface} disabled={running} onChange={(e) => setIface(e.target.value)}>
          {ifaces.length === 0 && <option value="">{ws ? "No adapters (is Wireshark installed?)" : "loading adapters…"}</option>}
          {ifaces.map((i) => <option key={i.name} value={i.name}>{i.recommended ? "★ " : ""}{i.name === "__demo__" ? "Demo replay (fake traffic, no admin needed)" : ws ? `${i.name}. ${i.description}` : i.name}{i.ip ? ` (${i.ip})` : ""}</option>)}
        </select>
        {running ? <button className="btn" style={{ background: "#ef4444", color: "#fff" }} onClick={stop}>■ Stop</button>
          : <button className="btn" disabled={!iface || loadingStart} onClick={start}>{loadingStart ? "Starting…" : "● Start live capture"}</button>}
        {ws && <button className="btn ghost" disabled={!iface} onClick={openWs} title="Opens Wireshark on the same adapter">🦈 Open Wireshark window</button>}
        <button className="btn ghost" onClick={clear}>Clear</button>
        {L?.pcap && <span className="chip">recording → captures/{L.pcap}</span>}
      </div>
      {L?.error && <div style={{ color: "#fca5a5", marginTop: 10 }}>⚠ {L.error}</div>}
      <details style={{ marginTop: 10 }}><summary style={{ cursor: "pointer", color: "#8b9ab3" }}>Setup guide</summary>
        <ol style={{ margin: "8px 0 0", paddingLeft: 20, lineHeight: 1.9 }}>{STEPS[mode].map((t, i) => <li key={i}>{t}</li>)}</ol></details>
    </div>);
}

function LiveLog({ live }) {
  const ev = live?.live?.events || [];
  return ev.length ? (<div className="card" style={{ marginTop: 14 }}><h3>Live log</h3>
    {ev.slice(0, 12).map((e, i) => <div className="row fade" key={i}><span className="mono">{e.t}s</span><span style={{ color: e.type === "ident" ? "#34d399" : e.text.includes("NOT in") ? "#fca5a5" : "#e6edf7" }}>{e.text}</span></div>)}</div>) : null;
}

function FilePicker({ files, picked, setPicked, refresh, setToast }) {
  const ref = useRef();
  const up = async (fl) => { try { await api.upload(fl); setToast("Uploaded ✓"); refresh(true); } catch (e) { setToast(e.message); } };
  const toggle = (n) => setPicked(picked.includes(n) ? picked.filter((x) => x !== n) : [...picked, n]);
  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
        <b>Captures folder</b><span style={{ color: "#8b9ab3" }}>{picked.length} of {files.length} selected</span><div className="sp" />
        <button className="btn ghost" onClick={() => setPicked(files.map((f) => f.name))}>All</button>
        <button className="btn ghost" onClick={() => setPicked([])}>None</button>
        <button className="btn ghost" onClick={() => refresh(false)}>↻ Rescan</button>
        <button className="btn" onClick={() => ref.current.click()}>⇪ Add .pcap</button>
        <input ref={ref} type="file" multiple accept=".pcap,.pcapng,.cap" hidden onChange={(e) => up(e.target.files)} />
      </div>
      {files.length === 0 && <span style={{ color: "#8b9ab3" }}>No captures yet. Click “Add .pcap”, or copy files into the <span className="mono">captures/</span> folder and press Rescan.</span>}
      <div>{files.map((f) => <label key={f.name} className="chip c fchip" style={{ color: picked.includes(f.name) ? "#22d3ee" : "#8b9ab3" }}>
        <input type="checkbox" checked={picked.includes(f.name)} onChange={() => toggle(f.name)} /> {f.name} <small>{fmtBytes(f.size)}</small></label>)}</div>
    </div>);
}

const NAV = [["overview", "◉", "3D Overview"], ["devices", "▤", "Devices"], ["alerts", "⚠", "Alerts"], ["privacy", "◐", "Privacy"], ["model", "✦", "Model"], ["captures", "⇪", "Captures"]];

export default function App() {
  const [page, setPage] = useState("overview"), [mode, setMode] = useState("sample"), [thr, setThr] = useState(0.45);
  const [data, setData] = useState(null), [sel, setSel] = useState(null), [toast, setToast] = useState(""), [busy, setBusy] = useState(false), [loading, setLoading] = useState(true);
  const [allFiles, setAllFiles] = useState([]), [picked, setPicked] = useState([]), [filesReady, setFilesReady] = useState(false);
  const [live, setLive] = useState(null), [ifaces, setIfaces] = useState([]), [iface, setIface] = useState(""), [startBusy, setStartBusy] = useState(false);
  const source = mode === "sample" ? "sample" : "captures", isLive = mode === "wireshark" || mode === "direct";

  const refreshFiles = useCallback(async (selectNew) => {
    try {
      const l = await api.get("/api/captures"); setAllFiles(l);
      setPicked((p) => (selectNew || !filesReady ? l.map((f) => f.name) : p.filter((n) => l.some((f) => f.name === n))));
      setFilesReady(true);
    } catch { /* ignore */ }
  }, [filesReady]);
  useEffect(() => { refreshFiles(false); }, []); // eslint-disable-line

  const filesParam = mode === "file" ? picked.join("|") : "";
  const load = useCallback(async () => {
    if (mode === "file" && filesReady && picked.length === 0) { setData(null); setLoading(false); return; }
    setLoading(true);
    try { setData(await api.overview(source, thr, filesParam)); } catch (e) { setToast(e.message); }
    setLoading(false);
  }, [source, thr, filesParam, mode, filesReady]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { if (toast) { const t = setTimeout(() => setToast(""), 5000); return () => clearTimeout(t); } }, [toast]);

  useEffect(() => {
    if (!isLive) return;
    let on = true;
    setIface(""); setIfaces([]);
    api.get("/api/live/interfaces?backend=" + mode).then((l) => { if (!on) return; setIfaces(l); setIface((l.find((i) => i.recommended) || l[0])?.name || ""); }).catch(() => {});
    return () => { on = false; };
  }, [mode]); // eslint-disable-line
  useEffect(() => {
    if (!isLive) return;
    let on = true;
    const tick = async () => { try { const st = await api.get(`/api/live/state?threshold=${thr}`); if (on) setLive(st); } catch { /* busy */ } };
    tick(); const id = setInterval(tick, 1000);
    return () => { on = false; clearInterval(id); };
  }, [mode, thr]); // eslint-disable-line

  const switchMode = async (m) => {
    if (m === mode) return;
    if (live?.live?.running) await api.post("/api/live/stop", {}).catch(() => {});
    setLive(null); setSel(null); setMode(m);
  };
  const save = async (b) => { try { await api.post("/api/label", b); setToast("Saved ✓"); if (!isLive) load(); } catch (e) { setToast(e.message); } };
  const trust = async () => { if (isLive) await api.post("/api/live/trust", {}); else { await api.post("/api/baseline", { source, action: "trust_all" }); load(); } setToast("All current devices trusted ✓"); };
  const train = async () => { setBusy(true); try { await api.post("/api/train", { source, threshold: thr }); setToast("Model trained ✓"); load(); } catch (e) { setToast(e.message); } setBusy(false); };
  const liveStart = async () => { setStartBusy(true); try { await api.post("/api/live/start", { iface, backend: mode }); } catch (e) { setToast(e.message); } setStartBusy(false); };
  const liveStop = () => api.post("/api/live/stop", {}).catch((e) => setToast(e.message));
  const liveClear = () => api.post("/api/live/clear", {}).then(() => setLive(null)).catch((e) => setToast(e.message));
  const openWs = () => api.post("/api/live/open-wireshark", { iface }).catch((e) => setToast(e.message));

  const cur = isLive ? live : data, s = cur?.stats;
  const waiting = isLive && !(cur && (cur.devices.length > 0 || cur.live?.running));
  const idN = live ? live.devices.filter((d) => ["smartphone", "laptop", "smart_tv", "iot"].includes(d.category)).length : 0;
  const kpis = isLive ? [[live?.live?.pps ?? 0, "packets / sec"], [(live?.live?.total ?? 0).toLocaleString(), "packets"], [live?.stats?.devices ?? 0, "devices"], [`${idN}/${live?.stats?.devices ?? 0}`, "identified"], [live?.stats?.unknown ?? 0, "unknown"], [fmtTime(live?.live?.elapsed ?? 0), "elapsed"]]
    : s ? [[s.devices, "devices"], [`${s.known}/${s.unknown}`, "known / unknown"], [s.uncertain, "uncertain"], [s.avg_privacy, "avg privacy score"], [s.packets.toLocaleString(), "packets"], [fmtTime(s.seconds), "longest capture"]] : null;
  const titles = Object.fromEntries(NAV.map(([k, , t]) => [k, t]));
  const onModelPages = page === "model" || page === "captures";
  const body = () => {
    if (page === "captures") return <Captures {...{ data: { files: allFiles }, reload: () => { refreshFiles(true); load(); }, setToast, source: "captures" }} />;
    if (page === "model") return data ? <Model {...{ data, train, busy }} /> : <div className="card">Add captures first.</div>;
    if (waiting) return <div className="card" style={{ color: "#8b9ab3" }}>Press <b>Start live capture</b> on the <b>3D Overview</b> page. Devices appear the moment they send packets, starting as “identifying…” and resolving to a name + category as evidence arrives.</div>;
    if (!cur) return <div className="card">{mode === "file" && filesReady && picked.length === 0 ? "Select at least one capture file above." : loading ? "Reading packets… (big files are slow only the first time)" : "Could not load. Is the server running?"}</div>;
    return page === "overview" ? <Overview {...{ data: cur, sel, setSel, save, source, trust }} /> :
      page === "devices" ? <Devices {...{ data: cur, sel, setSel, save, source }} /> :
      page === "alerts" ? <Alerts {...{ data: cur, save, source, trust }} /> : <Privacy data={cur} />;
  };
  return (
    <div className="app">
      <aside className="side">
        <div className="logo">NetPrint<small>Home-Lab Network Fingerprinter</small></div>
        {NAV.map(([k, i, t]) => <button key={k} className={"nav" + (page === k ? " on" : "")} onClick={() => setPage(k)}><i>{i}</i><span>{t}</span>{k === "alerts" && s?.unknown > 0 && <em className="badge">{s.unknown}</em>}</button>)}
        <div className="foot">Authorized networks only.<br />Metadata only, no payloads.</div>
      </aside>
      <div className="main">
        <div className="top">
          <h1>{titles[page]}</h1><div className="sp" />
          <div className="slider">confidence ≥ <input type="range" min="0.2" max="0.9" step="0.05" value={thr} onChange={(e) => setThr(+e.target.value)} /> {thr.toFixed(2)}</div>
          <span className={"pill " + (cur?.model === "hybrid" ? "ok" : "warn")}>{cur?.model === "hybrid" ? "rules + ML" : "rules only"}</span>
          <div className="seg">{MODES.map(([k, t]) => <button key={k} className={mode === k ? "on" : ""} onClick={() => switchMode(k)}>{mode === k && live?.live?.running ? <span style={{ color: "#ef4444" }}>● </span> : null}{t}</button>)}</div>
          <button className="btn ghost" onClick={() => { refreshFiles(false); load(); }}>{loading ? "…" : "↻"}</button>
        </div>
        <div className="content">
          {!onModelPages && kpis && <div className="kpis">{kpis.map(([v, l]) => <div className="card kpi" key={l}><b>{v}</b><span>{l}</span></div>)}</div>}
          {page === "overview" && isLive && <LiveControls {...{ mode, live, ifaces, iface, setIface, start: liveStart, stop: liveStop, clear: liveClear, loadingStart: startBusy, openWs }} />}
          {page === "overview" && mode === "file" && <FilePicker {...{ files: allFiles, picked, setPicked, refresh: refreshFiles, setToast }} />}
          {page === "overview" && mode === "sample" && <div className="banner" style={{ borderColor: "rgba(167,139,250,.4)", background: "rgba(167,139,250,.07)" }}>🧪 Sample data is <b>synthetic</b>: it only proves the pipeline works. Use File Capture or Live for real results.</div>}
          {body()}
          {page === "overview" && isLive && <LiveLog live={live} />}
        </div>
      </div>
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
