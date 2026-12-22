const j = async (r) => {
  if (!r.ok) { let m; try { m = (await r.json()).detail; } catch { /* ignore */ } throw new Error(m || r.statusText); }
  return r.json();
};
export const api = {
  get: (u) => fetch(u).then(j),
  overview: (s, t, f = "") => fetch(`/api/overview?source=${s}&threshold=${t}&files=${encodeURIComponent(f)}`).then(j),
  post: (u, b) => fetch(u, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b) }).then(j),
  upload: (files) => { const f = new FormData(); [...files].forEach((x) => f.append("files", x)); return fetch("/api/upload", { method: "POST", body: f }).then(j); },
  del: (n) => fetch("/api/captures/" + encodeURIComponent(n), { method: "DELETE" }).then(j),
};
export const CAT = { smartphone: "#22d3ee", laptop: "#a78bfa", smart_tv: "#f472b6", iot: "#34d399", "router/infra": "#fbbf24", uncertain: "#94a3b8" };
export const CAT_LABEL = { smartphone: "Smartphone", laptop: "Laptop", smart_tv: "Smart TV", iot: "IoT", "router/infra": "Gateway", uncertain: "Uncertain" };
export const fmtBytes = (n) => (n > 1e6 ? (n / 1e6).toFixed(1) + " MB" : n > 1e3 ? (n / 1e3).toFixed(0) + " KB" : n + " B");
export const fmtTime = (s) => (s >= 3600 ? (s / 3600).toFixed(1) + " h" : s >= 60 ? Math.round(s / 60) + " min" : s + " s");
