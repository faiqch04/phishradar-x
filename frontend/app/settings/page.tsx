"use client";
import { useEffect, useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import { api, type ApiKeyInfo } from "@/lib/api";

export default function Settings() {
  const [keys, setKeys] = useState<ApiKeyInfo[]>([]);
  const [name, setName] = useState("My API key");
  const [newKey, setNewKey] = useState("");
  const [err, setErr] = useState("");
  async function load() {
    try { const r = await api<{ items: ApiKeyInfo[] }>("/api/settings/api-keys"); setKeys(r.items); }
    catch (e: any) { setErr(e.message); }
  }
  useEffect(() => { load(); }, []);
  async function create(e: React.FormEvent) {
    e.preventDefault(); setErr(""); setNewKey("");
    try {
      const r = await api<ApiKeyInfo>("/api/settings/api-keys", { method: "POST", body: JSON.stringify({ name }) });
      if (r.api_key) setNewKey(r.api_key);
      await load();
    } catch (e: any) { setErr(e.message); }
  }
  async function revoke(id: number) {
    try { await api(`/api/settings/api-keys/${id}`, { method: "DELETE" }); await load(); }
    catch (e: any) { setErr(e.message); }
  }
  return (<ProtectedRoute><div className="container" style={{ maxWidth: 760 }}>
    <h2>Settings — API Keys</h2>
    <p className="muted">Use an API key to scan from scripts or the PHISHRADAR X browser extension: send it in the <code>X-API-Key</code> header instead of logging in. A key is shown <b>once</b> — copy it now.</p>
    {err && <div className="error">{err}</div>}
    {newKey && (
      <div className="card">
        <h4>Your new API key (copy it — it will not be shown again)</h4>
        <code style={{ wordBreak: "break-all" }}>{newKey}</code>
      </div>
    )}
    <div className="card"><form onSubmit={create}>
      <label>Key name</label><input value={name} onChange={(e) => setName(e.target.value)} />
      <button className="btn" style={{ width: "100%" }}>Generate API Key</button>
    </form></div>
    <div className="card">
      <h4>Your keys</h4>
      {keys.length === 0 && <p className="muted">No API keys yet.</p>}
      <ul style={{ listStyle: "none", paddingLeft: 0 }}>
        {keys.map((k) => (
          <li key={k.id} style={{ margin: "8px 0" }}>
            <b>{k.name}</b> — <code>{k.key_prefix}</code>{" "}
            <span className="muted">{k.revoked ? "· revoked" : "· active"} · created {new Date(k.created_at).toLocaleString()}{k.last_used_at ? ` · last used ${new Date(k.last_used_at).toLocaleString()}` : ""}</span>{" "}
            {!k.revoked && <button className="btn secondary" onClick={() => revoke(k.id)}>Revoke</button>}
          </li>
        ))}
      </ul>
    </div>
  </div></ProtectedRoute>);
}
