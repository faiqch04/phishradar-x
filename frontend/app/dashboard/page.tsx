"use client";
import { useCallback, useEffect, useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import { api, type Stats } from "@/lib/api";

export default function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => { api<Stats>("/api/dashboard/stats").then(setStats).catch((e) => setErr(e.message)); }, []);
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [load]);
  const maxTrend = stats ? Math.max(1, ...stats.last_7_days.map((d) => d.count)) : 1;
  return (<ProtectedRoute><div className="container">
    <h2>Dashboard <button className="btn secondary" onClick={load}>Refresh</button></h2>
    {err && <div className="error">{err}</div>}
    {!stats ? <p className="muted">Loading live stats from the database…</p> : (<>
      <div className="grid">
        <div className="card"><div className="big">{stats.total}</div><span className="muted">Total scans</span></div>
        <div className="card"><div className="big" style={{ color: "#ef4444" }}>{stats.phishing}</div><span className="muted">Phishing</span></div>
        <div className="card"><div className="big" style={{ color: "#f59e0b" }}>{stats.suspicious}</div><span className="muted">Suspicious</span></div>
        <div className="card"><div className="big" style={{ color: "#22c55e" }}>{stats.safe}</div><span className="muted">Safe</span></div>
        <div className="card"><div className="big">{stats.avg_risk}</div><span className="muted">Average risk · Today: {stats.today} scans</span></div>
      </div>
      <div className="card"><h3>Last 7 days (real scan counts)</h3>
        {stats.last_7_days.map((d) => (<div className="bar-row" key={d.date}><span style={{ width: 95 }}>{d.date.slice(5)}</span><div className="bar-bg"><div className="bar" style={{ width: `${(d.count / maxTrend) * 100}%` }} /></div><b>{d.count}</b></div>))}
        <p className="muted">By type — Email: {stats.by_type.email || 0} · URL: {stats.by_type.url || 0}</p>
      </div>
      <div className="card"><h3>Recent Alerts</h3>
        {stats.recent.length === 0 && <p className="muted">No scans yet. Run an email or URL scan — it will appear here immediately.</p>}
        {stats.recent.map((s) => (<p key={s.id}><span className={`badge ${s.classification}`}>{s.classification}</span> <b>{s.risk_score}</b> — {s.type === "url" ? s.url : `${s.sender}: ${s.subject}`} <span className="muted">{new Date(s.created_at).toLocaleString()}</span></p>))}
      </div>
    </>)}
  </div></ProtectedRoute>);
}
