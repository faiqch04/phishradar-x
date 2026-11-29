"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { api, getToken, type Scan } from "@/lib/api";

export default function Home() {
  const [items, setItems] = useState<Scan[]>([]);
  const [note, setNote] = useState("");
  useEffect(() => {
    if (!getToken()) { setNote("Login to see your live radar preview — it shows your real scans from the database."); return; }
    api<{ items: Scan[] }>("/api/radar").then((d) => setItems(d.items)).catch((e) => setNote(String(e.message || e)));
  }, []);
  return (
    <div className="container">
      <div className="hero">
        <h1>PHISH<span>RADAR X</span></h1>
        <p className="muted" style={{ fontSize: 18 }}>Real-time AI phishing detection. Scan emails and URLs with a trained machine-learning model, watch threats appear live on the radar, and export real reports.</p>
        <p><Link href="/scan/email"><button className="btn">Scan an Email</button></Link>{" "}
           <Link href="/scan/url"><button className="btn">Scan a URL</button></Link>{" "}
           <Link href="/register"><button className="btn secondary">Create Account</button></Link></p>
      </div>
      <div className="card">
        <h3>Live Radar Preview (real database scans)</h3>
        {note && <p className="muted">{note}</p>}
        {items.length === 0 && !note && <p className="muted">No scans yet — run your first scan and it will appear here instantly.</p>}
        {items.slice(0, 8).map((s) => (
          <p key={s.id}><span className={`badge ${s.classification}`}>{s.classification}</span> <b>{s.risk_score}</b> — {s.type === "url" ? s.url : s.subject} <span className="muted">{new Date(s.created_at).toLocaleString()}</span></p>
        ))}
      </div>
      <div className="grid">
        <div className="card"><h3>🤖 Trained ML Model</h3><p className="muted">Gradient Boosting trained on URL + email features. Final score = 70% ML + 30% expert rules.</p></div>
        <div className="card"><h3>📡 Live Threat Radar</h3><p className="muted">WebSocket feed: every new scan is broadcast to the radar the moment it is saved.</p></div>
        <div className="card"><h3>📄 Real Reports</h3><p className="muted">Download PDF and CSV reports generated from your actual stored scans.</p></div>
      </div>
    </div>
  );
}
