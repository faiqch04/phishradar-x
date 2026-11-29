"use client";
import { useEffect, useRef, useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import RadarCanvas from "@/components/RadarCanvas";
import { API_URL, api, getToken, type Scan } from "@/lib/api";

export default function Radar() {
  const [items, setItems] = useState<Scan[]>([]);
  const [status, setStatus] = useState("Connecting…");
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    const token = getToken(); if (!token) return;
    const loadPoll = () => api<{ items: Scan[] }>("/api/radar").then((d) => setItems(d.items)).catch(() => {});
    loadPoll();
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(`${API_URL.replace("http", "ws")}/ws/radar?token=${token}`);
      ws.onopen = () => setStatus("🟢 Live — WebSocket connected");
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.event === "initial") setItems(msg.items);
        if (msg.event === "new_scan") setItems((prev) => [msg.scan, ...prev].slice(0, 50));
      };
      ws.onerror = () => { setStatus("🟡 WebSocket unavailable — polling every 5s"); pollRef.current = setInterval(loadPoll, 5000); };
      ws.onclose = () => { if (!pollRef.current) { setStatus("🟡 Connection closed — polling every 5s"); pollRef.current = setInterval(loadPoll, 5000); } };
    } catch { setStatus("🟡 Polling every 5s"); pollRef.current = setInterval(loadPoll, 5000); }
    return () => { ws?.close(); if (pollRef.current) clearInterval(pollRef.current); };
  }, []);

  return (<ProtectedRoute><div className="container">
    <h2>Threat Radar</h2><p className="muted">{status} — blips are your real scans from the database, distance from centre = risk score. Red = Phishing, Amber = Suspicious, Green = Safe.</p>
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(320px,1fr))", gap: 16 }}>
      <div className="card" style={{ textAlign: "center" }}><RadarCanvas scans={items} /></div>
      <div className="card"><h3>Live Feed ({items.length})</h3>
        {items.length === 0 && <p className="muted">No scans yet — run a scan and watch it appear here without refreshing.</p>}
        {items.map((s) => (<p key={s.id}><span className={`badge ${s.classification}`}>{s.classification}</span> <b>{s.risk_score}</b> — {s.type === "url" ? s.url : `${s.sender}: ${s.subject}`} <span className="muted">{new Date(s.created_at).toLocaleTimeString()}</span></p>))}
      </div>
    </div>
  </div></ProtectedRoute>);
}
