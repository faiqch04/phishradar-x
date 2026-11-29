"use client";
import { useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import ScanResultCard from "@/components/ScanResultCard";
import { apiUpload, type Scan } from "@/lib/api";

export default function ScanQr() {
  const [result, setResult] = useState<Scan | null>(null); const [err, setErr] = useState(""); const [loading, setLoading] = useState(false);
  const [preview, setPreview] = useState<string>("");
  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]; if (!f) return;
    setPreview(URL.createObjectURL(f)); setLoading(true); setErr(""); setResult(null);
    const form = new FormData(); form.append("file", f);
    try { setResult(await apiUpload<Scan>("/api/scan/qr", form)); }
    catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }
  return (<ProtectedRoute><div className="container" style={{ maxWidth: 760 }}>
    <h2>Scan QR Code</h2>
    <p className="muted">Upload a QR code image — the link inside it is decoded and scanned like a normal URL. Never scan unknown QR codes with your phone first.</p>
    {err && <div className="error">{err}</div>}
    <div className="card">
      <label>QR code image (PNG / JPG)</label>
      <input type="file" accept="image/*" onChange={onFile} />
      {loading && <p className="muted">Decoding and analyzing…</p>}
      {preview && <img src={preview} alt="QR preview" style={{ maxWidth: 220, marginTop: 10, borderRadius: 8 }} />}
    </div>
    {result && <ScanResultCard scan={result} />}
  </div></ProtectedRoute>);
}
