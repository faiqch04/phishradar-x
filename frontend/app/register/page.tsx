"use client";
import { useState } from "react";
import { api, setToken } from "@/lib/api";

export default function Register() {
  const [email, setEmail] = useState(""); const [password, setPassword] = useState(""); const [name, setName] = useState("");
  const [err, setErr] = useState(""); const [loading, setLoading] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setLoading(true); setErr("");
    try {
      const d = await api<{ access_token: string }>("/api/auth/register", { method: "POST", body: JSON.stringify({ email, password, full_name: name }) });
      setToken(d.access_token); window.location.href = "/dashboard";
    } catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }
  return (<div className="container" style={{ maxWidth: 480 }}>
    <div className="card"><h2>Create Account</h2>
      {err && <div className="error">{err}</div>}
      <form onSubmit={submit}>
        <label>Full name</label><input value={name} onChange={(e) => setName(e.target.value)} />
        <label>Email</label><input value={email} onChange={(e) => setEmail(e.target.value)} required type="email" />
        <label>Password (min 8 characters)</label><input value={password} onChange={(e) => setPassword(e.target.value)} required type="password" minLength={8} />
        <button className="btn" disabled={loading} style={{ width: "100%" }}>{loading ? "Creating…" : "Register"}</button>
      </form>
      <p className="muted">Already have an account? <a href="/login">Login</a></p>
    </div></div>);
}
