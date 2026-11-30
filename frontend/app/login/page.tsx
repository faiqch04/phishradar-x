"use client";
import { useState } from "react";
import { api, setToken } from "@/lib/api";

export default function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState(""); const [loading, setLoading] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setLoading(true); setErr("");
    try {
      const d = await api<{ access_token: string; user: { email: string } }>("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
      setToken(d.access_token); localStorage.setItem("phishradar_user", d.user.email);
      window.location.href = "/dashboard";
    } catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }
  return (<div className="container" style={{ maxWidth: 480 }}>
    <div className="card"><h2>Login</h2>
      {err && <div className="error">{err}</div>}
      <form onSubmit={submit}>
        <label>Email</label><input value={email} onChange={(e) => setEmail(e.target.value)} required type="email" placeholder="Enter your email" autoComplete="email" />
        <label>Password</label><input value={password} onChange={(e) => setPassword(e.target.value)} required type="password" placeholder="Enter your password" autoComplete="current-password" />
        <button className="btn" disabled={loading} style={{ width: "100%" }}>{loading ? "Logging in…" : "Login"}</button>
      </form>
      <p className="muted">No account? <a href="/register">Register</a></p>
    </div></div>);
}
