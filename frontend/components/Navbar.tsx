"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { api, clearToken, getToken } from "@/lib/api";

export default function Navbar() {
  const [email, setEmail] = useState<string>("");
  useEffect(() => {
    if (getToken()) {
      api<{ email: string }>("/api/auth/me").then((u) => setEmail(u.email)).catch(() => clearToken());
    }
  }, []);
  async function logout() {
    try { await api("/api/auth/logout", { method: "POST" }); } catch {}
    clearToken(); window.location.href = "/login";
  }
  return (
    <nav className="nav">
      <Link href="/" className="logo">PHISH<span>RADAR X</span></Link>
      <Link href="/dashboard">Dashboard</Link><Link href="/scan/email">Scan Email</Link>
      <Link href="/scan/url">Scan URL</Link><Link href="/scan/qr">Scan QR</Link>
      <Link href="/scan/bulk">Bulk Scan</Link><Link href="/history">History</Link>
      <Link href="/radar">Radar</Link><Link href="/reports">Reports</Link><Link href="/project">Project</Link><Link href="/settings">Settings</Link>
      <div className="spacer" />
      {email ? (<><span className="muted">{email}</span><button className="btn secondary" onClick={logout}>Logout</button></>)
        : (<><Link href="/login">Login</Link><Link href="/register"><button className="btn">Register</button></Link></>)}
    </nav>
  );
}
