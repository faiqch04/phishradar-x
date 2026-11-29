"use client";
import { useEffect, useState } from "react";
import { getToken } from "@/lib/api";

export default function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const [ok, setOk] = useState(false);
  useEffect(() => {
    if (!getToken()) { window.location.href = "/login"; } else setOk(true);
  }, []);
  if (!ok) return <div className="container"><p className="muted">Checking your session…</p></div>;
  return <>{children}</>;
}
