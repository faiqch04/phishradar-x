export const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export interface BreakdownCheck { name: string; status: "pass" | "warn" | "fail" | "off"; detail: string; }
export interface Breakdown {
  ml_score: number; rule_score: number; live_bonus: number; final_score: number;
  checks: BreakdownCheck[];
  dl_probability?: number | null;
}
export interface Scan {
  id: number; type: string; input_data: string; sender: string; url: string; subject: string;
  risk_score: number; classification: string; severity: string; indicators: string[];
  breakdown?: Breakdown;
  ml_probability: number; explanation: string; created_at: string; user_id: number;
}
export interface BulkResult {
  summary: { total: number; phishing: number; suspicious: number; safe: number };
  items: Scan[];
}
export interface ApiKeyInfo {
  id: number; name: string; key_prefix: string; revoked: boolean;
  created_at: string; last_used_at: string | null; api_key?: string;
}
export interface Stats {
  total: number; phishing: number; suspicious: number; safe: number; avg_risk: number; today: number;
  by_classification: Record<string, number>; by_type: Record<string, number>;
  last_7_days: { date: string; count: number }[]; recent: Scan[];
}

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("phishradar_token");
}
export function setToken(t: string) { localStorage.setItem("phishradar_token", t); }
export function clearToken() { localStorage.removeItem("phishradar_token"); localStorage.removeItem("phishradar_user"); }

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, {
    ...options,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(options.headers || {}) },
  });
  if (!res.ok) {
    let msg = `API error ${res.status}`;
    try { const d = await res.json(); msg = typeof d.detail === "string" ? d.detail : JSON.stringify(d.detail || d); } catch {}
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export async function apiUpload<T>(path: string, form: FormData): Promise<T> {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, {
    method: "POST", body: form,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  if (!res.ok) {
    let msg = `API error ${res.status}`;
    try { const d = await res.json(); msg = typeof d.detail === "string" ? d.detail : JSON.stringify(d.detail || d); } catch {}
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export async function downloadFile(path: string, filename: string) {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!res.ok) throw new Error(`Download failed: ${res.status}`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}
