"use client";
import { useEffect, useRef } from "react";
import type { Scan } from "@/lib/api";

export default function RadarCanvas({ scans }: { scans: Scan[] }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current; if (!canvas) return;
    const ctx = canvas.getContext("2d"); if (!ctx) return;
    let angle = 0; let raf = 0;
    const draw = () => {
      const W = canvas.width, H = canvas.height, cx = W / 2, cy = H / 2, R = Math.min(W, H) / 2 - 10;
      ctx.clearRect(0, 0, W, H);
      ctx.strokeStyle = "#22d3ee55";
      for (let r = R / 4; r <= R; r += R / 4) { ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke(); }
      ctx.beginPath(); ctx.moveTo(cx - R, cy); ctx.lineTo(cx + R, cy); ctx.moveTo(cx, cy - R); ctx.lineTo(cx, cy + R); ctx.stroke();
      // sweep
      ctx.strokeStyle = "#22d3ee"; ctx.beginPath(); ctx.moveTo(cx, cy);
      ctx.lineTo(cx + R * Math.cos(angle), cy + R * Math.sin(angle)); ctx.stroke();
      // blips positioned deterministically by id + risk
      scans.slice(0, 50).forEach((s) => {
        const a = ((s.id * 137) % 360) * Math.PI / 180;
        const dist = (s.risk_score / 100) * (R - 16) + 8;
        const x = cx + dist * Math.cos(a), y = cy + dist * Math.sin(a);
        ctx.fillStyle = s.classification === "Phishing" ? "#ef4444" : s.classification === "Suspicious" ? "#f59e0b" : "#22c55e";
        ctx.beginPath(); ctx.arc(x, y, 5, 0, Math.PI * 2); ctx.fill();
      });
      angle += 0.02; raf = requestAnimationFrame(draw);
    };
    draw();
    return () => cancelAnimationFrame(raf);
  }, [scans]);
  return <canvas ref={ref} width={460} height={460} style={{ maxWidth: "100%", background: "#020617", borderRadius: "50%" }} />;
}
