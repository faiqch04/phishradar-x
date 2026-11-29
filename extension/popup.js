const out = document.getElementById("out");
const btn = document.getElementById("scan");

btn.addEventListener("click", async () => {
  const { apiUrl, apiKey } = await chrome.storage.sync.get(["apiUrl", "apiKey"]);
  const base = (apiUrl || "http://localhost:8000").replace(/\/$/, "");
  if (!apiKey) { out.textContent = "No API key set. Open Settings first."; return; }
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) { out.textContent = "No URL on this tab."; return; }
  btn.disabled = true; out.textContent = "Scanning " + tab.url + " …";
  try {
    const res = await fetch(`${base}/api/scan/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
      body: JSON.stringify({ url: tab.url }),
    });
    if (!res.ok) throw new Error("API " + res.status);
    const d = await res.json();
    out.innerHTML = "";
    const b = document.createElement("b");
    b.className = d.classification;
    b.textContent = `${d.classification} — risk ${d.risk_score}/100 (${d.severity})`;
    out.appendChild(b);
    out.appendChild(document.createTextNode("\n" + (d.indicators || []).slice(0, 4).join("\n")));
  } catch (e) {
    out.textContent = "Scan failed. Check the API URL in Settings and that the backend is running.";
  } finally { btn.disabled = false; }
});
