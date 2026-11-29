// PHISHRADAR X - context menu scanner (service worker)
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "phishradar-scan-link",
    title: "Scan with PHISHRADAR X",
    contexts: ["link", "page"],
  });
});

async function getConfig() {
  const { apiUrl, apiKey } = await chrome.storage.sync.get(["apiUrl", "apiKey"]);
  return { apiUrl: (apiUrl || "http://localhost:8000").replace(/\/$/, ""), apiKey: apiKey || "" };
}

async function scanUrl(url) {
  const { apiUrl, apiKey } = await getConfig();
  if (!apiKey) {
    chrome.notifications.create({
      type: "basic", iconUrl: "",
      title: "PHISHRADAR X",
      message: "Set your API URL and API key first (click the extension icon → Settings).",
    });
    return;
  }
  try {
    const res = await fetch(`${apiUrl}/api/scan/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
      body: JSON.stringify({ url }),
    });
    if (!res.ok) throw new Error(`API ${res.status}`);
    const d = await res.json();
    chrome.notifications.create({
      type: "basic", iconUrl: "",
      title: `PHISHRADAR X: ${d.classification} (${d.risk_score}/100)`,
      message: `${url}\nSeverity: ${d.severity}`,
    });
  } catch (e) {
    chrome.notifications.create({
      type: "basic", iconUrl: "",
      title: "PHISHRADAR X scan failed",
      message: `Could not reach ${apiUrl}. Is the backend running and the API key valid?`,
    });
  }
}

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === "phishradar-scan-link") {
    scanUrl(info.linkUrl || info.pageUrl);
  }
});

// Popup asks the worker to scan the active tab.
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "scan" && msg.url) scanUrl(msg.url);
});
