(async () => {
  const { apiUrl, apiKey } = await chrome.storage.sync.get(["apiUrl", "apiKey"]);
  document.getElementById("apiUrl").value = apiUrl || "http://localhost:8000";
  document.getElementById("apiKey").value = apiKey || "";
  document.getElementById("save").addEventListener("click", async () => {
    await chrome.storage.sync.set({
      apiUrl: document.getElementById("apiUrl").value.trim(),
      apiKey: document.getElementById("apiKey").value.trim(),
    });
    document.getElementById("msg").textContent = "Saved ✓";
  });
})();
