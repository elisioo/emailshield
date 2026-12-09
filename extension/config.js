// Shared settings for the popup and options page.
const DEFAULT_API_URL = "https://emailshield-indol.vercel.app";

function normalizeApiUrl(value) {
  const url = new URL(String(value || "").trim());
  const local = ["127.0.0.1", "localhost"].includes(url.hostname);
  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) {
    throw new Error("Use an https:// address (http:// is allowed only for localhost).");
  }
  return url.origin;
}

// Chrome host permission pattern for a server origin (patterns match any port).
function originPattern(origin) {
  const url = new URL(origin);
  return `${url.protocol}//${url.hostname}/*`;
}

async function getApiUrl() {
  const { apiUrl } = await chrome.storage.sync.get({ apiUrl: DEFAULT_API_URL });
  return apiUrl;
}
