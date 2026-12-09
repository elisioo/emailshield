"use strict";

const MAX_EMAIL_BYTES = 2 * 1024 * 1024;
const LEVELS = {
  high: ["Several warning signs", "Do not act on this message until you verify the sender and request another way."],
  medium: ["Review before trusting", "Some suspicious indicators were found. Verify the message independently."],
  low: ["Few indicators found", "No strong match in these limited checks. This email has NOT been verified safe."],
};

const $ = (selector) => document.querySelector(selector);
const scanButton = $("#scan");
const statusBox = $("#status");

function setStatus(message, isError = false) {
  statusBox.textContent = message;
  statusBox.hidden = !message;
  statusBox.classList.toggle("error", isError);
}

function el(parent, tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  parent.append(node);
  return node;
}

// Runs inside the Gmail tab. It must be self-contained because Chrome serializes it.
async function extractGmailMessage() {
  if (location.hostname !== "mail.google.com") return { error: "Open an email in Gmail first." };
  const messages = [...document.querySelectorAll("[data-legacy-message-id]")]
    .filter((node) => node.querySelector(".a3s"));
  const message = messages[messages.length - 1];
  if (!message) return { error: "Open an email in Gmail first, then scan it." };

  const clean = (value) => String(value || "").replace(/[\r\n]+/g, " ").trim();
  const encodeHeader = (value) => {
    value = clean(value);
    if (!/[^\x20-\x7e]/.test(value)) return value;
    const bytes = new TextEncoder().encode(value);
    let binary = "";
    bytes.forEach((b) => { binary += String.fromCharCode(b); });
    return `=?utf-8?B?${btoa(binary)}?=`;
  };
  const address = (node) => {
    const email = clean(node.getAttribute("email"));
    const name = clean(node.getAttribute("name") || node.textContent);
    return name && name !== email ? `${encodeHeader(name.replace(/"/g, ""))} <${email}>` : email;
  };

  const subject = clean(document.querySelector("h2.hP")?.textContent);
  const messageId = message.getAttribute("data-legacy-message-id");
  const account = (location.pathname.match(/\/mail\/u\/(\d+)/) || [])[1] || "0";

  // Preferred: the full original message, including headers, as shown by "Show original".
  let raw = "";
  try {
    const url = `/mail/u/${account}/?view=att&th=${encodeURIComponent(messageId)}&attid=0&disp=comp&safe=1&zw`;
    const response = await fetch(url, { credentials: "include" });
    const type = response.headers.get("content-type") || "";
    if (response.ok && !type.includes("text/html")) {
      const text = await response.text();
      const head = text.slice(0, 8192);
      if (/^[A-Za-z0-9-]+:/.test(text) && /^from:/im.test(head)) raw = text;
    }
  } catch (_) {
    raw = "";
  }

  // Fallback: rebuild a message from what Gmail shows on screen (no authentication headers).
  const sender = message.querySelector(".gD[email]");
  const recipients = [...message.querySelectorAll(".g2[email]")].map(address);
  const date = clean(message.querySelector(".g3")?.getAttribute("title"));
  const html = message.querySelector(".a3s")?.innerHTML || "";
  const attachments = [...new Set([...message.querySelectorAll(".aZo .aV3, .aQH .aV3")]
    .map((node) => clean(node.textContent).replace(/["\\]/g, "")).filter(Boolean))];
  const boundary = `emailsentry-${Date.now().toString(36)}`;
  const headers = [
    sender ? `From: ${address(sender)}` : "",
    recipients.length ? `To: ${recipients.join(", ")}` : "",
    `Subject: ${encodeHeader(subject)}`,
    date ? `Date: ${date}` : "",
  ].filter(Boolean);
  const lines = [
    ...headers,
    "MIME-Version: 1.0",
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    "",
    `--${boundary}`,
    "Content-Type: text/html; charset=utf-8",
    "Content-Transfer-Encoding: 8bit",
    "",
    html,
  ];
  attachments.forEach((name) => {
    lines.push(`--${boundary}`, "Content-Type: application/octet-stream",
      `Content-Disposition: attachment; filename="${encodeHeader(name)}"`, "", "");
  });
  lines.push(`--${boundary}--`, "");
  return { subject, raw, visible: lines.join("\r\n") };
}

function senderCheckText(check) {
  if (!check) return "Not confirmed (needs the original message from Gmail)";
  if (check.verified) return `Confirmed by Gmail: really from ${check.domain}`;
  if (check.dmarc === "fail") return `Gmail could NOT confirm this came from ${check.domain}`;
  return `Not confirmed by Gmail (DMARC: ${check.dmarc})`;
}

function renderReport(report, fromVisibleContent) {
  const results = $("#results");
  results.replaceChildren();
  const [label, description] = LEVELS[report.level] || LEVELS.medium;

  const summary = el(results, "div", undefined, `summary ${report.level}`);
  el(summary, "strong", String(report.score), "score");
  const text = el(summary, "div");
  el(text, "h2", label);
  el(text, "p", description);

  const meta = el(results, "dl", undefined, "meta");
  for (const [name, value] of [["Subject", report.subject], ["From", report.from], ["Sender check", senderCheckText(report.sender_check)], ["Reply-To", report.reply]]) {
    if (!value) continue;
    el(meta, "dt", name);
    el(meta, "dd", value);
  }
  if (fromVisibleContent) {
    el(results, "p", "Gmail's original source wasn't available, so only the visible message was checked. Sender authentication headers were not included.", "note");
  }

  el(results, "h3", `${report.findings.length} flag${report.findings.length === 1 ? "" : "s"}`);
  const findings = el(results, "ul", undefined, "findings");
  if (!report.findings.length) el(findings, "li", "No rule matched. A low score does not mean the message is safe.");
  report.findings.forEach((finding) => {
    const item = el(findings, "li");
    el(item, "span", finding.level.toUpperCase(), `badge ${finding.level}`);
    el(item, "strong", finding.title);
    el(item, "p", finding.detail);
    if (finding.evidence) el(item, "p", `Evidence: ${finding.evidence}`, "evidence");
  });

  if (report.recommendations?.length) {
    el(results, "h3", "What to do");
    const list = el(results, "ul", undefined, "recommendations");
    report.recommendations.forEach((action) => el(list, "li", action));
  }
  results.hidden = false;
}

async function scan() {
  scanButton.disabled = true;
  $("#results").hidden = true;
  setStatus("Reading the open email…");
  try {
    const apiUrl = await getApiUrl();
    if (!(await chrome.permissions.contains({ origins: [originPattern(apiUrl)] }))) {
      throw new Error(`EmailSentry doesn't have access to ${apiUrl}. Open Settings and save the server address again.`);
    }
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.url?.startsWith("https://mail.google.com/")) throw new Error("Open an email in Gmail, then click Scan.");
    const [injection] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: extractGmailMessage });
    const extracted = injection?.result;
    if (!extracted || extracted.error) throw new Error(extracted?.error || "Couldn't read this email.");

    const encoder = new TextEncoder();
    const useRaw = extracted.raw && encoder.encode(extracted.raw).length <= MAX_EMAIL_BYTES;
    const content = useRaw ? extracted.raw : extracted.visible;
    const payload = new FormData();
    payload.append("mode", "upload");
    payload.append("file", new Blob([content], { type: "message/rfc822" }), "gmail-message.eml");

    setStatus("Scanning…");
    const response = await fetch(`${apiUrl}/api/analyze`, { method: "POST", body: payload });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `The server returned an error (${response.status}).`);
    setStatus("");
    renderReport(data, !useRaw);
  } catch (error) {
    const offline = error instanceof TypeError && /fetch/i.test(error.message);
    setStatus(offline ? "Couldn't reach the EmailSentry server. Check that it's running and the address in Settings is right." : error.message, true);
  } finally {
    scanButton.disabled = false;
  }
}

scanButton.addEventListener("click", scan);
$("#settings").addEventListener("click", (event) => {
  event.preventDefault();
  chrome.runtime.openOptionsPage();
});
getApiUrl().then((url) => { $("#server").textContent = url; });
