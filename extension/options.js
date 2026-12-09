"use strict";

const input = document.querySelector("#api-url");
const statusBox = document.querySelector("#status");

function setStatus(message, isError = false) {
  statusBox.textContent = message;
  statusBox.hidden = !message;
  statusBox.classList.toggle("error", isError);
}

getApiUrl().then((url) => { input.value = url; });

document.querySelector("#form").addEventListener("submit", async (event) => {
  event.preventDefault();
  let origin;
  try {
    origin = normalizeApiUrl(input.value);
  } catch (error) {
    setStatus(error instanceof TypeError ? "Enter a full address, such as https://your-app.vercel.app." : error.message, true);
    return;
  }
  // Must run directly from the click so Chrome can show its permission prompt.
  const granted = await chrome.permissions.request({ origins: [originPattern(origin)] });
  if (!granted) {
    setStatus("Chrome access to that address wasn't granted, so the setting wasn't saved.", true);
    return;
  }
  await chrome.storage.sync.set({ apiUrl: origin });
  input.value = origin;
  setStatus(`Saved. Scans will be sent to ${origin}.`);
});
