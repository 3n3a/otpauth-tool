"use strict";

const $ = (id) => document.getElementById(id);

function setStatus(el, msg, kind) {
  el.textContent = msg || "";
  el.style.color = kind === "error" ? "var(--pico-del-color, #b3261e)"
    : kind === "ok" ? "var(--pico-ins-color, #2e7d32)" : "";
}

async function errorDetail(res) {
  try { return (await res.json()).detail || res.statusText; }
  catch { return res.statusText; }
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function filenameFrom(res, fallback) {
  const cd = res.headers.get("Content-Disposition") || "";
  const m = cd.match(/filename="?([^"]+)"?/);
  return m ? m[1] : fallback;
}

let lastAccounts = [];

function renderAccounts(accounts) {
  lastAccounts = accounts;
  const tbody = $("accounts-table").querySelector("tbody");
  tbody.innerHTML = "";
  accounts.forEach((a, i) => {
    const tr = document.createElement("tr");
    [i + 1, a.issuer, a.label, a.type, a.algorithm, a.digits || 6, a.period || 30]
      .forEach((v) => {
        const td = document.createElement("td");
        td.textContent = v;
        tr.appendChild(td);
      });
    tbody.appendChild(tr);
  });
  $("accounts-json").value = JSON.stringify(accounts, null, 2);
  $("decrypt-results").hidden = false;
  $("qr-codes").hidden = true;
  $("qr-codes").innerHTML = "";
}

function renderQRCodes() {
  const wrap = $("qr-codes");
  wrap.innerHTML = "";
  lastAccounts.forEach((a) => {
    if (!a.otpauth_uri || typeof QRCode === "undefined") return;
    const fig = document.createElement("figure");
    const canvas = document.createElement("canvas");
    QRCode.toCanvas(canvas, a.otpauth_uri, { width: 180 }, () => {});
    const cap = document.createElement("figcaption");
    cap.textContent = `${a.issuer || ""} ${a.label || ""}`.trim();
    fig.appendChild(canvas);
    fig.appendChild(cap);
    wrap.appendChild(fig);
  });
}

// --- Tool 1: decrypt -------------------------------------------------------
$("decrypt-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const status = $("decrypt-status");
  const file = $("decrypt-file").files[0];
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file);
  fd.append("password", $("decrypt-pass").value);
  setStatus(status, "Decrypting…");
  try {
    const res = await fetch("/api/decrypt", { method: "POST", body: fd });
    if (!res.ok) { setStatus(status, await errorDetail(res), "error"); return; }
    const data = await res.json();
    renderAccounts(data.accounts);
    setStatus(status, `Decrypted ${data.count} account(s) from a v${data.version} backup.`, "ok");
  } catch (err) {
    setStatus(status, `Request failed: ${err}`, "error");
  }
});

$("download-json").addEventListener("click", () => {
  downloadBlob(new Blob([$("accounts-json").value], { type: "application/json" }),
    "otpauth-accounts.json");
});

$("toggle-qr").addEventListener("click", () => {
  const wrap = $("qr-codes");
  if (wrap.hidden) { renderQRCodes(); wrap.hidden = false; }
  else { wrap.hidden = true; }
});

// --- Tool 1: encrypt -------------------------------------------------------
$("encrypt-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const status = $("encrypt-status");
  let accounts;
  try { accounts = JSON.parse($("encrypt-json").value); }
  catch (err) { setStatus(status, `Invalid JSON: ${err}`, "error"); return; }
  if (!Array.isArray(accounts)) { setStatus(status, "JSON must be an array.", "error"); return; }
  setStatus(status, "Encrypting…");
  try {
    const res = await fetch("/api/encrypt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: $("encrypt-pass").value, accounts }),
    });
    if (!res.ok) { setStatus(status, await errorDetail(res), "error"); return; }
    downloadBlob(await res.blob(), filenameFrom(res, "backup.otpauthdb"));
    setStatus(status, "Encrypted backup downloaded.", "ok");
  } catch (err) {
    setStatus(status, `Request failed: ${err}`, "error");
  }
});

// --- Tool 2: add Google Authenticator codes --------------------------------
$("ga-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const status = $("ga-status");
  const file = $("ga-file").files[0];
  if (!file) return;
  try { JSON.parse($("ga-json").value); }
  catch (err) { setStatus(status, `Invalid Google Auth JSON: ${err}`, "error"); return; }
  const fd = new FormData();
  fd.append("file", file);
  fd.append("password", $("ga-pass").value);
  fd.append("google_auth_json", $("ga-json").value);
  setStatus(status, "Merging and encrypting…");
  try {
    const res = await fetch("/api/add-google-auth", { method: "POST", body: fd });
    if (!res.ok) { setStatus(status, await errorDetail(res), "error"); return; }
    downloadBlob(await res.blob(), filenameFrom(res, "backup.otpauthdb"));
    setStatus(status, "Merged backup downloaded.", "ok");
  } catch (err) {
    setStatus(status, `Request failed: ${err}`, "error");
  }
});
