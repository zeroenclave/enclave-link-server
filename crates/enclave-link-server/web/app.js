"use strict";
// Enclave Link Server admin page. Plain JS, no dependencies. All text goes through textContent.

// English only: the page is for people who run servers.
const T = {
  vault_full: "No room left: the devices cannot upload anything new. Enlarge the disk, or delete something in the app.",
  vault_tight: "Almost full: the disk has no room for the next size ({size}, plus 1 GB kept free). Enlarge it, or reserve a fixed size in the vault settings.",
  vault: "Vault {id}",
  vault_file: "{file}: {size}",
  vault_used: "{used} of {size} used ({file})",
  vault_unused_hint: "Used space is reported with the next sync (memory only).",
  vault_settings: "Vault settings",
  vault_name: "Name (optional, stored unencrypted on the server)",
  save_name: "Save name",
  reserve_hint: "Allocates {file} at a fixed size now, so its size says nothing about the content. 0 = no reservation, grows in steps of √2.",
  add_vault: "Add vault",
  add_vault_text: "For another person or a second vault. Every vault has its own container file and its own devices. A device belongs to exactly one vault.",
  adding: "Creating the container …",
  no_space: "Not enough disk space.",
  max_vaults: "No more vaults possible on this server.",
  recreate: "Recreate {file}",
  recreate_text: "Replaces the synced data of this vault by random data. Only needed to start over with an empty container. The devices stay paired.",
  recreate_confirm: "Delete {file} with all synced data of this vault?",
  delete_vault: "Delete vault",
  delete_text: "Removes the container file and all devices of this vault from the server. The data on the devices stays.",
  delete_confirm: "Delete {vault} with all synced data from the server?",
  done: "Done.",
  net: "Network",
  domain: "Domain (optional)",
  domain_hint: "For syncing on the road. Goes into the QR code together with the local IP. Empty: local IP only.",
  save_domain: "Save domain",
  qr_has: "The QR code contains:",
  port: "Port",
  used_for: "Used for",
  internet: "Internet",
  p_sync: "Sync of the devices",
  p_sync_net: "Forward in the router if devices should sync from outside",
  p_sync_proxy: "Do not forward, only the proxy connects",
  p_admin: "This admin page",
  p_admin_net: "Do not forward",
  p_admin_any: "Forward only if you need the admin page from outside",
  map_hint: "Ports inside the container. On the host the mapping in docker-compose.yml applies; use the same number on both sides.",
  rp: "Reverse proxy in front",
  rp_hint: "Upstream: {url}, allow the self-signed certificate there. The proxy must set X-Forwarded-For.",
  rp_ip: "IP of the proxy",
  access: "Who can open the admin page",
  access_lan: "Only these networks",
  access_lan_text: "Source IP in CIDR notation. Empty: all private networks.",
  access_any: "Anyone",
  access_any_text: "Any source IP. TOTP recommended.",
  your_ip: "Your IP: {ip}",
  save_nets: "Save networks",
  turn_on: "Allow anyone",
  lockout: "That would lock you out (your IP: {ip}).",
  save_proxy: "Save proxy",
  save_reserve: "Set size", discard: "Discard code", pair_hint: "Single use, valid for 10 minutes.",
  setup: "Set up", setup_intro: "Choose a password for this page.",
  setup_no_token: "From outside the local network: open the setup link from the server log.", password: "Password", password_repeat: "Repeat password",
  password_hint: "At least 8 characters", mismatch: "Passwords do not match.",
  totp_title: "Two-factor login (TOTP)",
  totp_offer: "Recommended, especially if the admin page is reachable from outside. Scan the QR code with an authenticator app and enter the 6-digit code.",
  secret_manual: "Key for manual entry", code6: "6-digit code", confirm: "Confirm", later: "Later",
  login: "Log in", logout: "Log out", wrong_login: "Password or code wrong.",
  forgot: "Forgot the password?", forgot_text: "Set a new one in the server's terminal:",
  too_many: "Too many attempts. Try again in 15 minutes.",
  filler: "Filled with random data in advance: free and used slots look the same.",
  disk_free: "Disk: {free} free", growing: "Growing to {size} …", reserve: "Reserve space",
  save: "Save", saved: "Saved.", no_devices: "No device paired yet.",
  name: "Name", model: "Model", version: "Version", last_sync: "Last sync", fingerprint: "Fingerprint",
  status: "Status", connected: "connected", after_sync: "after the next sync", revoke: "Revoke",
  revoke_confirm: "Revoke this device? It loses server access. To lock it out completely, also change the link key in the app.",
  pair: "Create pairing code", pair_intro: "Scan the QR code in the Zero Enclave app (Enclave Link, own server).",
  pair_manual: "Without camera: enter the address and this code", copy: "Copy", copied: "Copied", 
  valid_until: "Valid until {time}", paired: "Device paired.", cancel: "Cancel",
  overview: "Overview", connections: "Connections", active_now: "Connected now", nobody: "No device is connected.", recent: "Last syncs", time: "Time", device: "Device",
  vault_col: "Vault", all_vaults: "All vaults", all_devices: "All devices", all_results: "All results", only_errors: "Only with errors", removed_device: "removed device",
  no_match: "No sync matches the filter.", sync_memory: "Kept in memory only, at most {n}, newest first. Addresses are not recorded.",
  up: "Up", down: "Down", duration: "Duration", errors: "Errors", no_syncs: "No syncs since the start.",
  server: "Server", server_fp_short: "Server fingerprint", running_since: "Running since", update: "Update", update_available: "Update available: {v}",
  up_to_date: "Up to date", update_check: "Check for updates (GitHub)",
  set_by_env: "Set by environment variable",
  signin: "Login",
  admin_any_banner: "The admin page is reachable from outside the local network.",
  totp_on: "TOTP on", totp_off: "TOTP off", totp_setup: "Set up TOTP", totp_disable: "Turn off TOTP",
  account: "Admin password", old_password: "Current password", new_password: "New password",
  change_password: "Change password", password_changed: "Password changed. Log in again.",
  error: "Something went wrong.", wrong_password: "Wrong password.", wrong_code: "Wrong code.",
  check_input: "Check the input.",
  no_address: "No address yet. Enter a domain under Network first.",
};

const LOCALE = "en-GB";
const t = (k, vars) => (T[k] || k).replace(/\{(\w+)\}/g, (_, v) => String(vars && v in vars ? vars[v] : ""));

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

// Own line icons (24 × 24) for the section tiles.
const ICONS = {
  storage: "M4 6.5h16v4.5H4zM4 13h16v4.5H4zM7.2 8.8h.01M7.2 15.2h.01",
  add: "M12 5.5v13M5.500 12h13",
  connections: "M19.5 9A8 8 0 0 0 5 8M4.5 4.5V8.500H8.500M4.500 15A8 8 0 0 0 19 16M19.500 19.500V15.500H15.500",
  server: "M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17zM12 11v5.200M12 7.800h.01",
  security: "M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6z",
  network: "M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17zM3.5 12h17M12 3.5c-5 5-5 12 0 17M12 3.5c5 5 5 12 0 17",
};
function title(icon, text) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const path = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) svg.setAttribute(k, v);
  path.setAttribute("d", ICONS[icon]);
  svg.append(path);
  return h("h2", {}, h("span", { class: "tile" }, svg), text);
}

async function api(method, path, body) {
  const opts = { method, headers: { "X-ELS": "1" }, credentials: "same-origin", cache: "no-store" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let r;
  try { r = await fetch(path, opts); } catch (_) { return { status: 0, ok: false, data: null }; }
  let data = null;
  try { data = await r.json(); } catch (_) { /* empty body */ }
  return { status: r.status, ok: r.ok, data };
}

function errorText(status) {
  if (status === 429) return t("too_many");
  if (status === 400) return t("check_input");
  return t("error");
}

const fmtBytes = (n) => {
  if (n === null || n === undefined) return "–";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
  return new Intl.NumberFormat(LOCALE, { maximumFractionDigits: n < 10 && i > 0 ? 1 : 0 }).format(n) + " " + units[i];
};
const fmtDate = (ms) => (ms ? new Intl.DateTimeFormat(LOCALE, { dateStyle: "medium", timeStyle: "short" }).format(new Date(ms)) : "–");
const fmtTime = (ms) => new Intl.DateTimeFormat(LOCALE, { timeStyle: "short" }).format(new Date(ms));
const fmtAgo = (ms) => {
  if (!ms) return "–";
  const s = Math.round((ms - Date.now()) / 1000);
  const rtf = new Intl.RelativeTimeFormat(LOCALE, { numeric: "auto" });
  if (Math.abs(s) < 60) return rtf.format(s, "second");
  if (Math.abs(s) < 3600) return rtf.format(Math.round(s / 60), "minute");
  if (Math.abs(s) < 86400) return rtf.format(Math.round(s / 3600), "hour");
  return rtf.format(Math.round(s / 86400), "day");
};
const fmtDuration = (ms) => (ms < 1000 ? ms + " ms" : (ms / 1000).toFixed(1) + " s");
const qrImg = (svg) => h("img", { src: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg), alt: "QR" });
// CSP forbids style attributes; CSSOM is fine.
const bar = (pct) => { const fill = h("div"); fill.style.width = pct.toFixed(1) + "%"; return h("div", { class: "bar" }, fill); };
const msgBox = () => h("div", { class: "msg", role: "status" });
const say = (box, text, err) => { box.textContent = text; box.className = "msg" + (err ? " err" : ""); };
const main = () => document.getElementById("main");

// Gives every input the text of the label right before it (screen readers).
function linkLabels(root) {
  root.querySelectorAll("label").forEach((l) => {
    const next = l.nextElementSibling;
    if (next && /^(INPUT|TEXTAREA)$/.test(next.tagName) && !next.hasAttribute("aria-label")) next.setAttribute("aria-label", l.textContent);
  });
  root.querySelectorAll("input[placeholder]:not([aria-label])").forEach((i) => i.setAttribute("aria-label", i.placeholder));
}

function setMain(narrow, ...sections) {
  const m = main();
  m.className = narrow ? "narrow" : "";
  document.body.classList.toggle("auth", narrow);
  if (narrow) sections.unshift(h("img", { class: "mark", src: "/icon.png", alt: "" }));
  m.replaceChildren(...sections);
  linkLabels(m);
}

// ---------------------------------------------------------------- first run, TOTP, login

function setupView(needToken) {
  const token = location.hash.replace(/^#/, "");
  if (needToken && !token) {
    setMain(true, h("section", {}, h("h2", {}, t("setup")), h("p", {}, t("setup_no_token"))));
    return;
  }
  const pw = h("input", { type: "password", autocomplete: "new-password", minlength: "8" });
  const pw2 = h("input", { type: "password", autocomplete: "new-password" });
  const pub = h("input", { type: "text", placeholder: "link.example.org", autocapitalize: "off", spellcheck: "false" });
  const box = msgBox();
  const go = async (e) => {
    e.preventDefault();
    if (pw.value.length < 8) return say(box, t("password_hint"), true);
    if (pw.value !== pw2.value) return say(box, t("mismatch"), true);
    const publicUrls = domainUrls(pub.value);
    const r = await api("POST", "/admin/v1/setup", { token, password: pw.value, public: publicUrls });
    if (!r.ok) return say(box, errorText(r.status), true);
    history.replaceState(null, "", "/");
    totpView(true);
  };
  setMain(true, h("section", {},
    h("h2", {}, t("setup")), h("p", { class: "muted" }, t("setup_intro")),
    h("form", { onsubmit: go },
      h("label", {}, t("password")), pw, h("div", { class: "muted" }, t("password_hint")),
      h("label", {}, t("password_repeat")), pw2,
      h("label", {}, t("domain")), pub, h("div", { class: "muted" }, t("domain_hint")),
      h("div", { class: "row" }, h("button", { type: "submit" }, t("setup"))), box)));
}

async function totpView(fromSetup) {
  const r = await api("POST", "/admin/v1/totp");
  if (!r.ok) return dashboard();
  const code = h("input", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6", pattern: "[0-9]{6}" });
  const box = msgBox();
  const confirm = async (e) => {
    e.preventDefault();
    const c = await api("PUT", "/admin/v1/totp", { code: code.value.trim() });
    if (!c.ok) return say(box, c.status === 401 ? t("wrong_code") : errorText(c.status), true);
    dashboard();
  };
  setMain(true, h("section", {},
    h("h2", {}, t("totp_title")), h("p", { class: "muted" }, t("totp_offer")),
    h("div", { class: "qr" }, qrImg(r.data.qr_svg)),
    h("label", {}, t("secret_manual")), h("div", { class: "mono" }, r.data.secret),
    h("form", { onsubmit: confirm },
      h("label", {}, t("code6")), code,
      h("div", { class: "row" }, h("button", { type: "submit" }, t("confirm")),
        h("button", { type: "button", class: "secondary", onclick: () => dashboard() }, fromSetup ? t("later") : t("cancel"))),
      box)));
}

function loginView(needTotp, container) {
  const pw = h("input", { type: "password", autocomplete: "current-password", placeholder: t("password") });
  const code = h("input", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6", placeholder: t("code6") });
  const box = msgBox();
  const go = async (e) => {
    e.preventDefault();
    const r = await api("POST", "/admin/v1/login", { password: pw.value, totp: needTotp ? code.value.trim() : null });
    if (!r.ok) return say(box, r.status === 401 ? t("wrong_login") : errorText(r.status), true);
    dashboard();
  };
  const cmd = container ? "docker compose exec enclave-link-server enclave-link-server set-password" : "sudo enclave-link-server set-password";
  const forgot = h("details", { class: "forgot" }, h("summary", {}, t("forgot")), h("p", { class: "muted" }, t("forgot_text")), h("p", { class: "mono" }, cmd));
  setMain(true, h("section", {}, h("h2", {}, "Enclave Link Server"),
    h("form", { class: "login", onsubmit: go }, pw, needTotp ? code : null,
      h("div", { class: "row" }, h("button", { type: "submit" }, t("login"))), box),
    forgot));
  pw.focus();
}

// ---------------------------------------------------------------- dashboard

let timer = null;
let pairing = null;
let shown = ""; // ids of the vaults on the page

function headRight(st) {
  const right = document.getElementById("head-right");
  document.getElementById("head-sub").textContent = `${t("version")} ${st.server.version}`;
  right.replaceChildren(
    h("button", { class: "link", onclick: async () => { await api("POST", "/admin/v1/logout", {}); start(); } }, t("logout")));
  const banner = document.getElementById("banner");
  banner.hidden = st.server.admin_from !== "any";
  banner.textContent = t("admin_any_banner") + " " + (st.server.totp ? t("totp_on") : t("totp_off")) + ".";
}

const vaultName = (v) => t("vault", { id: v.id }) + (v.name ? " · " + v.name : "");

// The live part of a vault: devices, pairing, how full it is. Replaced by every refresh.
function vaultLive(v) {
  const rows = v.devices.map((d) => h("tr", {},
    h("td", {}, d.name || h("span", { class: "muted" }, d.model ? "" : t("after_sync"))),
    h("td", {}, d.model || "–"), h("td", {}, d.app || "–"),
    h("td", {}, d.connected ? h("span", { class: "pill on" }, t("connected")) : fmtAgo(d.last_sync_ms)),
    h("td", { class: "mono" }, d.fp),
    h("td", {}, h("button", { class: "link", onclick: async () => {
      if (!confirm(t("revoke_confirm"))) return;
      await api("POST", `/admin/v1/devices/${d.fp_hex}/revoke`, {});
      refresh();
    } }, t("revoke")))));
  const size = fmtBytes(v.container_bytes);
  const known = v.used_bytes !== null && v.container_bytes > 0;
  const tight = v.blocked_slots !== null && known && v.used_bytes > 0.8 * v.container_bytes;
  const warning = v.full ? t("vault_full") : tight ? t("vault_tight", { size: fmtBytes(v.blocked_slots * 8388608) }) : null;
  return h("div", { id: `live-${v.id}` },
    warning ? h("p", { class: "warn" + (v.full ? " full" : ""), role: "status" }, warning) : null,
    v.devices.length
      ? h("div", { class: "scroll" }, h("table", {},
          h("thead", {}, h("tr", {}, [t("name"), t("model"), t("version"), t("last_sync"), t("fingerprint"), ""].map((x) => h("th", {}, x)))),
          h("tbody", {}, rows)))
      : h("p", { class: "muted" }, t("no_devices")),
    pairBlock(v),
    known ? bar(Math.min(100, (100 * v.used_bytes) / v.container_bytes)) : null,
    h("p", { class: "muted fill" }, known
      ? t("vault_used", { used: fmtBytes(v.used_bytes), size, file: v.file })
      : t("vault_file", { file: v.file, size }) + ". " + t("vault_unused_hint"),
      v.target_slots > v.slots ? " " + t("growing", { size: fmtBytes(v.target_slots * 8388608) }) : ""));
}

// The part with input fields: stays as it is while the page refreshes.
function vaultSettings(v, only) {
  const url = `/admin/v1/vaults/${v.id}`;
  const box = msgBox();
  const name = h("input", { type: "text", maxlength: "40", value: v.name || "" });
  const gb = h("input", { type: "number", min: "0", step: "1", value: String(Math.round(v.reserved_bytes / 1e9)) });
  const pw = h("input", { type: "password", autocomplete: "current-password", placeholder: t("password") });
  const result = (r) => say(box, r.ok ? t("saved") : r.status === 409 ? t("no_space") : errorText(r.status), !r.ok);
  const saveName = async (e) => {
    e.preventDefault();
    const r = await api("PUT", url, { name: name.value });
    if (r.ok) document.getElementById(`name-${v.id}`).textContent = vaultName({ ...v, name: name.value.trim() });
    result(r);
  };
  const saveSize = async (e) => {
    e.preventDefault();
    result(await api("PUT", url + "/reservation", { bytes: Math.max(0, Math.round(Number(gb.value) || 0)) * 1e9 }));
    refresh();
  };
  const risky = async (button, question, method, path) => {
    if (!pw.value) return pw.focus();
    if (!confirm(question)) return;
    button.disabled = true;
    const r = await api(method, path, { password: pw.value });
    button.disabled = false;
    pw.value = "";
    say(box, r.ok ? t("done") : r.status === 401 ? t("wrong_password") : r.status === 507 ? t("no_space") : errorText(r.status), !r.ok);
    refresh();
  };
  const label = () => document.getElementById(`name-${v.id}`).textContent;
  const button = (text, go) => { const b = h("button", { class: "danger", type: "button", onclick: () => go(b) }, text); return b; };
  return h("details", { class: "more" }, h("summary", {}, t("vault_settings")),
    h("label", {}, t("vault_name")),
    h("form", { class: "row", onsubmit: saveName }, name, h("button", { class: "secondary", type: "submit" }, t("save_name"))),
    h("label", {}, t("reserve") + " (GB)"),
    h("form", { class: "row", onsubmit: saveSize }, gb, h("button", { class: "secondary", type: "submit" }, t("save_reserve"))),
    h("div", { class: "muted" }, t("reserve_hint", { file: v.file })),
    h("h3", {}, t("recreate", { file: v.file }) + (only ? "" : " / " + t("delete_vault"))),
    h("p", { class: "muted" }, t("recreate_text")),
    only ? null : h("p", { class: "muted" }, t("delete_text")),
    h("div", { class: "row" }, pw,
      button(t("recreate", { file: v.file }), (b) => risky(b, t("recreate_confirm", { file: v.file }), "POST", url + "/recreate")),
      only ? null : button(t("delete_vault"), (b) => risky(b, t("delete_confirm", { vault: label() }), "DELETE", url))),
    box);
}

function vaultSection(v, only) {
  const head = title("storage", "");
  head.append(h("span", { id: `name-${v.id}` }, vaultName(v)));
  return h("section", { class: "wide" }, head, vaultLive(v), vaultSettings(v, only));
}

function addVaultSection(st) {
  const name = h("input", { type: "text", maxlength: "40", placeholder: t("vault_name") });
  const box = msgBox();
  const button = h("button", { class: "secondary", type: "submit" }, t("add_vault"));
  const go = async (e) => {
    e.preventDefault();
    button.disabled = true;
    say(box, t("adding"));
    const r = await api("POST", "/admin/v1/vaults", { name: name.value });
    button.disabled = false;
    if (r.ok) name.value = "";
    say(box, r.ok ? "" : r.status === 507 ? t("no_space") : r.status === 409 ? t("max_vaults") : errorText(r.status), !r.ok);
    refresh();
  };
  return h("section", { id: "add-vault", class: "wide" }, title("add", t("add_vault")),
    h("p", { class: "muted" }, t("add_vault_text")),
    h("form", { class: "row", onsubmit: go }, name, button), box,
    h("p", { class: "muted" }, t("filler") + " ", h("span", { id: "disk" }, t("disk_free", { free: fmtBytes(st.disk_free_bytes) }))));
}

// The text stays selectable for browsers that do not allow copying.
function copyButton(text) {
  const button = h("button", { class: "secondary", type: "button", onclick: async () => {
    try { await navigator.clipboard.writeText(text); } catch (_) { return; }
    button.textContent = t("copied");
    setTimeout(() => { button.textContent = t("copy"); }, 1500);
  } }, t("copy"));
  return button;
}

// Draws from the module state, and after a click into the block that is in the page by then: the
// refresh every 5 s replaces it. There is one code per server, so a new one for this vault ends
// the one another vault may be showing.
function pairBlock(v, error) {
  const id = `pair-${v.id}`;
  const redraw = (err) => {
    const now = document.getElementById(id);
    if (now) now.replaceWith(pairBlock(v, err));
  };
  const create = async () => {
    const r = await api("POST", `/admin/v1/vaults/${v.id}/pairing`, {});
    if (r.ok) pairing = { ...r.data, count: v.devices.length };
    redraw(r.ok ? null : r.status === 409 ? t("no_address") : errorText(r.status));
    if (r.ok) refresh();
  };
  const discard = async () => {
    const r = await api("DELETE", "/admin/v1/pairing", {});
    if (r.ok) pairing = null;
    redraw(r.ok ? null : errorText(r.status));
  };
  const err = error ? h("div", { class: "msg err", role: "status" }, error) : null;
  const button = h("div", { class: "row" }, h("button", { onclick: create }, t("pair")), h("span", { class: "muted" }, t("pair_hint")));
  const mine = pairing && pairing.vault === v.id;
  if (mine && v.devices.length > pairing.count) {
    pairing = null;
    return h("div", { id, class: "pair" }, h("p", {}, t("paired")), button);
  }
  if (mine && pairing.expires_ms < Date.now()) pairing = null;
  if (!mine || !pairing) return h("div", { id, class: "pair" }, button, err);
  return h("div", { id, class: "pair" }, h("p", { class: "muted" }, t("pair_intro")),
    h("div", { class: "qr" }, qrImg(pairing.qr_svg), h("div", {},
      h("label", {}, t("pair_manual")), h("div", { class: "row codes" }, h("span", { class: "code mono" }, pairing.code), copyButton(pairing.code)),
      h("p", { class: "muted" }, t("valid_until", { time: fmtTime(pairing.expires_ms) })),
      h("button", { class: "secondary", onclick: discard }, t("discard")))), err);
}

// ---------------------------------------------------------------- connections, a page of its own

const filter = { vault: "", device: "", errors: "" };

const deviceName = (d) => d.name || d.model || d.fp;
// All devices by fingerprint, with the vault they belong to.
const deviceMap = (st) => new Map(st.vaults.flatMap((v) => v.devices.map((d) => [d.fp, { ...d, vault: v }])));

function deviceCell(d, fp) {
  return h("td", {}, d ? deviceName(d) : h("span", { class: "muted" }, t("removed_device")),
    d && deviceName(d) === fp ? null : h("div", { class: "muted mono" }, fp));
}

function connectionsLive(st) {
  const devices = deviceMap(st);
  const vaults = new Map(st.vaults.map((v) => [v.id, vaultName(v)]));
  const fits = (vault, fp) => (!filter.vault || String(vault) === filter.vault) && (!filter.device || fp === filter.device);
  const active = [...devices.values()].filter((d) => d.connected && fits(d.vault.id, d.fp));
  const syncs = st.syncs.filter((s) => fits(s.vault, s.fp) && (!filter.errors || s.errors > 0));
  const table = (head, rows) => h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, head.map((x) => h("th", {}, x)))), h("tbody", {}, rows)));
  return h("div", { id: "connections-live" },
    h("h3", {}, t("active_now"), " ", h("span", { class: active.length ? "pill on" : "pill" }, active.length)),
    active.length
      ? table([t("device"), t("vault_col"), t("model"), t("version"), t("last_sync")], active.map((d) => h("tr", {},
          deviceCell(d, d.fp), h("td", {}, vaultName(d.vault)), h("td", {}, d.model || "–"), h("td", {}, d.app || "–"), h("td", {}, fmtAgo(d.last_sync_ms)))))
      : h("p", { class: "muted" }, t("nobody")),
    h("h3", {}, t("recent"), " ", h("span", { class: "pill" }, syncs.length)),
    syncs.length
      ? table([t("time"), t("device"), t("vault_col"), t("up"), t("down"), t("duration"), t("errors")], syncs.map((s) => h("tr", {},
          h("td", {}, fmtDate(s.at_ms)), deviceCell(devices.get(s.fp), s.fp), h("td", {}, vaults.get(s.vault) || t("vault", { id: s.vault })),
          h("td", {}, fmtBytes(s.up_bytes)), h("td", {}, fmtBytes(s.down_bytes)), h("td", {}, fmtDuration(s.duration_ms)),
          h("td", {}, s.errors ? h("span", { class: "pill bad" }, s.errors) : "0"))))
      : h("p", { class: "muted" }, st.syncs.length ? t("no_match") : t("no_syncs")));
}

function connectionsFilter(st) {
  const select = (key, all, options) => {
    if (filter[key] && !options.some(([value]) => value === filter[key])) filter[key] = "";
    return h("select", { "aria-label": all, onchange: (e) => { filter[key] = e.target.value; drawConnections(st); } },
      [["", all], ...options].map(([value, text]) => h("option", { value, selected: value === filter[key] }, text)));
  };
  const devices = [...deviceMap(st).values()].filter((d) => !filter.vault || String(d.vault.id) === filter.vault);
  return h("div", { id: "connections-filter", class: "row filter" },
    select("vault", t("all_vaults"), st.vaults.map((v) => [String(v.id), vaultName(v)])),
    select("device", t("all_devices"), devices.map((d) => [d.fp, deviceName(d) === d.fp ? d.fp : `${deviceName(d)} (${d.fp})`])),
    select("errors", t("all_results"), [["1", t("only_errors")]]));
}

function drawConnections(st) {
  replaceSection("connections-filter", connectionsFilter(st));
  replaceSection("connections-live", connectionsLive(st));
}

function connectionsSection(st) {
  return h("section", { id: "connections", class: "wide" }, title("connections", t("connections")),
    connectionsFilter(st), connectionsLive(st), h("p", { class: "muted fill" }, t("sync_memory", { n: st.syncs_max })));
}

const onConnections = () => location.hash === "#connections";

function tabs(st) {
  const now = st.vaults.flatMap((v) => v.devices).filter((d) => d.connected).length;
  const tab = (href, text, on) => h("a", { href, class: on ? "on" : "", "aria-current": on ? "page" : null }, text);
  return h("nav", { id: "tabs", class: "wide" }, tab("#", t("overview"), !onConnections()),
    tab("#connections", t("connections") + (now ? ` (${now})` : ""), onConnections()));
}

function serverSection(st) {
  const sv = st.server;
  const box = msgBox();
  const upd = h("input", { type: "checkbox", checked: sv.update_check, onchange: async () => {
    const r = await api("PUT", "/admin/v1/settings", { update_check: upd.checked });
    say(box, r.ok ? t("saved") : errorText(r.status), !r.ok);
  } });
  return h("section", { id: "server" }, title("server", t("server")),
    h("dl", {},
      h("div", {}, h("dt", {}, t("version")), h("dd", {}, sv.version)),
      h("div", {}, h("dt", {}, t("running_since")), h("dd", {}, fmtDate(sv.started_ms))),
      h("div", {}, h("dt", {}, t("update")), h("dd", {}, !sv.update_check || !sv.update_checked ? "–" : sv.update ? t("update_available", { v: sv.update }) : t("up_to_date"))),
      h("div", {}, h("dt", {}, t("server_fp_short")), h("dd", { class: "mono" }, sv.server_fp))),
    h("label", { class: "toggle" }, t("update_check"), upd),
    box);
}

const splitList = (v) => v.split(/[\s,]+/).filter(Boolean);
const domainUrls = (v) => {
  const d = v.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
  return d ? ["https://" + d] : [];
};

// What devices connect to, which port does what, the reverse proxy, who may open this page.
function networkSection(st) {
  const sv = st.server;
  const any = sv.admin_from === "any";
  const box = msgBox();
  const save = async (path, body) => {
    const r = await api("PUT", path, body);
    if (r.ok) return dashboard();
    say(box, r.status === 401 ? t("wrong_password") : r.status === 409 ? t("lockout", { ip: sv.client_ip }) : errorText(r.status), true);
  };
  const settings = (body) => save("/admin/v1/settings", body);
  const field = (attrs) => h("input", { type: "text", autocapitalize: "off", autocorrect: "off", spellcheck: "false", ...attrs });

  const domain = field({ placeholder: "link.example.org", disabled: sv.public_from_env, value: sv.public.map((u) => u.replace("https://", "")).join(", ") });
  const addresses = sv.addresses.length ? sv.addresses.join(", ") : "–";

  const proxied = sv.trusted_proxies.length > 0;
  const host = sv.addresses.length ? sv.addresses[0].replace("https://", "").replace(/:\d+$/, "") : location.hostname;
  const upstream = `https://${host}:${sv.sync_port}`;
  const proxyIp = field({ placeholder: "192.168.1.2", value: sv.trusted_proxies.join(", ") });
  const proxyForm = h("form", { hidden: !proxied, onsubmit: (e) => { e.preventDefault(); settings({ trusted_proxies: splitList(proxyIp.value) }); } },
    h("label", {}, t("rp_ip")),
    h("div", { class: "row" }, proxyIp, h("button", { class: "secondary", type: "submit" }, t("save_proxy"))),
    h("div", { class: "muted" }, t("rp_hint", { url: upstream })));
  const proxySwitch = h("input", { type: "checkbox", checked: proxied, onchange: () => {
    proxyForm.hidden = !proxySwitch.checked;
    if (proxySwitch.checked) proxyIp.focus();
    else if (proxied) settings({ trusted_proxies: [] });
  } });

  const nets = field({ placeholder: "192.168.1.0/24", value: sv.admin_nets.join(", ") });
  const netsForm = h("form", { hidden: any, onsubmit: (e) => { e.preventDefault(); settings({ admin_from: "lan", admin_nets: splitList(nets.value) }); } },
    h("div", { class: "row" }, nets, h("button", { class: "secondary", type: "submit" }, t("save_nets"))));
  const pw = h("input", { type: "password", autocomplete: "current-password", placeholder: t("password") });
  const anyForm = h("form", { hidden: true, onsubmit: (e) => { e.preventDefault(); settings({ admin_from: "any", password: pw.value }); } },
    h("div", { class: "row" }, pw, h("button", { type: "submit" }, t("turn_on"))));
  const option = (value, name, text) => h("label", { class: "option" },
    h("input", { type: "radio", name: "access", checked: any === value, disabled: sv.admin_from_env, onchange: () => {
      netsForm.hidden = value;
      anyForm.hidden = !value || any;
      if (value && !any) pw.focus();
    } }),
    h("span", {}, h("strong", {}, name), h("span", { class: "muted" }, text)));

  const row = (port, what, net) => h("tr", {}, h("td", { class: "mono" }, port), h("td", {}, what), h("td", { class: "wrap" }, net));
  return h("section", { id: "network", class: "wide" }, title("network", t("net")),
    h("label", {}, t("domain")),
    h("form", { onsubmit: (e) => { e.preventDefault(); save("/admin/v1/addresses", { public: domain.value.split(",").flatMap(domainUrls) }); } },
      h("div", { class: "row" }, domain, sv.public_from_env ? null : h("button", { class: "secondary", type: "submit" }, t("save_domain")))),
    h("div", { class: "muted" }, sv.public_from_env ? t("set_by_env") : t("domain_hint")),
    h("p", { class: "muted" }, t("qr_has") + " ", h("span", { class: "mono" }, addresses)),

    h("div", { class: "scroll" }, h("table", { class: "ports" },
      h("thead", {}, h("tr", {}, [t("port"), t("used_for"), t("internet")].map((x) => h("th", {}, x)))),
      h("tbody", {},
        row(sv.sync_port, t("p_sync"), proxied ? t("p_sync_proxy") : t("p_sync_net")),
        row(sv.admin_port, t("p_admin"), any ? t("p_admin_any") : t("p_admin_net"))))),
    sv.container ? h("p", { class: "muted" }, t("map_hint")) : null,

    h("label", { class: "toggle" }, t("rp"), proxySwitch), proxyForm,

    h("h3", {}, t("access")),
    h("div", { class: "options" }, option(false, t("access_lan"), t("access_lan_text")), option(true, t("access_any"), t("access_any_text"))),
    netsForm, anyForm,
    h("p", { class: "muted" }, t("your_ip", { ip: sv.client_ip }) + (sv.admin_from_env ? " · " + t("set_by_env") : "")),
    box);
}

function securitySection(st) {
  const sv = st.server;
  const box = msgBox();
  const totpPw = h("input", { type: "password", autocomplete: "current-password", placeholder: t("password") });
  const totpCode = h("input", { inputmode: "numeric", maxlength: "6", placeholder: t("code6") });
  const old = h("input", { type: "password", autocomplete: "current-password" });
  const neu = h("input", { type: "password", autocomplete: "new-password" });
  const changePw = async () => {
    if (neu.value.length < 8) return say(box, t("password_hint"), true);
    const r = await api("PUT", "/admin/v1/password", { old: old.value, new: neu.value });
    if (!r.ok) return say(box, r.status === 401 ? t("wrong_password") : errorText(r.status), true);
    alert(t("password_changed"));
    start();
  };
  return h("section", { id: "security" }, title("security", t("signin")),
    h("h3", {}, t("totp_title")),
    sv.totp
      ? h("div", { class: "row" }, h("span", { class: "pill on" }, t("totp_on")), totpPw, totpCode,
          h("button", { class: "secondary", onclick: async () => {
            const r = await api("DELETE", "/admin/v1/totp", { password: totpPw.value, code: totpCode.value.trim() });
            say(box, r.ok ? t("saved") : r.status === 401 ? t("wrong_login") : errorText(r.status), !r.ok);
            refresh();
          } }, t("totp_disable")))
      : h("div", { class: "row" }, h("span", { class: "pill" }, t("totp_off")), h("button", { onclick: () => totpView(false) }, t("totp_setup"))),
    h("h3", {}, t("account")),
    h("label", {}, t("old_password")), old, h("label", {}, t("new_password")), neu,
    h("div", { class: "muted" }, t("password_hint")),
    h("div", { class: "row" }, h("button", { class: "secondary", onclick: changePw }, t("change_password"))),
    box);
}

function replaceSection(id, el) {
  const old = document.getElementById(id);
  if (old) old.replaceWith(el);
  linkLabels(el);
}

async function refresh() {
  const r = await api("GET", "/admin/v1/status");
  if (r.status === 401) return start();
  if (!r.ok) return;
  const st = r.data;
  headRight(st);
  if (onConnections()) {
    shown = "";
    if (!document.getElementById("connections")) return setMain(false, tabs(st), connectionsSection(st));
    replaceSection("tabs", tabs(st));
    // an open menu would close under the pointer
    if (document.activeElement && document.activeElement.tagName === "SELECT") return replaceSection("connections-live", connectionsLive(st));
    return drawConnections(st);
  }
  const ids = st.vaults.map((v) => v.id).join();
  if (!document.getElementById("network") || ids !== shown) {
    shown = ids;
    const only = st.vaults.length === 1;
    setMain(false, tabs(st), ...st.vaults.map((v) => vaultSection(v, only)), addVaultSection(st), networkSection(st), serverSection(st), securitySection(st));
    return;
  }
  // refresh the live parts; forms the user may be typing in stay as they are
  st.vaults.forEach((v) => replaceSection(`live-${v.id}`, vaultLive(v)));
  document.getElementById("disk").textContent = t("disk_free", { free: fmtBytes(st.disk_free_bytes) });
  replaceSection("tabs", tabs(st));
}

function dashboard() {
  clearInterval(timer);
  main().replaceChildren();
  refresh();
  timer = setInterval(refresh, 5000);
}

window.addEventListener("hashchange", () => { if (document.getElementById("tabs")) refresh(); });

async function start() {
  clearInterval(timer);
  document.getElementById("head-right").replaceChildren();
  document.getElementById("banner").hidden = true;
  const r = await api("GET", "/admin/v1/state");
  if (!r.ok) return setMain(true, h("section", {}, h("p", {}, t("error"))));
  if (r.data.setup) return setupView(r.data.setup_token);
  if (!r.data.logged_in) return loginView(r.data.totp, r.data.container);
  dashboard();
}

start();
