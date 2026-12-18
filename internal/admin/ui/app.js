(() => {
  "use strict";

  const LIVE_VIEWS = new Set(["overview", "sessions", "logs"]);

  const state = {
    view: "overview",
    desktopMode: false,
    desktopToken: "",
    auth: null,
    status: null,
    users: [],
    rooms: [],
    sessions: [],
    storage: null,
    configData: null,
    winStartup: false,
    updateInfo: null,
    updateProgress: null,
    updatePollTimer: null,
    logs: [],
    logLevelFilter: "all",
    roomStatusFilter: "active",
    pollTimer: null,
    confirmTimers: new Map(),
    settingsDirty: false,
    fullRestartRequired: false,
    loginRetryTimer: null,
    loginRetryUntil: 0,
    lastErrorToast: { msg: "", at: 0 },
    disconnectErrorShown: false,
    confirmModalCallback: null,
    lastGroupKey: "",
  };

  const EYE_OPEN_SVG = `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
  const EYE_OFF_SVG = `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;

  const $ = (id) => document.getElementById(id);

  function desktopAPI() {
    return window.go && window.go.main && window.go.main.DesktopApp
      ? window.go.main.DesktopApp
      : null;
  }

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(n) {
    const num = Number(n) || 0;
    if (num < 1024) return `${num} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let val = num / 1024;
    let i = 0;
    while (val >= 1024 && i < units.length - 1) {
      val /= 1024;
      i++;
    }
    return `${val < 10 ? val.toFixed(1) : Math.round(val)} ${units[i]}`;
  }

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ${s % 60}s`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h}h ${m % 60}m`;
    const d = Math.floor(h / 24);
    return `${d}d ${h % 24}h`;
  }

  function formatTimeShort(iso) {
    if (!iso) return "—";
    const d = new Date(iso.includes("T") ? iso : iso.replace(" ", "T") + "Z");
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function formatDateShort(iso) {
    if (!iso) return "—";
    const d = new Date(iso.includes("T") ? iso : iso.replace(" ", "T") + "Z");
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
  }

  function roleLabel(role) {
    const r = String(role || "").toUpperCase();
    if (r === "A") return "Admin";
    if (r === "M") return "Manager";
    return "Member";
  }

  function roomRoleLabel(role) {
    const r = String(role || "").toUpperCase();
    if (r === "O") return "Owner";
    if (r === "A") return "Admin";
    return "Member";
  }

  function toast(msg, isError = false) {
    const text = String(msg || "");
    if (isError) {
      const now = Date.now();
      if (state.lastErrorToast.msg === text && now - state.lastErrorToast.at < 8000) {
        return;
      }
      state.lastErrorToast = { msg: text, at: now };
    }
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = "toast" + (isError ? " error" : "");
    el.textContent = text;
    stack.appendChild(el);
    setTimeout(() => el.remove(), isError ? 4200 : 2800);
  }

  function showConfirmModal({ title, message, confirmLabel = "Confirm", danger = false, onConfirm }) {
    $("confirmModalTitle").textContent = title || "Confirm action";
    $("confirmModalMessage").textContent = message || "";
    const confirmBtn = $("confirmModalConfirm");
    confirmBtn.textContent = confirmLabel;
    confirmBtn.className = "btn btn-sm " + (danger ? "btn-danger" : "btn-primary");
    state.confirmModalCallback = typeof onConfirm === "function" ? onConfirm : null;
    $("confirmModalBackdrop").classList.remove("hidden");
    $("confirmModal").classList.remove("hidden");
    setTimeout(() => (danger ? $("confirmModalCancel") : confirmBtn).focus(), 30);
  }

  function closeConfirmModal() {
    $("confirmModalBackdrop").classList.add("hidden");
    $("confirmModal").classList.add("hidden");
    state.confirmModalCallback = null;
  }

  function generatePassword(length = 16) {
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lower = "abcdefghijkmnopqrstuvwxyz";
    const digits = "23456789";
    const symbols = "!@#$%^&*-_";
    const all = upper + lower + digits + symbols;
    const rand = (max) => {
      const arr = new Uint32Array(1);
      crypto.getRandomValues(arr);
      return arr[0] % max;
    };
    const chars = [
      upper[rand(upper.length)],
      lower[rand(lower.length)],
      digits[rand(digits.length)],
      symbols[rand(symbols.length)],
    ];
    while (chars.length < length) {
      chars.push(all[rand(all.length)]);
    }
    for (let i = chars.length - 1; i > 0; i--) {
      const j = rand(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join("");
  }

  function isLoopbackListen(addr) {
    const raw = String(addr || "").trim();
    if (!raw) return true;
    let host = "";
    if (raw.startsWith("[")) {
      const end = raw.indexOf("]");
      host = end > 0 ? raw.slice(1, end) : raw;
    } else {
      const idx = raw.lastIndexOf(":");
      host = idx >= 0 ? raw.slice(0, idx) : raw;
    }
    host = host.trim().toLowerCase();
    if (!host || host === "0.0.0.0" || host === "::" || host === "*") return false;
    return host === "localhost" || host === "::1" || /^127\./.test(host);
  }

  function classifyLogEntry(entry) {
    const rawLevel = String((entry && entry.level) || "").toLowerCase().trim();
    const msg = String((entry && entry.message) || "");
    if (rawLevel === "audit" || /\[audit\]/i.test(msg) || /^audit[:\s]/i.test(msg)) return "audit";
    if (rawLevel === "error" || /\[error\]/i.test(msg) || /^error:/i.test(msg)) return "error";
    if (rawLevel === "warn" || rawLevel === "warning" || /\[warn(?:ing)?\]/i.test(msg) || /\bwarning:/i.test(msg)) return "warn";
    return "info";
  }

  function parseRetryAfterSeconds(headerVal, data) {
    const raw = String(headerVal || "").trim();
    if (raw) {
      if (/^\d+$/.test(raw)) {
        return Math.max(1, parseInt(raw, 10));
      }
      const ts = Date.parse(raw);
      if (!Number.isNaN(ts)) {
        return Math.max(1, Math.ceil((ts - Date.now()) / 1000));
      }
    }
    const fromBody = data && Number(data.retryAfterSeconds || data.retryAfter);
    if (Number.isFinite(fromBody) && fromBody > 0) {
      return Math.ceil(fromBody);
    }
    return 60;
  }

  function formatCountdown(sec) {
    const s = Math.max(0, Math.ceil(sec));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    return `${m}m ${s % 60}s`;
  }

  function syncPasswordToggle(input, btn) {
    if (!input || !btn) return;
    const visible = input.type === "text";
    btn.innerHTML = visible ? EYE_OFF_SVG : EYE_OPEN_SVG;
    btn.setAttribute("aria-pressed", visible ? "true" : "false");
    const label = visible ? "Hide password" : "Show password";
    btn.setAttribute("aria-label", label);
    btn.title = label;
  }

  function togglePasswordVisibility(btn) {
    const targetId = btn && btn.dataset.togglePw;
    if (!targetId) return;
    const input = $(targetId);
    if (!input) return;
    input.type = input.type === "password" ? "text" : "password";
    syncPasswordToggle(input, btn);
    input.focus();
  }

  function clearLoginRetryCountdown() {
    if (state.loginRetryTimer) {
      clearInterval(state.loginRetryTimer);
      state.loginRetryTimer = null;
    }
    state.loginRetryUntil = 0;
    const btn = $("loginSubmit");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Sign in";
    }
  }

  function startLoginRetryCountdown(seconds) {
    clearLoginRetryCountdown();
    const secs = Math.max(1, Math.ceil(Number(seconds) || 60));
    state.loginRetryUntil = Date.now() + secs * 1000;
    const btn = $("loginSubmit");
    const tick = () => {
      const remaining = Math.ceil((state.loginRetryUntil - Date.now()) / 1000);
      if (remaining <= 0) {
        clearLoginRetryCountdown();
        $("authError").classList.add("hidden");
        return;
      }
      if (btn) {
        btn.disabled = true;
        btn.textContent = `Try again in ${formatCountdown(remaining)}`;
      }
      showAuthError(`Too many sign-in attempts. Try again in ${formatCountdown(remaining)}.`);
    };
    tick();
    state.loginRetryTimer = setInterval(tick, 1000);
  }

  function validateSetupPasswords(showEmptyErrors = false) {
    const passEl = $("setupPass");
    const confirmEl = $("setupPassConfirm");
    const passFb = $("setupPassFeedback");
    const confirmFb = $("setupConfirmFeedback");
    if (!passEl || !confirmEl || !passFb || !confirmFb) return true;

    const pw = passEl.value;
    const cf = confirmEl.value;
    let ok = true;

    if (!pw) {
      passFb.textContent = showEmptyErrors ? "Password is required (minimum 8 characters)" : "Minimum 8 characters";
      passFb.className = "field-hint" + (showEmptyErrors ? " field-error" : "");
      passEl.classList.toggle("field-invalid", showEmptyErrors);
      if (showEmptyErrors) ok = false;
    } else if (pw.length < 8) {
      passFb.textContent = `Must be at least 8 characters (${pw.length}/8)`;
      passFb.className = "field-hint field-error";
      passEl.classList.add("field-invalid");
      ok = false;
    } else {
      passFb.textContent = "Password length OK";
      passFb.className = "field-hint field-ok";
      passEl.classList.remove("field-invalid");
    }

    if (!cf && !showEmptyErrors) {
      confirmFb.textContent = "";
      confirmFb.className = "field-hint hidden";
      confirmEl.classList.remove("field-invalid");
    } else if (cf !== pw) {
      confirmFb.textContent = "Passwords do not match";
      confirmFb.className = "field-hint field-error";
      confirmEl.classList.add("field-invalid");
      ok = false;
    } else if (pw.length >= 8) {
      confirmFb.textContent = "Passwords match";
      confirmFb.className = "field-hint field-ok";
      confirmEl.classList.remove("field-invalid");
    } else {
      confirmFb.textContent = "";
      confirmFb.className = "field-hint hidden";
      confirmEl.classList.remove("field-invalid");
    }

    return ok && pw.length >= 8 && cf === pw;
  }

  function setSidebarOpen(open) {
    const sidebar = $("sidebar");
    const backdrop = $("sidebarBackdrop");
    const btn = $("mobileMenuBtn");
    if (sidebar) sidebar.classList.toggle("open", Boolean(open));
    if (backdrop) backdrop.classList.toggle("hidden", !open);
    if (btn) btn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function setFieldError(inputEl, errEl, msg) {
    if (inputEl) inputEl.classList.toggle("field-invalid", Boolean(msg));
    if (errEl) {
      errEl.textContent = msg || "";
      errEl.classList.toggle("hidden", !msg);
    }
  }

  function validateHostPort(val, label, allowEmpty = false) {
    const raw = String(val || "").trim();
    if (!raw) return allowEmpty ? "" : `${label} is required`;
    let portStr = "";
    if (raw.startsWith("[")) {
      const end = raw.indexOf("]");
      if (end < 0 || raw[end + 1] !== ":") {
        return `${label} must use [host]:port format`;
      }
      portStr = raw.slice(end + 2);
    } else {
      const idx = raw.lastIndexOf(":");
      if (idx < 0) {
        return `${label} must include a port (1–65535)`;
      }
      portStr = raw.slice(idx + 1);
    }
    if (!/^\d+$/.test(portStr)) {
      return `${label} port must be a number (1–65535)`;
    }
    const port = Number(portStr);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return `${label} port must be between 1 and 65535`;
    }
    return "";
  }

  function handlePollError(err) {
    if (!err) return;
    if (err.isNetworkError) {
      if (!state.disconnectErrorShown) {
        state.disconnectErrorShown = true;
        toast(err.message, true);
      }
      return;
    }
    toast(err.message, true);
  }

  async function copyText(text, label = "Copied") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(label);
    }
  }

  function twoStepConfirm(btn, confirmLabel, onConfirm) {
    if (btn.dataset.armed === "1") {
      btn.dataset.armed = "";
      const prev = state.confirmTimers.get(btn);
      if (prev) clearTimeout(prev);
      state.confirmTimers.delete(btn);
      btn.textContent = btn.dataset.origLabel || btn.textContent;
      onConfirm();
      return;
    }
    btn.dataset.origLabel = btn.textContent;
    btn.dataset.armed = "1";
    btn.textContent = confirmLabel;
    const t = setTimeout(() => {
      btn.dataset.armed = "";
      btn.textContent = btn.dataset.origLabel || btn.textContent;
      state.confirmTimers.delete(btn);
    }, 3500);
    state.confirmTimers.set(btn, t);
  }

  async function api(method, path, body) {
    const headers = { "X-Requested-With": "outpost-admin" };
    if (state.desktopToken) {
      headers["X-Outpost-Desktop-Token"] = state.desktopToken;
    }
    const opts = { method, headers, credentials: "same-origin" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, opts);
    } catch {
      const err = new Error("Cannot reach Outpost Server");
      err.isNetworkError = true;
      throw err;
    }
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }
    if (!res.ok) {
      if (res.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/state") {
        await checkAuth();
      }
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.retryAfter = res.headers.get("Retry-After");
      err.data = data;
      throw err;
    }
    state.disconnectErrorShown = false;
    return data;
  }

  /* Theme */
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem("outpost_server_theme", t);
    $("themeIconSun").classList.toggle("hidden", t !== "dark");
    $("themeIconMoon").classList.toggle("hidden", t !== "light");
    const desk = desktopAPI();
    if (desk && typeof desk.SetTheme === "function") {
      desk.SetTheme(t).catch(() => {});
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("outpost_server_theme");
    applyTheme(saved || "dark");
  }

  /* Auth & Bootstrap */
  async function checkAuth() {
    const desk = desktopAPI();
    if (desk && typeof desk.GetDesktopToken === "function") {
      try {
        state.desktopToken = (await desk.GetDesktopToken()) || "";
        state.desktopMode = true;
      } catch {
        state.desktopMode = false;
      }
    }

    const auth = await api("GET", "/api/auth/state");
    state.auth = auth;
    if (auth.desktopMode) state.desktopMode = true;
    if (auth.version) $("sidebarVersion").textContent = "v" + auth.version;

    if (auth.needsSetup) {
      showAuthScreen("setup");
      return;
    }
    if (!auth.authenticated) {
      showAuthScreen("login");
      return;
    }
    showAppShell();
  }

  function showAuthScreen(mode) {
    stopPolling();
    clearLoginRetryCountdown();
    $("appShell").classList.add("hidden");
    $("authScreen").classList.remove("hidden");
    $("authError").classList.add("hidden");
    if (mode === "setup") {
      $("authHeading").textContent = "Set up Outpost Server";
      $("authSubtext").textContent = "Create the initial administrator account";
      $("loginForm").classList.add("hidden");
      $("setupForm").classList.remove("hidden");
      validateSetupPasswords(false);
      setTimeout(() => $("setupPass").focus(), 30);
    } else {
      $("authHeading").textContent = "Sign in to Outpost Server";
      $("authSubtext").textContent = "Administrator account required";
      $("setupForm").classList.add("hidden");
      $("loginForm").classList.remove("hidden");
      setTimeout(() => $("loginUser").focus(), 30);
    }
  }

  function showAuthError(msg) {
    const el = $("authError");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  async function showAppShell() {
    $("authScreen").classList.add("hidden");
    $("appShell").classList.remove("hidden");

    const user = state.auth && state.auth.user;
    $("adminUserLabel").textContent = user ? (user.displayName || user.username) : "Admin";
    $("logoutBtn").classList.toggle("hidden", state.desktopMode);
    $("openWebAdminBtn").classList.toggle("hidden", !state.desktopMode);
    $("desktopSettingsGroup").classList.toggle("hidden", !state.desktopMode);
    $("openDataDirBtn").classList.toggle("hidden", !state.desktopMode);

    if (state.desktopMode) {
      const desk = desktopAPI();
      if (desk && typeof desk.GetAutostart === "function") {
        try {
          state.winStartup = Boolean(await desk.GetAutostart());
        } catch {
          state.winStartup = false;
        }
      }
    }

    await refreshAll();
    startPolling();
    checkForUpdates(false, true);
  }

  function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(() => {
      if (document.hidden || !LIVE_VIEWS.has(state.view)) return;
      if (state.view === "overview") {
        refreshOverviewQuiet();
      } else if (state.view === "sessions") {
        refreshSessionsAndStorage(true);
      } else if (state.view === "logs") {
        refreshLogs(true);
      }
    }, 4000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  /* Navigation */
  function setView(viewName, force = false) {
    if (!force && state.view === "settings" && viewName !== "settings" && state.settingsDirty) {
      showConfirmModal({
        title: "Discard unsaved settings?",
        message: "You have unsaved changes in Settings. Leave without saving?",
        confirmLabel: "Discard & leave",
        danger: true,
        onConfirm: () => {
          renderSettings();
          setView(viewName, true);
        },
      });
      return;
    }

    state.view = viewName;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((s) => {
      s.classList.toggle("hidden", s.id !== `view-${viewName}`);
    });
    setSidebarOpen(false);

    if (viewName === "overview") refreshOverviewQuiet();
    if (viewName === "users") refreshUsers();
    if (viewName === "rooms") refreshRooms();
    if (viewName === "sessions") refreshSessionsAndStorage();
    if (viewName === "logs") refreshLogs();
    if (viewName === "settings") refreshConfig();
  }

  /* Data Refreshers */
  async function refreshAll() {
    await Promise.all([
      refreshStatusOnly(),
      refreshUsers(),
      refreshRooms(),
      refreshSessionsAndStorage(),
      refreshLogs(),
      refreshConfig(),
    ]);
  }

  async function refreshStatusOnly(quiet = false) {
    try {
      state.status = await api("GET", "/api/status");
      renderStatus();
    } catch (e) {
      if (quiet) {
        handlePollError(e);
      } else {
        toast(e.message, true);
      }
    }
  }

  async function refreshOverviewQuiet() {
    try {
      const [status, sess, logs] = await Promise.all([
        api("GET", "/api/status"),
        api("GET", "/api/sessions"),
        api("GET", "/api/logs"),
      ]);
      state.status = status;
      state.sessions = sess.sessions || [];
      state.logs = logs.lines || [];
      renderStatus();
      renderOverviewSessions();
      renderLogs();
    } catch (e) {
      handlePollError(e);
    }
  }

  async function refreshUsers() {
    try {
      const data = await api("GET", "/api/users");
      state.users = data.users || [];
      renderUsersTable();
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function refreshRooms() {
    try {
      const data = await api("GET", "/api/rooms");
      state.rooms = data.rooms || [];
      renderRoomsTable();
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function refreshSessionsAndStorage(quiet = false) {
    try {
      const [sess, stor] = await Promise.all([
        api("GET", "/api/sessions"),
        api("GET", "/api/storage"),
      ]);
      state.sessions = sess.sessions || [];
      state.storage = stor;
      renderSessionsTable();
      renderStorage();
      renderOverviewSessions();
    } catch (e) {
      if (quiet) {
        handlePollError(e);
      } else {
        toast(e.message, true);
      }
    }
  }

  async function refreshLogs(quiet = false) {
    try {
      const data = await api("GET", "/api/logs");
      state.logs = data.lines || [];
      renderLogs();
    } catch (e) {
      if (quiet) {
        handlePollError(e);
      } else {
        toast(e.message, true);
      }
    }
  }

  async function refreshConfig() {
    try {
      state.configData = await api("GET", "/api/config");
      renderSettings();
    } catch (e) {
      toast(e.message, true);
    }
  }

  /* Renderers */
  function renderStatus() {
    const s = state.status;
    if (!s) return;

    $("sidebarVersion").textContent = "v" + (s.version || "0.4.0");
    $("overviewTitle").textContent = s.companyName || "Overview";

    const dot = $("serverDot");
    dot.className = "dot " + (s.running ? "ok" : "danger");
    $("serverStatusLabel").textContent = s.running ? "Running" : "Stopped";

    const pwr = $("sidebarPowerBtn");
    const restartSideBtn = $("sidebarRestartBtn");
    if (s.canControl) {
      pwr.classList.remove("hidden");
      pwr.textContent = s.running ? "Stop" : "Start";
      restartSideBtn.classList.remove("hidden");
      restartSideBtn.disabled = !s.running;
    } else {
      pwr.classList.add("hidden");
      restartSideBtn.classList.add("hidden");
    }

    const cfg = (state.configData && state.configData.config) || {};
    const noAdmin = Boolean(s.noAdmin || cfg.noAdmin);
    const adminListen = String(s.adminListen || cfg.adminListen || "").trim();
    const webAdminUnavailable = noAdmin || !adminListen || s.adminAvailable === false;
    const webAdminBtn = $("openWebAdminBtn");
    if (webAdminBtn) {
      webAdminBtn.classList.toggle("hidden", !state.desktopMode || webAdminUnavailable);
      webAdminBtn.disabled = webAdminUnavailable;
      webAdminBtn.title = noAdmin
        ? "Web Admin is disabled"
        : webAdminUnavailable
        ? "Web Admin is unavailable"
        : "Open Web Admin in browser";
    }

    if (typeof s.fullRestartRequired === "boolean") {
      state.fullRestartRequired = s.fullRestartRequired;
    }
    const fullRestart = Boolean(s.fullRestartRequired || state.fullRestartRequired);
    const hotRestart = Boolean(s.restartRequired && s.running);
    const banner = $("restartBanner");
    const bannerText = $("restartBannerText");
    const bannerBtn = $("restartServerBtn");
    if (fullRestart) {
      banner.className = "banner banner-danger";
      bannerText.textContent = "AdminListen, NoAdmin, AdminTLS, or DataDir settings changed. Restart the Outpost Server app/process to apply them.";
      if (hotRestart) {
        bannerBtn.textContent = "Restart XMPP only";
        bannerBtn.classList.remove("hidden");
      } else {
        bannerBtn.classList.add("hidden");
      }
    } else if (hotRestart) {
      banner.className = "banner banner-warn";
      bannerText.textContent = "Listener or TLS settings changed. Restart the server to apply them.";
      bannerBtn.textContent = "Restart server";
      bannerBtn.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    $("ovConnectAddr").textContent = s.connectHost || s.xmppListen || "127.0.0.1:15121";
    const altEl = $("ovConnectAltList");
    const addrs = Array.isArray(s.connectAddresses) ? s.connectAddresses : [];
    if (addrs.length > 1) {
      altEl.innerHTML = addrs.map((item) => `
        <button type="button" class="connect-alt-chip" data-copy-addr="${esc(item.address)}" title="Copy ${esc(item.label)} address">
          <span class="connect-alt-label">${esc(item.label)}</span>
          <span class="mono">${esc(item.address)}</span>
        </button>
      `).join("");
      altEl.classList.remove("hidden");
    } else {
      altEl.innerHTML = "";
      altEl.classList.add("hidden");
    }
    const tls = s.tls || {};
    $("ovTlsStatus").textContent = !tls.enabled
      ? "Disabled"
      : tls.source === "custom"
      ? "Custom PEM"
      : tls.required
      ? "STARTTLS (required)"
      : "STARTTLS (auto)";
    $("ovRelayAddr").textContent = s.relayEnabled
      ? `${portPart(s.relayTlsListen)} / ${portPart(s.relayListen)}`
      : "Disabled";
    $("ovUptime").textContent = s.running ? formatUptime(s.uptimeSeconds) : "Stopped";

    const st = s.stats || {};
    const dk = s.disk || {};
    $("statSessions").textContent = String(st.activeSessions || 0);
    $("statUsers").textContent = `${st.activeUsers || 0}/${st.totalUsers || 0}`;
    $("statRooms").textContent = String(st.activeRooms || 0);
    $("statMessages").textContent = String(st.totalMessages || 0);
    $("statOffline").textContent = String((st.offlineMessages || 0) + (st.offlineFiles || 0));
    $("statDisk").textContent = formatBytes(dk.totalBytes || 0);

    $("navUsersCount").textContent = String(st.totalUsers || 0);
    $("navRoomsCount").textContent = String(st.activeRooms || 0);
    $("navSessionsCount").textContent = String(st.activeSessions || 0);

    // Sync group filter options without disrupting a focused <select>
    const sel = $("usersGroupFilter");
    const groups = st.groups || [];
    const groupKey = groups.join("\u0000");
    if (document.activeElement !== sel && groupKey !== state.lastGroupKey) {
      const prev = sel.value;
      sel.innerHTML = `<option value="">All departments</option>` +
        groups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
      if (groups.includes(prev)) sel.value = prev;
      state.lastGroupKey = groupKey;
    }
  }

  function portPart(addr) {
    if (!addr) return "—";
    const idx = addr.lastIndexOf(":");
    return idx >= 0 ? addr.slice(idx + 1) : addr;
  }

  function renderOverviewSessions() {
    const box = $("ovSessionsList");
    const list = state.sessions || [];
    if (!list.length) {
      box.innerHTML = `<div class="empty-state"><p>No clients connected. Point Outpost Phoenix at <code class="mono">${esc($("ovConnectAddr").textContent)}</code> to sign in.</p></div>`;
      return;
    }
    box.innerHTML = list.slice(0, 6).map((s) => `
      <div class="compact-row">
        <div>
          <div class="cell-primary">${esc(s.displayName || s.username)}</div>
          <div class="cell-sub mono">${esc(s.fullJid)}</div>
        </div>
        <span class="badge ${s.tls ? "badge-info" : ""}">${s.tls ? "TLS" : "Plain"}</span>
      </div>
    `).join("");
  }

  function getFilteredLogs() {
    const lines = state.logs || [];
    const lvlFilter = state.logLevelFilter || "all";
    const q = ($("logsSearch") && $("logsSearch").value ? $("logsSearch").value : "").trim().toLowerCase();
    return lines.filter((l) => {
      const lvl = classifyLogEntry(l);
      if (lvlFilter !== "all" && lvl !== lvlFilter) return false;
      if (q) {
        const hay = `${l.time || ""} ${lvl} ${l.message || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function formatLogsAsText(entries) {
    return entries.map((l) => {
      const lvl = classifyLogEntry(l).toUpperCase();
      return `${l.time || ""} [${lvl}] ${l.message || ""}`.trim();
    }).join("\n");
  }

  function renderLogs() {
    const lines = state.logs || [];
    const ovBox = $("ovLogTail");
    if (ovBox) {
      if (!lines.length) {
        ovBox.innerHTML = `<div class="empty-state">No log entries yet.</div>`;
      } else {
        const atBottom = ovBox.scrollHeight - ovBox.scrollTop - ovBox.clientHeight < 30;
        ovBox.innerHTML = lines.slice(-80).map((l) => {
          const lvl = classifyLogEntry(l);
          return `
            <div class="log-line ${esc(lvl)}">
              <span class="log-time">${esc(formatTimeShort(l.time))}</span>
              <span class="log-msg">${esc(l.message)}</span>
            </div>
          `;
        }).join("");
        if (atBottom) ovBox.scrollTop = ovBox.scrollHeight;
      }
    }

    const fullBox = $("logsFullBox");
    const countEl = $("logsCountLabel");
    if (fullBox) {
      const filtered = getFilteredLogs();
      if (countEl) {
        const total = lines.length;
        const unit = filtered.length === 1 ? "entry" : "entries";
        countEl.textContent = filtered.length === total
          ? `${filtered.length} ${unit}`
          : `${filtered.length} / ${total} ${unit}`;
      }
      if (!filtered.length) {
        fullBox.innerHTML = `<div class="empty-state">${lines.length ? "No matching log entries." : "No log entries yet."}</div>`;
      } else {
        const atBottom = fullBox.scrollHeight - fullBox.scrollTop - fullBox.clientHeight < 30;
        fullBox.innerHTML = filtered.map((l) => {
          const lvl = classifyLogEntry(l);
          return `
            <div class="log-line ${esc(lvl)}">
              <span class="log-time">${esc(formatTimeShort(l.time))}</span>
              <span class="log-level">${esc(lvl)}</span>
              <span class="log-msg">${esc(l.message)}</span>
            </div>
          `;
        }).join("");
        if (atBottom) fullBox.scrollTop = fullBox.scrollHeight;
      }
    }
  }

  function renderUsersTable() {
    const q = ($("usersSearch").value || "").trim().toLowerCase();
    const grp = $("usersGroupFilter").value || "";
    const statusFilter = $("usersStatusFilter").value || "all";

    const filtered = state.users.filter((u) => {
      if (grp && u.groupName !== grp) return false;
      if (statusFilter === "active" && !u.isActive) return false;
      if (statusFilter === "disabled" && u.isActive) return false;
      if (statusFilter === "online" && !u.online) return false;
      if (q) {
        const hay = `${u.displayName} ${u.username} ${u.jid} ${u.groupName} ${u.email}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const tbody = $("usersTableBody");
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state">No matching users.</div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map((u) => {
      const roleCls = String(u.role).toUpperCase() === "A" ? "badge-accent" : "";
      const statusBadge = !u.isActive
        ? `<span class="badge badge-danger">Disabled</span>`
        : u.online
        ? `<span class="badge badge-ok">Online</span>`
        : `<span class="badge">Active</span>`;
      return `
        <tr class="clickable" tabindex="0" role="button" aria-label="Edit user ${esc(u.displayName || u.username)}" data-user-id="${u.id}">
          <td>
            <div class="cell-primary">${esc(u.displayName || u.username)}</div>
            <div class="cell-sub mono">${esc(u.username)}</div>
          </td>
          <td class="mono muted">${esc(u.jid)}</td>
          <td>${esc(u.groupName || "—")}</td>
          <td><span class="badge ${roleCls}">${esc(roleLabel(u.role))}</span></td>
          <td>${statusBadge}</td>
          <td class="col-right mono">${u.sessionCount || 0}</td>
        </tr>
      `;
    }).join("");
  }

  function renderRoomsTable() {
    const q = ($("roomsSearch").value || "").trim().toLowerCase();
    const statusFilter = state.roomStatusFilter || "active";
    const filtered = state.rooms.filter((r) => {
      if (statusFilter === "active" && !r.isActive) return false;
      if (statusFilter === "archived" && r.isActive) return false;
      if (!q) return true;
      return `${r.name} ${r.key}`.toLowerCase().includes(q);
    });

    const tbody = $("roomsTableBody");
    if (!filtered.length) {
      const emptyMsg = statusFilter === "archived"
        ? "No archived rooms."
        : q
        ? "No matching rooms."
        : "No active rooms yet. Create one to test group messaging.";
      tbody.innerHTML = `<tr><td colspan="5"><div class="empty-state">${emptyMsg}</div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map((r) => {
      const badges = [];
      if (!r.isActive) badges.push(`<span class="badge badge-danger">Archived</span>`);
      if (r.adminOnly) badges.push(`<span class="badge badge-warn">Admin only</span>`);
      if (!r.allowLeave) badges.push(`<span class="badge">Locked</span>`);
      if (!badges.length) badges.push(`<span class="badge">Open</span>`);
      return `
        <tr class="clickable" tabindex="0" role="button" aria-label="${r.isActive ? "Edit" : "Inspect archived"} room ${esc(r.name || r.key)}" data-room-key="${esc(r.key)}">
          <td><div class="cell-primary">${esc(r.name || r.key)}</div></td>
          <td class="mono muted">${esc(r.key)}</td>
          <td class="mono">${r.memberCount || 0}</td>
          <td>${badges.join(" ")}</td>
          <td class="muted">${esc(formatDateShort(r.updatedAt))}</td>
        </tr>
      `;
    }).join("");
  }

  function roomNameForKey(key) {
    const k = String(key || "");
    const found = state.rooms.find((r) => r.key === k);
    return (found && found.name) || k;
  }

  function renderSessionsTable() {
    const tbody = $("sessionsTableBody");
    const list = state.sessions || [];
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="8"><div class="empty-state">No active client sessions.</div></td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((s) => {
      const pres = s.invisible ? "Invisible" : (s.show || "Online");
      const statusText = String(s.status || "").trim();
      const joined = Array.isArray(s.joinedRooms) ? s.joinedRooms.filter(Boolean) : [];
      const roomsHtml = joined.length
        ? `<div class="room-badges">${joined.map((rk) => `<span class="badge" title="${esc(rk)}">${esc(roomNameForKey(rk))}</span>`).join("")}</div>`
        : `<span class="muted">—</span>`;
      return `
        <tr>
          <td>
            <div class="cell-primary">${esc(s.displayName || s.username)}</div>
            <div class="cell-sub mono">${esc(s.username)}</div>
          </td>
          <td class="mono">${esc(s.fullJid)}</td>
          <td>
            <span class="badge ${s.invisible ? "" : "badge-ok"}">${esc(pres)}</span>
            ${statusText ? `<div class="cell-sub">${esc(statusText)}</div>` : ""}
          </td>
          <td>${roomsHtml}</td>
          <td><span class="badge ${s.tls ? "badge-info" : ""}">${s.tls ? "TLS" : "Plain"}</span></td>
          <td class="mono muted">${esc(s.remoteAddr || "—")}</td>
          <td class="mono muted">${esc(formatTimeShort(s.connectedAt))}</td>
          <td class="col-right">
            <button type="button" class="btn btn-ghost btn-xs" data-kick-sid="${esc(s.sessionId)}">Disconnect</button>
          </td>
        </tr>
      `;
    }).join("");
  }

  function renderStorage() {
    const st = state.storage;
    if (!st) return;
    const dk = st.disk || {};
    $("storDbBytes").textContent = formatBytes(dk.dbBytes || 0);
    $("storFilesBytes").textContent = formatBytes(dk.filesBytes || 0);
    $("storPhotosBytes").textContent = formatBytes(dk.photosBytes || 0);
    const tmpBytes = st.tmpBytes != null ? st.tmpBytes : (dk.tmpBytes || 0);
    const tmpFiles = st.tmpFiles != null ? st.tmpFiles : (dk.tmpFiles || 0);
    $("storTmpBytes").textContent = tmpFiles > 0 ? `${formatBytes(tmpBytes)} (${tmpFiles})` : formatBytes(tmpBytes);
    $("storTmpBytes").title = `${formatBytes(tmpBytes)} across ${tmpFiles} temp file(s)`;
    $("storQueuedMsgs").textContent = String(st.offlineMessages || 0);

    const files = st.offlineFiles || [];
    $("offlineFilesWrap").classList.toggle("hidden", files.length === 0);
    $("offlineFilesBody").innerHTML = files.map((f) => {
      const fileId = f.id != null && f.id !== "" ? String(f.id) : String(f.offerId || "");
      const recipient = f.recipientName || f.targetName || (f.targetUid ? `User #${f.targetUid}` : "—");
      const sender = f.senderName || (f.senderUid ? `User #${f.senderUid}` : "—");
      const fileName = f.fileName || f.filename || "—";
      const offerId = f.offerId || fileId || "—";
      return `
        <tr>
          <td>${esc(recipient)}</td>
          <td>${esc(sender)}</td>
          <td class="break-all">${esc(fileName)}</td>
          <td class="mono muted">${esc(offerId)}</td>
          <td class="mono">${formatBytes(f.size)}</td>
          <td class="muted">${esc(formatDateShort(f.expiresAt))}</td>
          <td class="col-right">
            <button type="button" class="btn btn-ghost btn-xs" data-delete-offline-file="${esc(fileId)}" data-delete-file-name="${esc(fileName)}">Delete</button>
          </td>
        </tr>
      `;
    }).join("");
  }

  function setSettingsDirty(dirty) {
    state.settingsDirty = Boolean(dirty);
    $("settingsSaveBar").classList.toggle("hidden", !state.settingsDirty);
  }

  function clearSettingsErrors() {
    setFieldError($("cfgListen"), $("cfgListenErr"), "");
    setFieldError($("cfgAdminListen"), $("cfgAdminListenErr"), "");
    setFieldError($("cfgRelayTLS"), $("cfgRelayTLSErr"), "");
    setFieldError($("cfgRelayPlain"), $("cfgRelayPlainErr"), "");
    setFieldError($("cfgMaxFileMB"), $("cfgMaxFileErr"), "");
    setFieldError($("cfgMaxPhotoMB"), $("cfgMaxPhotoErr"), "");
  }

  function updateAdminTlsWarning() {
    const adminTls = $("cfgAdminTLS").checked;
    const adminListen = $("cfgAdminListen").value.trim();
    const nonLoopbackPlain = !adminTls && !isLoopbackListen(adminListen);
    $("adminTlsWarning").classList.toggle("hidden", !nonLoopbackPlain);
    $("allowPlaintextAdminRow").classList.toggle("hidden", !nonLoopbackPlain && !$("cfgAllowPlaintextAdmin").checked);
  }

  function validateSettingsForm() {
    clearSettingsErrors();
    let firstErr = "";
    const recordErr = (inputEl, errEl, msg) => {
      if (!msg) return;
      setFieldError(inputEl, errEl, msg);
      if (!firstErr) firstErr = msg;
    };

    const base = (state.configData && state.configData.config) || {};
    recordErr($("cfgListen"), $("cfgListenErr"), validateHostPort($("cfgListen").value, "XMPP listen address", false));
    recordErr($("cfgAdminListen"), $("cfgAdminListenErr"), validateHostPort($("cfgAdminListen").value, "Web admin listen address", Boolean(base.noAdmin)));

    const noRelay = $("cfgNoRelay").checked;
    if (!noRelay) {
      recordErr($("cfgRelayTLS"), $("cfgRelayTLSErr"), validateHostPort($("cfgRelayTLS").value, "File relay (TLS)", false));
      recordErr($("cfgRelayPlain"), $("cfgRelayPlainErr"), validateHostPort($("cfgRelayPlain").value, "File relay (plain)", false));
    }

    const maxFileRaw = $("cfgMaxFileMB").value.trim();
    const maxFileVal = Number(maxFileRaw);
    if (!maxFileRaw || !Number.isFinite(maxFileVal) || !Number.isInteger(maxFileVal) || maxFileVal < 1 || maxFileVal > 4096) {
      recordErr($("cfgMaxFileMB"), $("cfgMaxFileErr"), "Must be a whole number between 1 and 4096 MiB");
    }

    const maxPhotoRaw = $("cfgMaxPhotoMB").value.trim();
    const maxPhotoVal = Number(maxPhotoRaw);
    if (!maxPhotoRaw || !Number.isFinite(maxPhotoVal) || !Number.isInteger(maxPhotoVal) || maxPhotoVal < 1 || maxPhotoVal > 100) {
      recordErr($("cfgMaxPhotoMB"), $("cfgMaxPhotoErr"), "Must be a whole number between 1 and 100 MiB");
    }

    return firstErr;
  }

  function renderSettings() {
    const d = state.configData;
    if (!d || !d.config) return;
    const c = d.config;

    $("cfgCompanyName").value = c.companyName || "";
    $("cfgDomain").value = c.domain || "a";
    $("cfgListen").value = c.listen || "0.0.0.0:15121";
    $("cfgAdminListen").value = c.adminListen || "127.0.0.1:15123";
    $("cfgRelayTLS").value = c.relayTlsListen || "0.0.0.0:15122";
    $("cfgRelayPlain").value = c.relayListen || "0.0.0.0:15135";
    $("cfgPublicHost").value = c.publicHost || "";

    const adminTls = Boolean(c.adminTLS !== undefined ? c.adminTLS : c.adminTls);
    const noTls = Boolean(c.noTLS !== undefined ? c.noTLS : c.noTls);
    const requireTls = Boolean(c.requireTLS !== undefined ? c.requireTLS : c.requireTls);
    $("cfgAdminTLS").checked = adminTls;
    $("cfgAllowPlaintextAdmin").checked = Boolean(c.allowPlaintextAdmin);
    $("cfgStartTLSMode").value = noTls ? "disabled" : requireTls ? "required" : "auto";
    $("cfgAllowInsecure").checked = Boolean(c.allowInsecureRemote);
    $("cfgTLSCert").value = c.tlsCert || "";
    $("cfgTLSKey").value = c.tlsKey || "";

    $("cfgMaxFileMB").value = Math.max(1, Math.round((c.maxFileBytes || (100 << 20)) / (1 << 20)));
    $("cfgMaxPhotoMB").value = Math.max(1, Math.round((c.maxPhotoBytes || (5 << 20)) / (1 << 20)));
    $("cfgNoRelay").checked = Boolean(c.noRelay);
    $("cfgDataDir").textContent = d.dataDir || "—";

    $("cfgAutoStartServer").checked = c.autoStartServer !== false;
    $("cfgMinimizeToTray").checked = c.minimizeToTray !== false;
    $("cfgWinStartup").checked = state.winStartup;
    $("cfgIncludePrereleases").checked = Boolean(c.includePrereleases);
    renderUpdates();

    const tls = d.tls || {};
    $("tlsSummary").textContent = !tls.enabled
      ? "TLS disabled"
      : tls.source === "custom"
      ? "Custom PEM certificate"
      : "Auto-generated self-signed certificate";
    $("tlsSubject").textContent = tls.subject || "—";
    $("tlsExpiry").textContent = tls.notAfter ? formatDateShort(tls.notAfter) : "—";
    const sans = Array.isArray(tls.sans) ? tls.sans.filter(Boolean) : [];
    const sansRow = $("tlsSansRow");
    if (sans.length) {
      $("tlsSans").textContent = sans.join(", ");
      sansRow.classList.remove("hidden");
    } else {
      $("tlsSans").textContent = "—";
      sansRow.classList.add("hidden");
    }
    $("tlsFingerprint").textContent = tls.fingerprint || "—";
    $("regenTlsBtn").classList.toggle("hidden", !tls.enabled || tls.source === "custom");

    updateAdminTlsWarning();
    clearSettingsErrors();
    setSettingsDirty(false);
  }

  function readSettingsForm() {
    const base = (state.configData && state.configData.config) || {};
    const out = {
      ...base,
      companyName: $("cfgCompanyName").value.trim(),
      domain: $("cfgDomain").value.trim(),
      listen: $("cfgListen").value.trim(),
      adminListen: $("cfgAdminListen").value.trim(),
      relayTlsListen: $("cfgRelayTLS").value.trim(),
      relayListen: $("cfgRelayPlain").value.trim(),
      publicHost: $("cfgPublicHost").value.trim(),
      allowPlaintextAdmin: $("cfgAllowPlaintextAdmin").checked,
      allowInsecureRemote: $("cfgAllowInsecure").checked,
      tlsCert: $("cfgTLSCert").value.trim(),
      tlsKey: $("cfgTLSKey").value.trim(),
      maxFileBytes: Math.max(1, Number($("cfgMaxFileMB").value) || 100) * (1 << 20),
      maxPhotoBytes: Math.max(1, Number($("cfgMaxPhotoMB").value) || 5) * (1 << 20),
      noRelay: $("cfgNoRelay").checked,
      autoStartServer: $("cfgAutoStartServer").checked,
      minimizeToTray: $("cfgMinimizeToTray").checked,
      includePrereleases: $("cfgIncludePrereleases").checked,
    };
    const setKey = (primary, alt, val) => {
      if (alt in base && !(primary in base)) {
        out[alt] = val;
      } else {
        delete out[alt];
        out[primary] = val;
      }
    };
    const mode = $("cfgStartTLSMode").value || "auto";
    setKey("adminTls", "adminTLS", $("cfgAdminTLS").checked);
    setKey("noTls", "noTLS", mode === "disabled");
    setKey("requireTls", "requireTLS", mode === "required");
    return out;
  }

  /* Release Updates */
  async function checkForUpdates(force = false, silent = false) {
    const btn = $("checkUpdatesBtn");
    if (btn) btn.disabled = true;
    if (!silent) {
      $("updateStatusBadge").textContent = "Checking…";
      $("updateStatusBadge").className = "badge";
    }
    try {
      const pre = $("cfgIncludePrereleases")
        ? $("cfgIncludePrereleases").checked
        : Boolean(state.configData && state.configData.config && state.configData.config.includePrereleases);
      const q = new URLSearchParams();
      if (force) q.set("force", "1");
      q.set("prerelease", pre ? "1" : "0");
      const res = await api("GET", `/api/updates?${q.toString()}`);
      state.updateInfo = res.info || null;
      state.updateProgress = res.progress || null;
      renderUpdates();
      if (state.updateProgress && state.updateProgress.active) {
        startUpdateProgressPoll();
      }
      if (!silent && state.updateInfo) {
        if (state.updateInfo.error) {
          toast(state.updateInfo.error, true);
        } else if (state.updateInfo.hasUpdate) {
          toast(`Outpost Server v${state.updateInfo.latestVersion} is available`);
        } else {
          toast("Outpost Server is up to date");
        }
      }
    } catch (err) {
      if (!silent) toast(err.message, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function renderUpdates() {
    const info = state.updateInfo;
    const prog = state.updateProgress;
    const ver = (info && info.currentVersion) || (state.status && state.status.version) || "0.4.1";
    $("updateVersionLabel").textContent = `v${ver}`;

    const badge = $("updateStatusBadge");
    const meta = $("updateMetaText");
    const link = $("updateReleaseLink");
    const applyBtn = $("applyUpdateBtn");
    const notesBox = $("updateNotesBox");
    const navDot = $("navUpdateDot");

    if (!info) {
      badge.textContent = "Not checked";
      badge.className = "badge";
      meta.textContent = "Checks GitHub Releases for new Outpost Server builds.";
      link.classList.add("hidden");
      applyBtn.classList.add("hidden");
      notesBox.classList.add("hidden");
      navDot.classList.add("hidden");
    } else if (info.error) {
      badge.textContent = "Check failed";
      badge.className = "badge badge-danger";
      meta.textContent = info.error;
      link.classList.toggle("hidden", !info.releaseUrl);
      if (info.releaseUrl) link.href = info.releaseUrl;
      applyBtn.classList.add("hidden");
      notesBox.classList.add("hidden");
      navDot.classList.add("hidden");
    } else if (info.hasUpdate) {
      badge.textContent = `v${info.latestVersion} available`;
      badge.className = "badge badge-ok";
      const sizeStr = info.assetSize ? ` · ${formatBytes(info.assetSize)}` : "";
      meta.textContent = info.canApply
        ? `Ready to install v${info.latestVersion}${sizeStr}. The server stops briefly and restarts automatically.`
        : `Release v${info.latestVersion} is available on GitHub.`;
      link.classList.toggle("hidden", !info.releaseUrl);
      if (info.releaseUrl) link.href = info.releaseUrl;
      const busy = Boolean(prog && prog.active);
      applyBtn.classList.toggle("hidden", !info.canApply);
      applyBtn.disabled = busy;
      if (info.releaseNotes && info.releaseNotes.trim()) {
        notesBox.textContent = info.releaseNotes.trim();
        notesBox.classList.remove("hidden");
      } else {
        notesBox.classList.add("hidden");
      }
      navDot.classList.remove("hidden");
    } else {
      badge.textContent = "Up to date";
      badge.className = "badge badge-ok";
      meta.textContent = info.checkedAt
        ? `Latest release v${info.latestVersion || ver} · Checked ${formatTimeShort(info.checkedAt)}`
        : "You are running the latest release.";
      link.classList.toggle("hidden", !info.releaseUrl);
      if (info.releaseUrl) link.href = info.releaseUrl;
      applyBtn.classList.add("hidden");
      notesBox.classList.add("hidden");
      navDot.classList.add("hidden");
    }

    const wrap = $("updateProgressWrap");
    const fill = $("updateProgressFill");
    const lbl = $("updateProgressLabel");
    if (prog && (prog.active || prog.stage === "error" || prog.stage === "restarting")) {
      wrap.classList.remove("hidden");
      const pct = Math.max(0, Math.min(100, Number(prog.percent) || 0));
      fill.style.width = `${pct}%`;
      if (prog.stage === "downloading") {
        lbl.textContent = prog.totalBytes > 0
          ? `Downloading ${formatBytes(prog.bytesDownloaded)} / ${formatBytes(prog.totalBytes)} (${pct}%)`
          : `Downloading ${formatBytes(prog.bytesDownloaded)}…`;
      } else if (prog.stage === "verifying") {
        lbl.textContent = "Verifying SHA-256 checksum…";
      } else if (prog.stage === "installing") {
        lbl.textContent = "Swapping executable…";
      } else if (prog.stage === "restarting") {
        lbl.textContent = "Restarting Outpost Server Manager…";
      } else if (prog.stage === "error") {
        lbl.textContent = prog.error || "Update failed";
      }
    } else {
      wrap.classList.add("hidden");
    }
  }

  function stopUpdateProgressPoll() {
    if (state.updatePollTimer) {
      clearInterval(state.updatePollTimer);
      state.updatePollTimer = null;
    }
  }

  function startUpdateProgressPoll() {
    stopUpdateProgressPoll();
    state.updatePollTimer = setInterval(async () => {
      try {
        const prog = await api("GET", "/api/updates/progress");
        state.updateProgress = prog;
        renderUpdates();
        if (!prog.active) {
          stopUpdateProgressPoll();
          if (prog.stage === "error" && prog.error) {
            toast(prog.error, true);
          }
        }
      } catch {
        // Expected once the old process shuts down to hand off to the updated binary.
        if (state.updateProgress && state.updateProgress.stage === "restarting") {
          stopUpdateProgressPoll();
        }
      }
    }, 250);
  }

  async function startApplyUpdate() {
    const info = state.updateInfo;
    if (!info || !info.downloadUrl || !info.canApply) return;
    $("applyUpdateBtn").disabled = true;
    try {
      const res = await api("POST", "/api/updates/apply", { downloadUrl: info.downloadUrl });
      state.updateProgress = res.progress || { active: true, stage: "downloading", percent: 0 };
      renderUpdates();
      startUpdateProgressPoll();
    } catch (err) {
      toast(err.message, true);
      $("applyUpdateBtn").disabled = false;
    }
  }

  /* Slide-over Drawer */
  function openDrawer(title, html) {
    $("drawerTitle").textContent = title;
    $("drawerBody").innerHTML = html;
    $("drawerBackdrop").classList.remove("hidden");
    $("drawer").classList.remove("hidden");
    const firstInput = $("drawerBody").querySelector("input, select");
    if (firstInput) setTimeout(() => firstInput.focus(), 40);
  }

  function closeDrawer() {
    $("drawerBackdrop").classList.add("hidden");
    $("drawer").classList.add("hidden");
    $("drawerBody").innerHTML = "";
  }

  /* Create User Drawer */
  function openCreateUserDrawer() {
    openDrawer("New user", `
      <form id="createUserForm" class="stack-md" novalidate>
        <div class="field-row">
          <label class="field">
            <span>Username</span>
            <input id="createUserName" name="username" type="text" placeholder="alice" required />
            <span id="createUserNameErr" class="field-hint field-error hidden"></span>
          </label>
          <label class="field">
            <span>Display name</span>
            <input name="displayName" type="text" placeholder="Alice Rivera" />
          </label>
        </div>
        <label class="field">
          <span>Password</span>
          <div class="pw-row">
            <div class="password-field">
              <input id="createUserPass" name="password" type="password" placeholder="Password (8+ chars for Admin)" required />
              <button type="button" class="pw-toggle" data-toggle-pw="createUserPass" aria-label="Show password" aria-pressed="false" title="Show password">${EYE_OPEN_SVG}</button>
            </div>
            <button id="genUserPassBtn" type="button" class="btn btn-secondary btn-sm">Generate</button>
          </div>
          <span id="createUserPassErr" class="field-hint field-error hidden"></span>
        </label>
        <div class="field-row">
          <label class="field">
            <span>Department</span>
            <input name="groupName" type="text" placeholder="Engineering" />
          </label>
          <label class="field">
            <span>Role</span>
            <select id="createUserRole" name="role">
              <option value="">Member</option>
              <option value="M">Manager</option>
              <option value="A">Admin</option>
            </select>
          </label>
        </div>
        <div class="field-row">
          <label class="field">
            <span>Email</span>
            <input name="email" type="email" placeholder="alice@company.local" />
          </label>
          <label class="field">
            <span>Phone</span>
            <input name="phone" type="text" placeholder="+1 555-0100" />
          </label>
        </div>
        <div class="field-row">
          <label class="field">
            <span>Title</span>
            <input name="title" type="text" placeholder="Developer" />
          </label>
          <label class="field">
            <span>Status message</span>
            <input name="personalMessage" type="text" placeholder="Optional status" />
          </label>
        </div>
        <div class="drawer-actions">
          <button type="button" class="btn btn-ghost" data-close-drawer>Cancel</button>
          <button type="submit" class="btn btn-primary">Create user</button>
        </div>
      </form>
    `);

    $("genUserPassBtn").addEventListener("click", () => {
      const input = $("createUserPass");
      const toggle = document.querySelector('[data-toggle-pw="createUserPass"]');
      input.value = generatePassword(16);
      input.type = "text";
      syncPasswordToggle(input, toggle);
      setFieldError(input, $("createUserPassErr"), "");
      toast("Generated password");
    });

    $("createUserForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const nameInput = $("createUserName");
      const passInput = $("createUserPass");
      const roleVal = $("createUserRole").value;
      const username = nameInput.value.trim();
      const password = passInput.value;

      setFieldError(nameInput, $("createUserNameErr"), "");
      setFieldError(passInput, $("createUserPassErr"), "");

      if (!username) {
        setFieldError(nameInput, $("createUserNameErr"), "Username is required");
        nameInput.focus();
        return;
      }
      if (!password) {
        setFieldError(passInput, $("createUserPassErr"), "Password is required");
        passInput.focus();
        return;
      }
      if (roleVal === "A" && password.length < 8) {
        setFieldError(passInput, $("createUserPassErr"), "Admin password must be at least 8 characters");
        passInput.focus();
        return;
      }

      const fd = new FormData(form);
      const payload = Object.fromEntries(fd.entries());
      payload.username = username;
      try {
        await api("POST", "/api/users", payload);
        toast(`Created ${payload.username}`);
        closeDrawer();
        await Promise.all([refreshUsers(), refreshStatusOnly()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  /* Edit User Drawer */
  function openEditUserDrawer(userId) {
    const u = state.users.find((x) => x.id === userId);
    if (!u) return;

    openDrawer(u.displayName || u.username, `
      <form id="editUserForm" class="stack-md" novalidate>
        <div class="path-row">
          <div>
            <span class="meta-k">Account</span>
            <code class="mono path-val">${esc(u.username)} · ${esc(u.jid)}</code>
          </div>
          <span class="badge ${u.online ? "badge-ok" : ""}">${u.online ? `${u.sessionCount} online` : "Offline"}</span>
        </div>

        <div class="field-row">
          <label class="field">
            <span>Display name</span>
            <input name="displayName" type="text" value="${esc(u.displayName)}" />
          </label>
          <label class="field">
            <span>Department</span>
            <input name="groupName" type="text" value="${esc(u.groupName)}" />
          </label>
        </div>
        <div class="field-row">
          <label class="field">
            <span>Role</span>
            <select name="role">
              <option value="" ${u.role === "" ? "selected" : ""}>Member</option>
              <option value="M" ${u.role === "M" ? "selected" : ""}>Manager</option>
              <option value="A" ${u.role === "A" ? "selected" : ""}>Admin</option>
            </select>
          </label>
          <label class="field">
            <span>Title</span>
            <input name="title" type="text" value="${esc(u.title)}" />
          </label>
        </div>
        <div class="field-row">
          <label class="field">
            <span>Email</span>
            <input name="email" type="email" value="${esc(u.email)}" />
          </label>
          <label class="field">
            <span>Phone</span>
            <input name="phone" type="text" value="${esc(u.phone)}" />
          </label>
        </div>
        <label class="field">
          <span>Status message</span>
          <input name="personalMessage" type="text" value="${esc(u.personalMessage)}" />
        </label>
        <label class="check-row">
          <input name="isActive" type="checkbox" ${u.isActive ? "checked" : ""} />
          <span>Account active</span>
        </label>
        <div class="drawer-actions">
          <button type="button" class="btn btn-ghost" data-close-drawer>Cancel</button>
          <button type="submit" class="btn btn-primary">Save user</button>
        </div>
      </form>

      <form id="resetPassForm" class="drawer-section" novalidate>
        <span class="drawer-section-title">Reset password</span>
        <div class="pw-row">
          <div class="password-field">
            <input id="resetUserPass" name="password" type="password" placeholder="New password (min 8 characters)" minlength="8" required />
            <button type="button" class="pw-toggle" data-toggle-pw="resetUserPass" aria-label="Show password" aria-pressed="false" title="Show password">${EYE_OPEN_SVG}</button>
          </div>
          <button id="genResetPassBtn" type="button" class="btn btn-ghost btn-sm">Generate</button>
          <button type="submit" class="btn btn-secondary btn-sm">Update</button>
        </div>
        <span id="resetPassFeedback" class="field-hint field-error hidden" role="alert"></span>
      </form>

      <div class="drawer-section">
        <span class="drawer-section-title">Session &amp; account actions</span>
        ${u.online ? `
          <div class="danger-zone">
            <span>Force disconnect ${u.sessionCount} session(s)</span>
            <button id="kickUserBtn" type="button" class="btn btn-ghost btn-sm">Disconnect</button>
          </div>
        ` : ""}
        <div class="danger-zone">
          <span>Clear queued offline messages for this user</span>
          <button id="clearUserOfflineBtn" type="button" class="btn btn-ghost btn-sm">Clear offline queue</button>
        </div>
        <div class="danger-zone">
          <span>Permanently delete user</span>
          <button id="deleteUserBtn" type="button" class="btn btn-danger btn-sm">Delete user</button>
        </div>
      </div>
    `);

    $("editUserForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const fd = new FormData(form);
      const payload = {
        displayName: String(fd.get("displayName") || ""),
        groupName: String(fd.get("groupName") || ""),
        role: String(fd.get("role") || ""),
        title: String(fd.get("title") || ""),
        email: String(fd.get("email") || ""),
        phone: String(fd.get("phone") || ""),
        personalMessage: String(fd.get("personalMessage") || ""),
        isActive: form.querySelector('[name="isActive"]').checked,
      };
      try {
        await api("PUT", `/api/users/${u.id}`, payload);
        toast("User updated");
        closeDrawer();
        await Promise.all([refreshUsers(), refreshStatusOnly(), refreshSessionsAndStorage()]);
      } catch (err) {
        toast(err.message, true);
      }
    });

    $("genResetPassBtn").addEventListener("click", () => {
      const input = $("resetUserPass");
      const toggle = document.querySelector('[data-toggle-pw="resetUserPass"]');
      input.value = generatePassword(16);
      input.type = "text";
      syncPasswordToggle(input, toggle);
      setFieldError(input, $("resetPassFeedback"), "");
      toast("Generated password");
    });

    $("resetUserPass").addEventListener("input", () => {
      setFieldError($("resetUserPass"), $("resetPassFeedback"), "");
    });

    $("resetPassForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = $("resetUserPass");
      const feedback = $("resetPassFeedback");
      const pw = input.value;
      if (!pw) {
        setFieldError(input, feedback, "Enter a new password before updating.");
        input.focus();
        return;
      }
      if (pw.length < 8) {
        setFieldError(input, feedback, "Password must be at least 8 characters.");
        input.focus();
        return;
      }
      setFieldError(input, feedback, "");
      try {
        await api("POST", `/api/users/${u.id}/password`, { password: pw });
        input.value = "";
        toast("Password updated");
      } catch (err) {
        setFieldError(input, feedback, err.message);
        toast(err.message, true);
      }
    });

    const kickBtn = $("kickUserBtn");
    if (kickBtn) {
      kickBtn.addEventListener("click", async () => {
        try {
          const res = await api("POST", `/api/users/${u.id}/kick`);
          toast(`Disconnected ${res.disconnected || 0} session(s)`);
          closeDrawer();
          await Promise.all([refreshUsers(), refreshSessionsAndStorage(), refreshStatusOnly()]);
        } catch (err) {
          toast(err.message, true);
        }
      });
    }

    $("clearUserOfflineBtn").addEventListener("click", () => {
      showConfirmModal({
        title: "Clear user offline queue?",
        message: `Remove all queued offline messages waiting for ${u.displayName || u.username}?`,
        confirmLabel: "Clear queue",
        danger: true,
        onConfirm: async () => {
          try {
            const res = await api("POST", "/api/storage/clear-offline-messages", { userId: u.id });
            toast(`Cleared ${res.removed || 0} queued message(s) for ${u.username}`);
            await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly()]);
          } catch (err) {
            toast(err.message, true);
          }
        },
      });
    });

    $("deleteUserBtn").addEventListener("click", (e) => {
      twoStepConfirm(e.currentTarget, "Confirm delete", async () => {
        try {
          await api("DELETE", `/api/users/${u.id}`);
          toast(`Deleted ${u.username}`);
          closeDrawer();
          await Promise.all([refreshUsers(), refreshStatusOnly(), refreshSessionsAndStorage()]);
        } catch (err) {
          toast(err.message, true);
        }
      });
    });
  }

  /* Create Room Drawer */
  function openCreateRoomDrawer() {
    const activeUsers = state.users.filter((u) => u.isActive);
    const ownerOpts = activeUsers.map((u) => `<option value="${u.id}">${esc(u.displayName || u.username)} (${esc(u.username)})</option>`).join("");
    const memberChecks = activeUsers.map((u) => {
      const hay = `${u.displayName || ""} ${u.username || ""} ${u.groupName || ""}`.toLowerCase();
      return `
        <label class="check-row" data-member-filter="${esc(hay)}">
          <input type="checkbox" name="memberId" value="${u.id}" />
          <span>${esc(u.displayName || u.username)} <span class="muted mono">${esc(u.username)}</span></span>
        </label>
      `;
    }).join("");

    openDrawer("New room", `
      <form id="createRoomForm" class="stack-md" novalidate>
        <label class="field">
          <span>Room name</span>
          <input id="createRoomName" name="name" type="text" placeholder="Engineering" required />
          <span id="createRoomNameErr" class="field-hint field-error hidden"></span>
        </label>
        <label class="field">
          <span>Owner</span>
          <select id="createRoomOwner" name="ownerId">${ownerOpts}</select>
          <span id="createRoomOwnerErr" class="field-hint field-error hidden"></span>
        </label>
        <div class="check-stack">
          <label class="check-row">
            <input name="adminOnly" type="checkbox" />
            <span>Admin-only posting</span>
          </label>
          <label class="check-row">
            <input name="allowLeave" type="checkbox" checked />
            <span>Allow members to leave</span>
          </label>
        </div>
        <div class="drawer-section">
          <span class="drawer-section-title">Members</span>
          <div class="member-picker-wrap">
            ${activeUsers.length ? `<input id="createRoomMemberSearch" type="search" placeholder="Filter users…" aria-label="Filter users" />` : ""}
            <div id="createRoomMemberChecks" class="check-stack">${memberChecks || '<span class="muted">No active users available.</span>'}</div>
          </div>
        </div>
        <div class="drawer-actions">
          <button type="button" class="btn btn-ghost" data-close-drawer>Cancel</button>
          <button type="submit" class="btn btn-primary">Create room</button>
        </div>
      </form>
    `);

    const searchInput = $("createRoomMemberSearch");
    if (searchInput) {
      searchInput.addEventListener("input", () => {
        const q = searchInput.value.trim().toLowerCase();
        $("createRoomMemberChecks").querySelectorAll("[data-member-filter]").forEach((row) => {
          row.classList.toggle("hidden", Boolean(q && !row.dataset.memberFilter.includes(q)));
        });
      });
    }

    $("createRoomForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const nameEl = $("createRoomName");
      const ownerEl = $("createRoomOwner");
      const name = nameEl.value.trim();
      const ownerId = Number(ownerEl.value) || 0;

      setFieldError(nameEl, $("createRoomNameErr"), "");
      setFieldError(ownerEl, $("createRoomOwnerErr"), "");

      if (!name) {
        setFieldError(nameEl, $("createRoomNameErr"), "Room name is required");
        nameEl.focus();
        return;
      }
      if (!ownerId) {
        setFieldError(ownerEl, $("createRoomOwnerErr"), "Select at least one active owner");
        ownerEl.focus();
        return;
      }

      const adminOnly = form.querySelector('[name="adminOnly"]').checked;
      const allowLeave = form.querySelector('[name="allowLeave"]').checked;
      const members = [];
      form.querySelectorAll('input[name="memberId"]:checked').forEach((cb) => {
        const uid = Number(cb.value);
        if (uid > 0 && uid !== ownerId) {
          members.push({ userId: uid, role: "M" });
        }
      });
      try {
        await api("POST", "/api/rooms", { name, ownerId, adminOnly, allowLeave, members });
        toast(`Created room ${name}`);
        closeDrawer();
        await Promise.all([refreshRooms(), refreshStatusOnly()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  /* Edit / Inspect Room Drawer */
  async function openEditRoomDrawer(roomKey) {
    let data;
    try {
      data = await api("GET", `/api/rooms/${encodeURIComponent(roomKey)}`);
    } catch (err) {
      toast(err.message, true);
      return;
    }
    const r = data.room;
    let members = (data.members || []).map((m) => ({
      userId: m.userId,
      username: m.username || "",
      displayName: m.displayName || m.username || `User #${m.userId}`,
      role: m.role || "M",
    }));

    // Archived rooms open a clean read-only drawer with Unarchive and Delete actions.
    if (!r.isActive) {
      const policyBadges = [];
      if (r.adminOnly) policyBadges.push(`<span class="badge badge-warn">Admin only</span>`);
      if (!r.allowLeave) policyBadges.push(`<span class="badge">Locked</span>`);
      if (!policyBadges.length) policyBadges.push(`<span class="badge">Open</span>`);

      const readonlyMembers = members.map((m) => `
        <div class="member-row">
          <span class="member-name">${esc(m.displayName)}</span>
          <span class="badge member-role-badge ${m.role === "O" ? "badge-accent" : ""}">${esc(roomRoleLabel(m.role))}</span>
        </div>
      `).join("");

      openDrawer(r.name || r.key, `
        <div class="stack-md">
          <div class="path-row">
            <div>
              <span class="meta-k">Room JID</span>
              <code class="mono path-val">${esc(r.key)}</code>
            </div>
            <span class="badge badge-danger">Archived</span>
          </div>

          <div class="alert alert-info" role="status">
            This room is archived and read-only. Unarchive it to restore messaging or edit settings.
          </div>

          <div class="cert-box">
            <dl class="cert-grid">
              <div><dt>Room name</dt><dd>${esc(r.name || r.key)}</dd></div>
              <div><dt>Updated</dt><dd class="mono">${esc(formatDateShort(r.updatedAt))}</dd></div>
              <div><dt>Policy</dt><dd>${policyBadges.join(" ")}</dd></div>
              <div><dt>Members</dt><dd class="mono">${members.length}</dd></div>
              ${r.pinMessage ? `<div class="span-2"><dt>Pinned message</dt><dd>${esc(r.pinMessage)}</dd></div>` : ""}
            </dl>
          </div>

          <div class="drawer-section">
            <span class="drawer-section-title">Members (${members.length})</span>
            <div class="member-list">${readonlyMembers || '<span class="muted">No members recorded.</span>'}</div>
          </div>

          <div class="drawer-section">
            <div class="danger-zone">
              <span>Restore this room to active status</span>
              <button id="unarchiveRoomBtn" type="button" class="btn btn-primary btn-sm">Unarchive</button>
            </div>
            <div class="danger-zone">
              <span>Delete this archived room</span>
              <button id="deleteRoomBtn" type="button" class="btn btn-danger btn-sm">Delete</button>
            </div>
          </div>

          <div class="drawer-actions">
            <button type="button" class="btn btn-ghost" data-close-drawer>Close</button>
          </div>
        </div>
      `);

      $("unarchiveRoomBtn").addEventListener("click", async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        try {
          await api("POST", `/api/rooms/${encodeURIComponent(r.key)}/unarchive`);
          toast("Room unarchived");
          closeDrawer();
          await Promise.all([refreshRooms(), refreshStatusOnly()]);
        } catch (err) {
          toast(err.message, true);
          btn.disabled = false;
        }
      });

      $("deleteRoomBtn").addEventListener("click", () => {
        showConfirmModal({
          title: "Delete archived room?",
          message: `Delete "${r.name || r.key}" (${r.key})?`,
          confirmLabel: "Delete room",
          danger: true,
          onConfirm: async () => {
            try {
              await api("DELETE", `/api/rooms/${encodeURIComponent(r.key)}`);
              toast("Room deleted");
              closeDrawer();
              await Promise.all([refreshRooms(), refreshStatusOnly()]);
            } catch (err) {
              toast(err.message, true);
            }
          },
        });
      });
      return;
    }

    const draft = {
      name: r.name || "",
      pinMessage: r.pinMessage || "",
      adminOnly: Boolean(r.adminOnly),
      allowLeave: Boolean(r.allowLeave),
      memberSearch: "",
    };

    function syncDraftFromDOM() {
      const form = $("editRoomForm");
      if (!form) return;
      const nameInput = form.querySelector('[name="name"]');
      const pinInput = form.querySelector('[name="pinMessage"]');
      const adminOnlyInput = form.querySelector('[name="adminOnly"]');
      const allowLeaveInput = form.querySelector('[name="allowLeave"]');
      const searchInput = $("addRoomMemberSearch");
      if (nameInput) draft.name = nameInput.value;
      if (pinInput) draft.pinMessage = pinInput.value;
      if (adminOnlyInput) draft.adminOnly = adminOnlyInput.checked;
      if (allowLeaveInput) draft.allowLeave = allowLeaveInput.checked;
      if (searchInput) draft.memberSearch = searchInput.value;
    }

    function countOwners() {
      return members.filter((m) => m.role === "O").length;
    }

    function updateOwnerGuardUI() {
      const warn = $("roomOwnerWarning");
      if (!warn) return;
      if (members.length === 0) {
        warn.textContent = "Room must have at least one member with the Owner role.";
        warn.classList.remove("hidden");
      } else if (countOwners() < 1) {
        warn.textContent = "Room must have at least one Owner before saving.";
        warn.classList.remove("hidden");
      } else {
        warn.classList.add("hidden");
      }
    }

    function renderAddMemberOptions() {
      const sel = $("addRoomMemberSelect");
      const addBtn = $("addRoomMemberBtn");
      if (!sel || !addBtn) return;
      const memberSet = new Set(members.map((m) => m.userId));
      const q = (draft.memberSearch || "").trim().toLowerCase();
      const available = state.users.filter((u) => {
        if (!u.isActive || memberSet.has(u.id)) return false;
        if (!q) return true;
        return `${u.displayName || ""} ${u.username || ""} ${u.groupName || ""}`.toLowerCase().includes(q);
      });
      if (!available.length) {
        sel.innerHTML = `<option value="">${q ? "No matching users" : "All active users are members"}</option>`;
        sel.disabled = true;
        addBtn.disabled = true;
      } else {
        sel.innerHTML = available.map((u) => `<option value="${u.id}">${esc(u.displayName || u.username)} (${esc(u.username)})</option>`).join("");
        sel.disabled = false;
        addBtn.disabled = false;
      }
    }

    function renderMemberListSection() {
      const countEl = $("roomMembersTitle");
      const listEl = $("roomMemberList");
      if (countEl) countEl.textContent = `Members (${members.length})`;
      if (listEl) {
        listEl.innerHTML = members.map((m) => `
          <div class="member-row" data-uid="${m.userId}">
            <span class="member-name">${esc(m.displayName)}</span>
            <select data-member-role="${m.userId}" aria-label="Role for ${esc(m.displayName)}">
              <option value="O" ${m.role === "O" ? "selected" : ""}>Owner</option>
              <option value="A" ${m.role === "A" ? "selected" : ""}>Admin</option>
              <option value="M" ${m.role === "M" ? "selected" : ""}>Member</option>
            </select>
            <button type="button" class="icon-btn" data-remove-member="${m.userId}" title="Remove member" aria-label="Remove ${esc(m.displayName)}">
              <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
            </button>
          </div>
        `).join("") || '<span class="muted">No members.</span>';
      }
      renderAddMemberOptions();
      updateOwnerGuardUI();
    }

    function renderDrawerContent() {
      syncDraftFromDOM();

      openDrawer(draft.name || r.name || r.key, `
        <form id="editRoomForm" class="stack-md" novalidate>
          <div class="path-row">
            <div>
              <span class="meta-k">Room JID</span>
              <code class="mono path-val">${esc(r.key)}</code>
            </div>
            <span class="badge badge-ok">Active</span>
          </div>

          <label class="field">
            <span>Room name</span>
            <input name="name" type="text" value="${esc(draft.name)}" required />
          </label>
          <label class="field">
            <span>Pinned message</span>
            <textarea name="pinMessage" rows="2" placeholder="Optional pinned text">${esc(draft.pinMessage)}</textarea>
          </label>
          <div class="check-stack">
            <label class="check-row">
              <input name="adminOnly" type="checkbox" ${draft.adminOnly ? "checked" : ""} />
              <span>Admin-only posting</span>
            </label>
            <label class="check-row">
              <input name="allowLeave" type="checkbox" ${draft.allowLeave ? "checked" : ""} />
              <span>Allow members to leave</span>
            </label>
          </div>

          <div class="drawer-section">
            <span id="roomMembersTitle" class="drawer-section-title">Members (${members.length})</span>
            <div id="roomOwnerWarning" class="alert alert-danger hidden" role="alert"></div>
            <div id="roomMemberList" class="member-list"></div>
            <div class="member-picker-wrap">
              <input id="addRoomMemberSearch" type="search" value="${esc(draft.memberSearch)}" placeholder="Filter users to add…" aria-label="Filter users to add" />
              <div class="add-member-row">
                <select id="addRoomMemberSelect" aria-label="User to add"></select>
                <button id="addRoomMemberBtn" type="button" class="btn btn-secondary btn-sm">Add</button>
              </div>
            </div>
          </div>

          <div class="drawer-actions">
            <button type="button" class="btn btn-ghost" data-close-drawer>Cancel</button>
            <button type="submit" class="btn btn-primary">Save room</button>
          </div>
        </form>

        <div class="drawer-section">
          <div class="danger-zone">
            <span>Archive this room</span>
            <button id="deleteRoomBtn" type="button" class="btn btn-danger btn-sm">Archive room</button>
          </div>
        </div>
      `);

      renderMemberListSection();

      const form = $("editRoomForm");
      form.addEventListener("input", syncDraftFromDOM);
      form.addEventListener("change", syncDraftFromDOM);

      $("addRoomMemberSearch").addEventListener("input", (ev) => {
        draft.memberSearch = ev.currentTarget.value;
        renderAddMemberOptions();
      });

      $("roomMemberList").addEventListener("change", (ev) => {
        const sel = ev.target.closest("select[data-member-role]");
        if (!sel) return;
        const uid = Number(sel.dataset.memberRole);
        const target = members.find((m) => m.userId === uid);
        if (target) {
          target.role = sel.value;
          updateOwnerGuardUI();
        }
      });

      $("roomMemberList").addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-remove-member]");
        if (!btn) return;
        const uid = Number(btn.dataset.removeMember);
        const target = members.find((m) => m.userId === uid);
        if (target && target.role === "O" && countOwners() <= 1) {
          updateOwnerGuardUI();
          toast("Assign another Owner before removing the last owner", true);
          return;
        }
        syncDraftFromDOM();
        members = members.filter((m) => m.userId !== uid);
        renderMemberListSection();
      });

      $("addRoomMemberBtn").addEventListener("click", () => {
        const uid = Number($("addRoomMemberSelect").value);
        const u = state.users.find((x) => x.id === uid);
        if (!u) return;
        syncDraftFromDOM();
        members.push({ userId: u.id, username: u.username || "", displayName: u.displayName || u.username, role: "M" });
        renderMemberListSection();
      });

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        syncDraftFromDOM();
        const trimmedName = draft.name.trim();
        if (!trimmedName) {
          toast("Room name is required", true);
          return;
        }
        if (members.length === 0 || countOwners() < 1) {
          updateOwnerGuardUI();
          toast("Room must have at least one Owner", true);
          return;
        }
        const payload = {
          name: trimmedName,
          pinMessage: draft.pinMessage,
          adminOnly: draft.adminOnly,
          allowLeave: draft.allowLeave,
          members: members.map((m) => ({ userId: m.userId, role: m.role })),
        };
        try {
          await api("PUT", `/api/rooms/${encodeURIComponent(r.key)}`, payload);
          toast("Room updated");
          closeDrawer();
          await Promise.all([refreshRooms(), refreshStatusOnly()]);
        } catch (err) {
          toast(err.message, true);
        }
      });

      $("deleteRoomBtn").addEventListener("click", (e) => {
        twoStepConfirm(e.currentTarget, "Confirm archive", async () => {
          try {
            await api("DELETE", `/api/rooms/${encodeURIComponent(r.key)}`);
            toast("Room archived");
            closeDrawer();
            await Promise.all([refreshRooms(), refreshStatusOnly()]);
          } catch (err) {
            toast(err.message, true);
          }
        });
      });
    }

    renderDrawerContent();
  }

  /* Event Wiring */
  function bindEvents() {
    // Password visibility toggles (works in auth screen and drawers)
    document.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-toggle-pw]");
      if (btn) togglePasswordVisibility(btn);
    });

    // Confirmation modal controls
    $("confirmModalCancel").addEventListener("click", closeConfirmModal);
    $("confirmModalBackdrop").addEventListener("click", closeConfirmModal);
    $("confirmModalConfirm").addEventListener("click", () => {
      const cb = state.confirmModalCallback;
      closeConfirmModal();
      if (cb) cb();
    });

    // Login & Setup forms
    $("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.loginRetryUntil > Date.now()) return;
      $("authError").classList.add("hidden");
      const btn = $("loginSubmit");
      btn.disabled = true;
      try {
        await api("POST", "/api/auth/login", {
          username: $("loginUser").value.trim(),
          password: $("loginPass").value,
        });
        clearLoginRetryCountdown();
        $("loginPass").value = "";
        await checkAuth();
      } catch (err) {
        if (err.status === 429) {
          startLoginRetryCountdown(parseRetryAfterSeconds(err.retryAfter, err.data));
        } else {
          showAuthError(err.message);
        }
      } finally {
        if (state.loginRetryUntil <= Date.now()) {
          btn.disabled = false;
        }
      }
    });

    $("setupPass").addEventListener("input", () => validateSetupPasswords(false));
    $("setupPassConfirm").addEventListener("input", () => validateSetupPasswords(false));

    $("setupForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("authError").classList.add("hidden");
      const username = $("setupUser").value.trim();
      if (!username) {
        showAuthError("Admin username is required.");
        $("setupUser").focus();
        return;
      }
      if (!validateSetupPasswords(true)) {
        const pw = $("setupPass").value;
        const cf = $("setupPassConfirm").value;
        if (pw.length < 8) {
          showAuthError("Administrator password must be at least 8 characters.");
          $("setupPass").focus();
        } else if (cf !== pw) {
          showAuthError("Passwords do not match.");
          $("setupPassConfirm").focus();
        }
        return;
      }
      const btn = $("setupSubmit");
      btn.disabled = true;
      try {
        await api("POST", "/api/auth/setup", {
          username,
          displayName: $("setupName").value.trim(),
          password: $("setupPass").value,
          companyName: $("setupCompany").value.trim(),
          groupName: $("setupGroup").value.trim(),
        });
        $("setupPass").value = "";
        $("setupPassConfirm").value = "";
        toast("Administrator created");
        await checkAuth();
      } catch (err) {
        if (err.status === 409) {
          $("setupPass").value = "";
          $("setupPassConfirm").value = "";
          showAuthScreen("login");
          showAuthError("Administrator account already exists. Sign in to continue.");
          toast("Setup already completed — redirected to sign in");
        } else {
          showAuthError(err.message);
        }
      } finally {
        btn.disabled = false;
      }
    });

    // Sidebar nav & mobile menu
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.addEventListener("click", () => setView(b.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((b) => {
      b.addEventListener("click", () => setView(b.dataset.jump));
    });
    $("mobileMenuBtn").addEventListener("click", () => {
      setSidebarOpen(!$("sidebar").classList.contains("open"));
    });
    $("sidebarBackdrop").addEventListener("click", () => setSidebarOpen(false));

    // Refresh active live view immediately when tab regains visibility
    document.addEventListener("visibilitychange", () => {
      if (document.hidden || $("appShell").classList.contains("hidden") || !LIVE_VIEWS.has(state.view)) return;
      if (state.view === "overview") refreshOverviewQuiet();
      else if (state.view === "sessions") refreshSessionsAndStorage(true);
      else if (state.view === "logs") refreshLogs(true);
    });

    // Theme & auth actions
    $("themeToggleBtn").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "light" ? "dark" : "light");
    });

    $("logoutBtn").addEventListener("click", async () => {
      try {
        await api("POST", "/api/auth/logout");
      } catch {
        // Ignore
      }
      await checkAuth();
    });

    $("openWebAdminBtn").addEventListener("click", () => {
      const desk = desktopAPI();
      if (desk && typeof desk.OpenWebAdmin === "function") {
        desk.OpenWebAdmin().catch((err) => toast(String(err), true));
      }
    });

    // Server lifecycle
    async function executePowerAction(stopping) {
      const btn = $("sidebarPowerBtn");
      btn.disabled = true;
      try {
        state.status = await api("POST", stopping ? "/api/server/stop" : "/api/server/start");
        renderStatus();
        await Promise.all([refreshSessionsAndStorage(true), refreshLogs(true)]);
        toast(stopping ? "Server stopped" : "Server started");
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    }

    $("sidebarPowerBtn").addEventListener("click", () => {
      const running = Boolean(state.status && state.status.running);
      if (running) {
        showConfirmModal({
          title: "Stop Outpost Server?",
          message: "Active client sessions will be disconnected until the server is started again.",
          confirmLabel: "Stop server",
          danger: true,
          onConfirm: () => executePowerAction(true),
        });
      } else {
        executePowerAction(false);
      }
    });

    async function executeRestartServer() {
      const sideBtn = $("sidebarRestartBtn");
      const bannerBtn = $("restartServerBtn");
      sideBtn.disabled = true;
      bannerBtn.disabled = true;
      try {
        state.status = await api("POST", "/api/server/restart");
        renderStatus();
        await Promise.all([refreshConfig(), refreshLogs(true), refreshSessionsAndStorage(true)]);
        toast("Server restarted");
      } catch (err) {
        toast(err.message, true);
      } finally {
        sideBtn.disabled = !(state.status && state.status.running);
        bannerBtn.disabled = false;
      }
    }

    $("sidebarRestartBtn").addEventListener("click", executeRestartServer);
    $("restartServerBtn").addEventListener("click", executeRestartServer);

    // Overview buttons
    $("ovCopyAddrBtn").addEventListener("click", () => {
      copyText($("ovConnectAddr").textContent.trim(), "Server address copied");
    });
    $("ovConnectAltList").addEventListener("click", (e) => {
      const chip = e.target.closest("[data-copy-addr]");
      if (chip) copyText(chip.dataset.copyAddr, "Server address copied");
    });
    $("ovNewUserBtn").addEventListener("click", openCreateUserDrawer);
    $("ovNewRoomBtn").addEventListener("click", openCreateRoomDrawer);
    $("ovRefreshLogsBtn").addEventListener("click", () => refreshLogs());

    // Users controls
    $("usersNewBtn").addEventListener("click", openCreateUserDrawer);
    $("usersSearch").addEventListener("input", renderUsersTable);
    $("usersGroupFilter").addEventListener("change", renderUsersTable);
    $("usersStatusFilter").addEventListener("change", renderUsersTable);
    $("usersTableBody").addEventListener("click", (e) => {
      const tr = e.target.closest("tr[data-user-id]");
      if (tr) openEditUserDrawer(Number(tr.dataset.userId));
    });
    $("usersTableBody").addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const tr = e.target.closest("tr[data-user-id]");
      if (tr) {
        e.preventDefault();
        openEditUserDrawer(Number(tr.dataset.userId));
      }
    });

    // Rooms controls
    $("roomsNewBtn").addEventListener("click", openCreateRoomDrawer);
    $("roomsSearch").addEventListener("input", renderRoomsTable);
    $("roomsStatusPills").addEventListener("click", (e) => {
      const pill = e.target.closest("button[data-room-status]");
      if (!pill) return;
      state.roomStatusFilter = pill.dataset.roomStatus;
      $("roomsStatusPills").querySelectorAll(".filter-pill").forEach((b) => {
        b.classList.toggle("active", b === pill);
      });
      renderRoomsTable();
    });
    $("roomsTableBody").addEventListener("click", (e) => {
      const tr = e.target.closest("tr[data-room-key]");
      if (tr) openEditRoomDrawer(tr.dataset.roomKey);
    });
    $("roomsTableBody").addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const tr = e.target.closest("tr[data-room-key]");
      if (tr) {
        e.preventDefault();
        openEditRoomDrawer(tr.dataset.roomKey);
      }
    });

    // Logs & Audit controls
    $("logsLevelPills").addEventListener("click", (e) => {
      const pill = e.target.closest("button[data-log-level]");
      if (!pill) return;
      state.logLevelFilter = pill.dataset.logLevel;
      $("logsLevelPills").querySelectorAll(".filter-pill").forEach((b) => {
        b.classList.toggle("active", b === pill);
      });
      renderLogs();
    });
    $("logsSearch").addEventListener("input", renderLogs);
    $("logsRefreshBtn").addEventListener("click", () => refreshLogs());
    $("logsCopyBtn").addEventListener("click", () => {
      const entries = getFilteredLogs();
      if (!entries.length) {
        toast("No log entries to copy");
        return;
      }
      copyText(formatLogsAsText(entries), `Copied ${entries.length} log entries`);
    });
    $("logsExportBtn").addEventListener("click", () => {
      const entries = getFilteredLogs();
      if (!entries.length) {
        toast("No log entries to export");
        return;
      }
      const text = formatLogsAsText(entries) + "\n";
      const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const stamp = new Date().toISOString().slice(0, 10);
      a.href = url;
      a.download = `outpost-server-${stamp}.log`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast(`Exported ${entries.length} log entries`);
    });

    // Sessions & Storage controls
    $("sessionsRefreshBtn").addEventListener("click", () => refreshSessionsAndStorage());
    $("sessionsTableBody").addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-kick-sid]");
      if (!btn) return;
      btn.disabled = true;
      try {
        await api("DELETE", `/api/sessions/${encodeURIComponent(btn.dataset.kickSid)}`);
        toast("Session disconnected");
        await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly(), refreshUsers()]);
      } catch (err) {
        toast(err.message, true);
        btn.disabled = false;
      }
    });

    $("purgeExpiredFilesBtn").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const res = await api("POST", "/api/storage/purge-offline-files", { all: false });
        toast(`Purged ${res.removed || 0} expired file(s) (${formatBytes(res.freedBytes || 0)})`);
        await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly()]);
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });

    $("purgeAllFilesBtn").addEventListener("click", () => {
      showConfirmModal({
        title: "Purge all offline files?",
        message: "This deletes all pending offline file transfers, including unexpired ones.",
        confirmLabel: "Purge all",
        danger: true,
        onConfirm: async () => {
          try {
            const res = await api("POST", "/api/storage/purge-offline-files", { all: true });
            toast(`Purged ${res.removed || 0} file(s) (${formatBytes(res.freedBytes || 0)})`);
            await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly()]);
          } catch (err) {
            toast(err.message, true);
          }
        },
      });
    });

    $("offlineFilesBody").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-delete-offline-file]");
      if (!btn) return;
      const fileId = btn.dataset.deleteOfflineFile;
      const fileName = btn.dataset.deleteFileName || fileId;
      showConfirmModal({
        title: "Delete offline file?",
        message: `Remove queued file "${fileName}" from storage?`,
        confirmLabel: "Delete file",
        danger: true,
        onConfirm: async () => {
          try {
            await api("DELETE", `/api/storage/offline-files/${encodeURIComponent(fileId)}`);
            toast("Offline file deleted");
            await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly()]);
          } catch (err) {
            toast(err.message, true);
          }
        },
      });
    });

    $("clearOfflineMsgsBtn").addEventListener("click", () => {
      showConfirmModal({
        title: "Clear all offline messages?",
        message: "Remove every queued offline stanza for all users?",
        confirmLabel: "Clear queue",
        danger: true,
        onConfirm: async () => {
          try {
            const res = await api("POST", "/api/storage/clear-offline-messages", {});
            toast(`Cleared ${res.removed || 0} queued message(s)`);
            await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly()]);
          } catch (err) {
            toast(err.message, true);
          }
        },
      });
    });

    // Settings form
    const onSettingsEdit = () => {
      setSettingsDirty(true);
      updateAdminTlsWarning();
    };
    $("settingsForm").addEventListener("input", onSettingsEdit);
    $("settingsForm").addEventListener("change", onSettingsEdit);
    $("settingsResetBtn").addEventListener("click", renderSettings);

    $("settingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const validationErr = validateSettingsForm();
      if (validationErr) {
        toast(validationErr, true);
        return;
      }
      const btn = $("settingsSaveBtn");
      btn.disabled = true;
      try {
        const prevCfg = (state.configData && state.configData.config) || {};
        const nextCfg = readSettingsForm();
        const res = await api("PUT", "/api/config", nextCfg);
        state.configData = {
          ...state.configData,
          config: res.config,
          restartRequired: res.restartRequired,
          fullRestartRequired: res.fullRestartRequired,
          tls: res.tls || state.configData.tls,
        };
        const prevAdminTls = Boolean(prevCfg.adminTLS !== undefined ? prevCfg.adminTLS : prevCfg.adminTls);
        const nextAdminTls = Boolean(nextCfg.adminTLS !== undefined ? nextCfg.adminTLS : nextCfg.adminTls);
        const processSettingChanged =
          String(prevCfg.adminListen || "") !== String(nextCfg.adminListen || "") ||
          Boolean(prevCfg.noAdmin) !== Boolean(nextCfg.noAdmin) ||
          prevAdminTls !== nextAdminTls ||
          Boolean(prevCfg.allowPlaintextAdmin) !== Boolean(nextCfg.allowPlaintextAdmin) ||
          String(prevCfg.dataDir || "") !== String(nextCfg.dataDir || "");
        if (typeof res.fullRestartRequired === "boolean") {
          state.fullRestartRequired = res.fullRestartRequired;
        } else if (processSettingChanged) {
          state.fullRestartRequired = true;
        }
        if (state.desktopMode) {
          const desk = desktopAPI();
          const wantStartup = $("cfgWinStartup").checked;
          if (desk && typeof desk.SetAutostart === "function" && wantStartup !== state.winStartup) {
            await desk.SetAutostart(wantStartup);
            state.winStartup = wantStartup;
          }
        }
        renderSettings();
        await refreshStatusOnly();
        if (state.fullRestartRequired) {
          toast("Saved — restart the Outpost Server app/process to apply");
        } else if (res.restartRequired) {
          toast("Saved — restart server to apply");
        } else {
          toast("Settings saved");
        }
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });

    $("regenTlsBtn").addEventListener("click", (e) => {
      twoStepConfirm(e.currentTarget, "Confirm regenerate", async () => {
        try {
          const res = await api("POST", "/api/tls/regenerate");
          if (state.configData) state.configData.tls = res.tls;
          renderSettings();
          await refreshStatusOnly();
          toast("TLS certificate regenerated");
        } catch (err) {
          toast(err.message, true);
        }
      });
    });

    $("copyDataDirBtn").addEventListener("click", () => {
      copyText($("cfgDataDir").textContent.trim(), "Data path copied");
    });

    $("openDataDirBtn").addEventListener("click", () => {
      const desk = desktopAPI();
      if (desk && typeof desk.OpenDataDir === "function") {
        desk.OpenDataDir().catch((err) => toast(String(err), true));
      }
    });

    $("checkUpdatesBtn").addEventListener("click", () => checkForUpdates(true, false));
    $("applyUpdateBtn").addEventListener("click", startApplyUpdate);

    // Drawer dismissal & keyboard shortcuts
    $("drawerCloseBtn").addEventListener("click", closeDrawer);
    $("drawerBackdrop").addEventListener("click", closeDrawer);
    $("drawerBody").addEventListener("click", (e) => {
      if (e.target.closest("[data-close-drawer]")) closeDrawer();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (!$("confirmModal").classList.contains("hidden")) {
          closeConfirmModal();
        } else if (!$("drawer").classList.contains("hidden")) {
          closeDrawer();
        } else {
          setSidebarOpen(false);
        }
        return;
      }
      if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const tag = (document.activeElement && document.activeElement.tagName) || "";
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
        const target = state.view === "users"
          ? $("usersSearch")
          : state.view === "rooms"
          ? $("roomsSearch")
          : state.view === "logs"
          ? $("logsSearch")
          : null;
        if (target) {
          e.preventDefault();
          target.focus();
        }
      }
    });
  }

  /* Boot */
  initTheme();
  bindEvents();
  checkAuth().catch((err) => {
    showAuthScreen("login");
    showAuthError(err.message || "Cannot reach server");
  });
})();
