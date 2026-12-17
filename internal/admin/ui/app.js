(() => {
  "use strict";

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
    pollTimer: null,
    confirmTimers: new Map(),
  };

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
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = "toast" + (isError ? " error" : "");
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), isError ? 4200 : 2800);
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
    const res = await fetch(path, opts);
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
      throw new Error(data.error || `Request failed (${res.status})`);
    }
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
    $("appShell").classList.add("hidden");
    $("authScreen").classList.remove("hidden");
    $("authError").classList.add("hidden");
    if (mode === "setup") {
      $("authHeading").textContent = "Set up Outpost Server";
      $("authSubtext").textContent = "Create the initial administrator account";
      $("loginForm").classList.add("hidden");
      $("setupForm").classList.remove("hidden");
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
      if (document.hidden) return;
      if (state.view === "overview") {
        refreshOverviewQuiet();
      } else if (state.view === "sessions") {
        refreshSessionsAndStorage();
      } else {
        refreshStatusOnly();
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
  function setView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((s) => {
      s.classList.toggle("hidden", s.id !== `view-${viewName}`);
    });
    $("sidebar").classList.remove("open");

    if (viewName === "overview") refreshOverviewQuiet();
    if (viewName === "users") refreshUsers();
    if (viewName === "rooms") refreshRooms();
    if (viewName === "sessions") refreshSessionsAndStorage();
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

  async function refreshStatusOnly() {
    try {
      state.status = await api("GET", "/api/status");
      renderStatus();
    } catch (e) {
      toast(e.message, true);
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
    } catch {
      // Transient poll errors do not spam toasts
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

  async function refreshSessionsAndStorage() {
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
      toast(e.message, true);
    }
  }

  async function refreshLogs() {
    try {
      const data = await api("GET", "/api/logs");
      state.logs = data.lines || [];
      renderLogs();
    } catch {
      // Ignore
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
    if (s.canControl) {
      pwr.classList.remove("hidden");
      pwr.textContent = s.running ? "Stop" : "Start";
    } else {
      pwr.classList.add("hidden");
    }

    $("restartBanner").classList.toggle("hidden", !(s.restartRequired && s.running));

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

    // Sync group filter options without losing current selection
    const sel = $("usersGroupFilter");
    const prev = sel.value;
    const groups = st.groups || [];
    sel.innerHTML = `<option value="">All departments</option>` +
      groups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
    if (groups.includes(prev)) sel.value = prev;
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

  function renderLogs() {
    const box = $("ovLogTail");
    const lines = state.logs || [];
    if (!lines.length) {
      box.innerHTML = `<div class="empty-state">No log entries yet.</div>`;
      return;
    }
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 30;
    box.innerHTML = lines.slice(-80).map((l) => `
      <div class="log-line ${esc(l.level || "info")}">
        <span class="log-time">${esc(formatTimeShort(l.time))}</span>
        <span class="log-msg">${esc(l.message)}</span>
      </div>
    `).join("");
    if (atBottom) box.scrollTop = box.scrollHeight;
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
        <tr class="clickable" data-user-id="${u.id}">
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
    const filtered = state.rooms.filter((r) => {
      if (!q) return true;
      return `${r.name} ${r.key}`.toLowerCase().includes(q);
    });

    const tbody = $("roomsTableBody");
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="5"><div class="empty-state">No rooms yet. Create one to test group messaging.</div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map((r) => {
      const badges = [];
      if (!r.isActive) badges.push(`<span class="badge badge-danger">Archived</span>`);
      if (r.adminOnly) badges.push(`<span class="badge badge-warn">Admin only</span>`);
      if (!r.allowLeave) badges.push(`<span class="badge">Locked</span>`);
      if (!badges.length) badges.push(`<span class="badge">Open</span>`);
      return `
        <tr class="clickable" data-room-key="${esc(r.key)}">
          <td><div class="cell-primary">${esc(r.name || r.key)}</div></td>
          <td class="mono muted">${esc(r.key)}</td>
          <td class="mono">${r.memberCount || 0}</td>
          <td>${badges.join(" ")}</td>
          <td class="muted">${esc(formatDateShort(r.updatedAt))}</td>
        </tr>
      `;
    }).join("");
  }

  function renderSessionsTable() {
    const tbody = $("sessionsTableBody");
    const list = state.sessions || [];
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state">No active client sessions.</div></td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((s) => {
      const pres = s.invisible ? "Invisible" : (s.show || "Online");
      return `
        <tr>
          <td>
            <div class="cell-primary">${esc(s.displayName || s.username)}</div>
            <div class="cell-sub mono">${esc(s.username)}</div>
          </td>
          <td class="mono">${esc(s.fullJid)}</td>
          <td><span class="badge ${s.invisible ? "" : "badge-ok"}">${esc(pres)}</span></td>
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
    $("storQueuedMsgs").textContent = String(st.offlineMessages || 0);

    const files = st.offlineFiles || [];
    $("offlineFilesWrap").classList.toggle("hidden", files.length === 0);
    $("offlineFilesBody").innerHTML = files.map((f) => `
      <tr>
        <td>${esc(f.targetName || `User #${f.targetUid}`)}</td>
        <td class="mono muted">${esc(f.offerId)}</td>
        <td class="mono">${formatBytes(f.size)}</td>
        <td class="muted">${esc(formatDateShort(f.expiresAt))}</td>
      </tr>
    `).join("");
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

    $("cfgNoTLS").checked = Boolean(c.noTls);
    $("cfgRequireTLS").checked = Boolean(c.requireTls);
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
    $("tlsFingerprint").textContent = tls.fingerprint || "—";
    $("regenTlsBtn").classList.toggle("hidden", !tls.enabled || tls.source === "custom");

    $("settingsSaveBar").classList.add("hidden");
  }

  function readSettingsForm() {
    const base = (state.configData && state.configData.config) || {};
    return {
      ...base,
      companyName: $("cfgCompanyName").value.trim(),
      domain: $("cfgDomain").value.trim(),
      listen: $("cfgListen").value.trim(),
      adminListen: $("cfgAdminListen").value.trim(),
      relayTlsListen: $("cfgRelayTLS").value.trim(),
      relayListen: $("cfgRelayPlain").value.trim(),
      publicHost: $("cfgPublicHost").value.trim(),
      noTls: $("cfgNoTLS").checked,
      requireTls: $("cfgRequireTLS").checked,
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
            <input name="username" type="text" placeholder="alice" required />
          </label>
          <label class="field">
            <span>Display name</span>
            <input name="displayName" type="text" placeholder="Alice Rivera" />
          </label>
        </div>
        <label class="field">
          <span>Password</span>
          <input name="password" type="password" placeholder="Minimum 1 character" required />
        </label>
        <div class="field-row">
          <label class="field">
            <span>Department</span>
            <input name="groupName" type="text" placeholder="Engineering" />
          </label>
          <label class="field">
            <span>Role</span>
            <select name="role">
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
            <span>Title</span>
            <input name="title" type="text" placeholder="Developer" />
          </label>
        </div>
        <div class="drawer-actions">
          <button type="button" class="btn btn-ghost" data-close-drawer>Cancel</button>
          <button type="submit" class="btn btn-primary">Create user</button>
        </div>
      </form>
    `);

    $("createUserForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.currentTarget);
      const payload = Object.fromEntries(fd.entries());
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
        <div class="add-member-row">
          <input name="password" type="password" placeholder="New password" required />
          <button type="submit" class="btn btn-secondary">Update</button>
        </div>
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

    $("resetPassForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = e.currentTarget.querySelector('[name="password"]');
      const pw = input.value;
      if (!pw) return;
      try {
        await api("POST", `/api/users/${u.id}/password`, { password: pw });
        input.value = "";
        toast("Password updated");
      } catch (err) {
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
    const memberChecks = activeUsers.map((u) => `
      <label class="check-row">
        <input type="checkbox" name="memberId" value="${u.id}" />
        <span>${esc(u.displayName || u.username)} <span class="muted mono">${esc(u.username)}</span></span>
      </label>
    `).join("");

    openDrawer("New room", `
      <form id="createRoomForm" class="stack-md" novalidate>
        <label class="field">
          <span>Room name</span>
          <input name="name" type="text" placeholder="Engineering" required />
        </label>
        <label class="field">
          <span>Owner</span>
          <select name="ownerId">${ownerOpts}</select>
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
          <div class="check-stack">${memberChecks || '<span class="muted">No active users available.</span>'}</div>
        </div>
        <div class="drawer-actions">
          <button type="button" class="btn btn-ghost" data-close-drawer>Cancel</button>
          <button type="submit" class="btn btn-primary">Create room</button>
        </div>
      </form>
    `);

    $("createRoomForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const name = form.querySelector('[name="name"]').value.trim();
      const ownerId = Number(form.querySelector('[name="ownerId"]').value) || 0;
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

  /* Edit Room Drawer */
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
      displayName: m.displayName || m.username || `User #${m.userId}`,
      role: m.role || "M",
    }));

    function renderDrawerContent() {
      const memberSet = new Set(members.map((m) => m.userId));
      const available = state.users.filter((u) => u.isActive && !memberSet.has(u.id));

      const memberRows = members.map((m) => `
        <div class="member-row" data-uid="${m.userId}">
          <span class="member-name">${esc(m.displayName)}</span>
          <select data-member-role="${m.userId}">
            <option value="O" ${m.role === "O" ? "selected" : ""}>Owner</option>
            <option value="A" ${m.role === "A" ? "selected" : ""}>Admin</option>
            <option value="M" ${m.role === "M" ? "selected" : ""}>Member</option>
          </select>
          <button type="button" class="icon-btn" data-remove-member="${m.userId}" title="Remove member" aria-label="Remove member">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        </div>
      `).join("");

      const addOpts = available.map((u) => `<option value="${u.id}">${esc(u.displayName || u.username)} (${esc(u.username)})</option>`).join("");

      openDrawer(r.name || r.key, `
        <form id="editRoomForm" class="stack-md" novalidate>
          <div class="path-row">
            <div>
              <span class="meta-k">Room JID</span>
              <code class="mono path-val">${esc(r.key)}</code>
            </div>
            <span class="badge ${r.isActive ? "badge-ok" : "badge-danger"}">${r.isActive ? "Active" : "Archived"}</span>
          </div>

          <label class="field">
            <span>Room name</span>
            <input name="name" type="text" value="${esc(r.name)}" required />
          </label>
          <label class="field">
            <span>Pinned message</span>
            <textarea name="pinMessage" rows="2" placeholder="Optional pinned text">${esc(r.pinMessage || "")}</textarea>
          </label>
          <div class="check-stack">
            <label class="check-row">
              <input name="adminOnly" type="checkbox" ${r.adminOnly ? "checked" : ""} />
              <span>Admin-only posting</span>
            </label>
            <label class="check-row">
              <input name="allowLeave" type="checkbox" ${r.allowLeave ? "checked" : ""} />
              <span>Allow members to leave</span>
            </label>
          </div>

          <div class="drawer-section">
            <span class="drawer-section-title">Members (${members.length})</span>
            <div id="roomMemberList" class="member-list">${memberRows || '<span class="muted">No members.</span>'}</div>
            ${available.length ? `
              <div class="add-member-row">
                <select id="addRoomMemberSelect">${addOpts}</select>
                <button id="addRoomMemberBtn" type="button" class="btn btn-secondary btn-sm">Add</button>
              </div>
            ` : ""}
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

      $("roomMemberList").addEventListener("change", (ev) => {
        const sel = ev.target.closest("select[data-member-role]");
        if (!sel) return;
        const uid = Number(sel.dataset.memberRole);
        const target = members.find((m) => m.userId === uid);
        if (target) target.role = sel.value;
      });

      $("roomMemberList").addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-remove-member]");
        if (!btn) return;
        const uid = Number(btn.dataset.removeMember);
        members = members.filter((m) => m.userId !== uid);
        renderDrawerContent();
      });

      const addBtn = $("addRoomMemberBtn");
      if (addBtn) {
        addBtn.addEventListener("click", () => {
          const uid = Number($("addRoomMemberSelect").value);
          const u = state.users.find((x) => x.id === uid);
          if (!u) return;
          members.push({ userId: u.id, displayName: u.displayName || u.username, role: "M" });
          renderDrawerContent();
        });
      }

      $("editRoomForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const form = e.currentTarget;
        const payload = {
          name: form.querySelector('[name="name"]').value.trim(),
          pinMessage: form.querySelector('[name="pinMessage"]').value,
          adminOnly: form.querySelector('[name="adminOnly"]').checked,
          allowLeave: form.querySelector('[name="allowLeave"]').checked,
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
    // Login & Setup forms
    $("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("authError").classList.add("hidden");
      const btn = $("loginSubmit");
      btn.disabled = true;
      try {
        await api("POST", "/api/auth/login", {
          username: $("loginUser").value.trim(),
          password: $("loginPass").value,
        });
        $("loginPass").value = "";
        await checkAuth();
      } catch (err) {
        showAuthError(err.message);
      } finally {
        btn.disabled = false;
      }
    });

    $("setupForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("authError").classList.add("hidden");
      const btn = $("setupSubmit");
      btn.disabled = true;
      try {
        await api("POST", "/api/auth/setup", {
          username: $("setupUser").value.trim(),
          displayName: $("setupName").value.trim(),
          password: $("setupPass").value,
          companyName: $("setupCompany").value.trim(),
          groupName: $("setupGroup").value.trim(),
        });
        $("setupPass").value = "";
        toast("Administrator created");
        await checkAuth();
      } catch (err) {
        showAuthError(err.message);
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
      $("sidebar").classList.toggle("open");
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
    $("sidebarPowerBtn").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const running = Boolean(state.status && state.status.running);
      btn.disabled = true;
      try {
        state.status = await api("POST", running ? "/api/server/stop" : "/api/server/start");
        renderStatus();
        await Promise.all([refreshSessionsAndStorage(), refreshLogs()]);
        toast(running ? "Server stopped" : "Server started");
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });

    $("restartServerBtn").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        state.status = await api("POST", "/api/server/restart");
        renderStatus();
        await Promise.all([refreshConfig(), refreshLogs()]);
        toast("Server restarted");
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });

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
    $("ovRefreshLogsBtn").addEventListener("click", refreshLogs);

    // Users controls
    $("usersNewBtn").addEventListener("click", openCreateUserDrawer);
    $("usersSearch").addEventListener("input", renderUsersTable);
    $("usersGroupFilter").addEventListener("change", renderUsersTable);
    $("usersStatusFilter").addEventListener("change", renderUsersTable);
    $("usersTableBody").addEventListener("click", (e) => {
      const tr = e.target.closest("tr[data-user-id]");
      if (tr) openEditUserDrawer(Number(tr.dataset.userId));
    });

    // Rooms controls
    $("roomsNewBtn").addEventListener("click", openCreateRoomDrawer);
    $("roomsSearch").addEventListener("input", renderRoomsTable);
    $("roomsTableBody").addEventListener("click", (e) => {
      const tr = e.target.closest("tr[data-room-key]");
      if (tr) openEditRoomDrawer(tr.dataset.roomKey);
    });

    // Sessions & Storage controls
    $("sessionsRefreshBtn").addEventListener("click", refreshSessionsAndStorage);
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

    $("purgeFilesBtn").addEventListener("click", (e) => {
      twoStepConfirm(e.currentTarget, "Confirm purge", async () => {
        try {
          const res = await api("POST", "/api/storage/purge-offline-files", { all: true });
          toast(`Purged ${res.removed || 0} file(s) (${formatBytes(res.freedBytes || 0)})`);
          await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly()]);
        } catch (err) {
          toast(err.message, true);
        }
      });
    });

    $("clearOfflineMsgsBtn").addEventListener("click", (e) => {
      twoStepConfirm(e.currentTarget, "Confirm clear", async () => {
        try {
          const res = await api("POST", "/api/storage/clear-offline-messages", { userId: 0 });
          toast(`Cleared ${res.removed || 0} queued message(s)`);
          await Promise.all([refreshSessionsAndStorage(), refreshStatusOnly()]);
        } catch (err) {
          toast(err.message, true);
        }
      });
    });

    // Settings form
    $("settingsForm").addEventListener("input", () => {
      $("settingsSaveBar").classList.remove("hidden");
    });
    $("settingsForm").addEventListener("change", () => {
      $("settingsSaveBar").classList.remove("hidden");
    });
    $("settingsResetBtn").addEventListener("click", renderSettings);

    $("settingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = $("settingsSaveBtn");
      btn.disabled = true;
      try {
        const nextCfg = readSettingsForm();
        const res = await api("PUT", "/api/config", nextCfg);
        state.configData = {
          ...state.configData,
          config: res.config,
          restartRequired: res.restartRequired,
          tls: res.tls || state.configData.tls,
        };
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
        toast(res.restartRequired ? "Saved — restart server to apply" : "Settings saved");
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
        if (!$("drawer").classList.contains("hidden")) {
          closeDrawer();
        } else {
          $("sidebar").classList.remove("open");
        }
        return;
      }
      if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const tag = (document.activeElement && document.activeElement.tagName) || "";
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
        const target = state.view === "users" ? $("usersSearch") : state.view === "rooms" ? $("roomsSearch") : null;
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
