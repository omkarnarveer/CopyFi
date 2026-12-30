(() => {
  "use strict";

  const state = {
    data: null,
    selectedPart: null, // partition object for Details & Explorer open
    checkedPaths: new Set(), // drive/partition paths checked on Local Disks
    queuedItems: [], // extra files/folders added via Add Files / Add Folder
    queueExcluded: new Set(), // paths unchecked during final review in Selected Queue
    activeTransfers: new Map(),
    resumableTransfers: new Map(),
    pendingHandshakes: [],
    pendingOffers: [],
    currentHs: null,
    currentOffer: null,
    offerDestMap: {},
    lastReceiveDest: "",
    pendingWebClientReq: null,
    remote: { host: "", port: 38526, peerName: "", shareId: "", shareName: "", path: "", shares: [], entries: [] },
    logs: [],
    ctxTargetPaths: [],
    ctxPrimaryPath: "",
    mf: { path: "", parent: "", selected: new Map() },
    clone: {
      srcDisk: 0,
      dstDisk: -1,
      selectedPartIds: [],
      mode: "proportional",
      manualSizes: {},
      plan: null,
      confirmAction: "", // "clone" | "unallocate"
      dragPayload: null,
      diskPickerRole: "", // "src" | "dst"
      options: {
        copy_mode: "intelligent",
        verify_fs: false,
        rapid_delta: false,
        ssd_trim: true,
        power_action_enabled: false,
        power_action: "shutdown",
      },
    },
    image: {
      selectedPaths: new Set(),
      extraFolders: [],
      options: {
        compression: "medium",
        copy_mode: "intelligent",
        split_size_mb: 0,
        password: "",
        auto_verify: true,
        rate_limit_enabled: false,
        rate_limit_mbps: 500,
        verify_fs: false,
        filename_prefix: "{HOST}-{DATE}-{IMAGEID}",
        comments: "",
        retention_full_keep: 4,
        retention_auto_purge_gb: 5,
        power_action_enabled: false,
        power_action: "shutdown",
      },
    },
    scriptDefId: "",
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function fmtSize(n) {
    const v = Math.max(0, Number(n || 0));
    if (v >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GB`;
    if (v >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(1)} MB`;
    if (v >= 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${Math.round(v)} B`;
  }
  const fmtSpeed = (b) => `${fmtSize(b)}/s`;
  const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");
  function fmtEta(s) {
    const v = Math.max(0, Math.round(Number(s || 0)));
    if (!v || !Number.isFinite(v)) return "—";
    if (v < 60) return `${v}s`;
    const m = Math.floor(v / 60);
    return m < 60 ? `${m}m ${v % 60}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
  }

  async function api(path, body = null) {
    const opts = body !== null
      ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
      : { method: "GET" };
    const res = await fetch(path, opts);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  function toast(level, msg) {
    const el = document.createElement("div");
    el.className = `toast ${level || "info"}`;
    el.textContent = msg;
    $("toastArea").appendChild(el);
    setTimeout(() => el.remove(), 4200);
    $("sbStatus").textContent = msg.slice(0, 60);
  }

  async function copyText(t) {
    try { await navigator.clipboard.writeText(t); } catch {
      const ta = document.createElement("textarea"); ta.value = t; document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove();
    }
    toast("success", "Copied to clipboard");
  }

  function openModal(id) {
    closeMenus();
    $("modalBg").classList.remove("hidden");
    document.querySelectorAll(".win-modal").forEach((m) => m.classList.toggle("hidden", m.id !== id));
  }
  function closeModals() {
    $("modalBg").classList.add("hidden");
    document.querySelectorAll(".win-modal").forEach((m) => m.classList.add("hidden"));
  }
  function closeMenus() { document.querySelectorAll(".menu-pop").forEach((p) => p.classList.add("hidden")); }

  function setLeftTab(tab) {
    document.querySelectorAll(".ptab").forEach((b) => b.classList.toggle("active", b.dataset.ltab === tab));
    document.querySelectorAll(".pane-body").forEach((p) => p.classList.toggle("active", p.id === `ltab-${tab}`));
  }
  function setRightTab(tab) {
    document.querySelectorAll(".rtab").forEach((b) => b.classList.toggle("active", b.dataset.rtab === tab));
    document.querySelectorAll(".rtab-body").forEach((p) => p.classList.toggle("active", p.id === `rtab-${tab}`));
    const qrCard = $("localQrWidget");
    if (qrCard) qrCard.classList.toggle("hidden", tab !== "disks");
    if (tab === "disks") loadQr(false);
    if (tab === "shared") { autoLoadActivePeerShares(true); renderExplorerTab(); }
    if (tab === "queue") renderQueue();
    if (tab === "images") renderImagesTab();
    if (tab === "schedules") renderSchedulesTab();
  }

  function autoLoadActivePeerShares(force = false) {
    const sess = getActiveSession();
    if (!sess) return;
    if (force || !state.remote.host || state.remote.host !== sess.peer_host || Number(state.remote.port) !== Number(sess.peer_port)) {
      loadRemoteShares(sess.peer_host, sess.peer_port, sess.peer_name, true);
    }
  }

  async function openRemoteInExplorerOnly(host, port, slug = "") {
    try {
      const res = await api("/api/open/webdav", { host, port, slug });
      if (res.ok) {
        toast("success", `Opened ${res.path} in Windows Explorer`);
      } else if (res.needs_webclient) {
        state.pendingWebClientReq = { host, port, slug };
        $("wcUncPath").textContent = res.path;
        $("wcStatusMsg").textContent = "";
        openModal("modalWebClient");
      } else {
        toast("error", res.error || "Could not open Windows Explorer");
      }
    } catch (e) { toast("error", e.message); }
  }

  function getActiveSession() {
    if (!state.data) return null;
    const list = state.data.paired_sessions || [];
    if (state.data.active_session_id) {
      const match = list.find((s) => s.session_id === state.data.active_session_id);
      if (match) return match;
    }
    return list[0] || null;
  }

  function getAllSelectedPaths() {
    const out = [];
    for (const p of state.checkedPaths) if (!state.queueExcluded.has(p) && !out.includes(p)) out.push(p);
    for (const q of state.queuedItems) if (!state.queueExcluded.has(q.path) && !out.includes(q.path)) out.push(q.path);
    return out;
  }

  function getAllQueuedEntries() {
    const out = [];
    const seen = new Set();
    for (const p of state.checkedPaths) {
      if (seen.has(p)) continue;
      seen.add(p);
      out.push({ kind: "Drive / Partition", path: p, source: "disk" });
    }
    for (const q of state.queuedItems) {
      if (seen.has(q.path)) continue;
      seen.add(q.path);
      out.push({ kind: q.kind, path: q.path, source: "item" });
    }
    return out;
  }

  // Load State
  async function loadState() {
    const d = await api("/api/state");
    state.data = d;
    state.activeTransfers.clear();
    for (const t of d.transfers.active || []) state.activeTransfers.set(t.transfer_id, t);
    state.resumableTransfers.clear();
    for (const r of d.transfers.resumable || []) state.resumableTransfers.set(r.transfer_id, r);
    state.pendingHandshakes = d.pending_handshakes || [];
    state.pendingOffers = d.transfers.pending_offers || [];
    state.logs = d.logs || [];
    state.lastReceiveDest = d.last_receive_dir || state.lastReceiveDest || "";
    renderAll();
    checkModalQueue();
  }

  function checkModalQueue() {
    if (state.currentHs || state.currentOffer) return;
    if (state.pendingHandshakes.length) showNextHandshake();
    else if (state.pendingOffers.length) showNextOffer();
  }

  function renderAll() {
    if (!state.data) return;
    renderHeader();
    renderDisks();
    renderSharedDisksTab();
    renderImagesTab();
    renderSchedulesTab();
    renderDetails();
    renderQueue();
    renderDevices();
    renderExplorerTab();
    renderTasks();
    renderLogs();
  }

  function renderHeader() {
    const { config, network, bluetooth, system } = state.data;
    $("topSelfLabel").textContent = `${config.device_name} — ${network.primary_ip}:${network.share_port}`;
    $("sbLan").textContent = `LAN: ${network.primary_ip}:${network.share_port}`;
    if ($("sbAdmin")) $("sbAdmin").textContent = system.is_admin ? "Mode: Administrator" : "Mode: Standard";
    $("sbEnc").textContent = (config.encrypt_transfers && system.enc_supported) ? "Encryption: AES-256-GCM" : "Auth: HMAC-SHA256";
    const btNames = { ready: "Ready", disabled: "Off", "no-adapter": "No Adapter", "radio-off": "Radio Off", standby: "Wizard Mode", unsupported: "Unsupported" };
    $("sbBt").textContent = `Bluetooth: ${btNames[bluetooth.status] || bluetooth.status}`;
    $("btStateNote").textContent = bluetooth.error ? `(${bluetooth.error})` : `(${btNames[bluetooth.status] || "OK"})`;
    $("sbData").textContent = `Data: ${system.data_dir}`;

    if ($("qrUrlText")) $("qrUrlText").textContent = network.web_url;
    $("davWinUrl").textContent = network.webdav_url;
    $("davMacUrl").textContent = network.webdav_url;
    $("davLinuxUrl").textContent = network.webdav_linux;

    const activeSess = getActiveSession();
    const webClients = state.data.web_clients || [];
    const lanDevices = state.data.lan_devices || [];
    const nonRouterCount = lanDevices.filter((d) => !d.is_router).length;
    if (activeSess) {
      $("connDot").className = "conn-dot on";
      $("connTitle").textContent = `Connected: ${activeSess.peer_name} (${activeSess.peer_host})`;
      $("connSub").textContent = `Code ${activeSess.sas_code} · ${activeSess.encrypted ? "AES-256-GCM" : "HMAC"} · ${(activeSess.roles || []).join(", ")}`;
      $("btnStripPair").classList.add("hidden");
      $("connPairedActs").classList.remove("hidden");
      if ($("connWebActs")) $("connWebActs").classList.add("hidden");
    } else if (webClients.length > 0) {
      const wc = webClients[0];
      const more = webClients.length > 1 ? ` +${webClients.length - 1} more` : "";
      $("connDot").className = "conn-dot web";
      $("connTitle").textContent = `Connected (Web Drop): ${wc.name || wc.device_hint} (${wc.ip})${more}`;
      $("connSub").textContent = wc.active_transfer
        ? `Transfer in progress · ${nonRouterCount} device(s) on Wi-Fi`
        : `${wc.device_hint || "Browser"} connected · ${nonRouterCount} device(s) on Wi-Fi`;
      $("btnStripPair").classList.add("hidden");
      $("connPairedActs").classList.add("hidden");
      if ($("connWebActs")) $("connWebActs").classList.remove("hidden");
    } else {
      $("connDot").className = "conn-dot off";
      $("connTitle").textContent = "Step 1: Not Paired";
      if (network.scanning) {
        $("connSub").textContent = `Scanning Wi-Fi network… (${nonRouterCount} device(s) found so far)`;
      } else if (nonRouterCount > 0) {
        $("connSub").textContent = `${nonRouterCount} device(s) found on Wi-Fi · Click Pair & Connect to view`;
      } else {
        $("connSub").textContent = "Acquire pairing & connection before sharing or receiving";
      }
      $("btnStripPair").classList.remove("hidden");
      $("connPairedActs").classList.add("hidden");
      if ($("connWebActs")) $("connWebActs").classList.add("hidden");
    }

    const resCount = state.resumableTransfers.size;
    $("recoveryBar").classList.toggle("hidden", resCount === 0);
    $("recoveryText").textContent = `${resCount} paused / interrupted transfer(s) found — resume from exact byte offset.`;
    renderWebApprovalBar();
    if ($("mdnsUrlText")) $("mdnsUrlText").textContent = network.mdns_url || "—";
  }

  function renderWebApprovalBar() {
    const bar = $("webApprovalBar");
    if (!bar || !state.data) return;
    const pending = state.data.pending_web_approvals || [];
    if (!pending.length) {
      bar.classList.add("hidden");
      return;
    }
    const req = pending[0];
    $("webApprovalText").textContent = `${req.name || req.device_hint || "Phone"} (${req.ip}) wants to connect to CopyFi Web Drop.` + (pending.length > 1 ? ` (+${pending.length - 1} more)` : "");
    bar.dataset.clientId = req.client_id;
    bar.classList.remove("hidden");
  }

  // Exact Macrium-Reflect-style Disk & Partition Rendering
  function renderDisks() {
    const disks = (state.data && state.data.disks) || [];
    const box = $("disksContainer");
    if (!disks.length) {
      box.innerHTML = `<div class="simple-empty">No disks detected. Click <strong>Refresh</strong>.</div>`;
      return;
    }

    box.innerHTML = disks.map((d) => {
      const shareablePaths = (d.partitions || []).filter((p) => p.shareable).map((p) => p.path);
      const allChecked = shareablePaths.length > 0 && shareablePaths.every((p) => state.checkedPaths.has(p));
      const partsHtml = (d.partitions && d.partitions.length) ? d.partitions.map((p) => {
        const isSel = state.selectedPart && state.selectedPart.id === p.id;
        // Proportional visual weight with minimum readable size for small EFI/MSR partitions
        const ratio = d.size > 0 ? Math.max(0.14, p.partition_size / d.size) : 1;
        const pct = Math.min(100, Math.max(0, p.used_pct || 0));
        const isFull = pct >= 85;
        const isChecked = p.path && state.checkedPaths.has(p.path);
        const isRaw = !p.has_usage && !p.shareable;
        const sizeText = p.has_usage ? `${fmtSize(p.used)}<br>${fmtSize(p.size)}` : fmtSize(p.size);
        const winSvg = p.is_system || p.is_boot
          ? `<svg viewBox="0 0 16 16" fill="#0078D7"><path d="M1 3l6-.9v5.4H1V3zm7-1L15 1v6.5H8V2zM1 8.5h6v5.4L1 13V8.5zm7 0h7V15l-7-1V8.5z"/></svg>`
          : `<svg viewBox="0 0 16 16" fill="none" stroke="#1D6FA5" stroke-width="1.4"><rect x="2" y="3" width="12" height="10" rx="1"/><line x1="2" y1="9" x2="14" y2="9"/></svg>`;
        return `
          <div class="part-box ${isRaw ? "raw" : ""} ${isSel ? "selected" : ""}" style="flex-grow:${(ratio * 100).toFixed(1)}" data-part-id="${esc(p.id)}" data-part-path="${esc(p.path)}" title="${p.shareable ? "Click for Details · Double-click to open in Windows Explorer" : p.type}">
            <div>
              <div class="part-name">${winSvg}<span>${p.partition_number} - ${esc(p.display_label)}</span></div>
              <div class="part-type">${esc(p.type)} - ${esc(p.file_system)}</div>
            </div>
            <div class="part-bar">${p.has_usage ? `<div class="part-fill ${isFull ? "full" : ""}" style="width:${pct}%"></div>` : ""}</div>
            <div class="part-bot">
              <span>${sizeText}</span>
              ${p.shareable ? `<input type="checkbox" class="part-chk" data-check-path="${esc(p.path)}" ${isChecked ? "checked" : ""} title="Select ${esc(p.path)} for sharing" />` : ""}
            </div>
          </div>`;
      }).join("") : `
        <div class="part-box raw" style="flex-grow:100">
          <div class="part-type">Unformatted / No mounted partition</div>
          <div class="part-bar"></div>
          <div class="part-bot"><span>${fmtSize(d.size)}</span></div>
        </div>`;

      const diskIcon = d.is_usb
        ? `<svg class="disk-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="7" y="7" width="10" height="14" rx="2"/><rect x="9" y="3" width="6" height="4"/><circle cx="12" cy="14" r="1.5"/></svg>`
        : `<svg class="disk-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="5" width="18" height="14" rx="2"/><line x1="3" y1="13" x2="21" y2="13"/><circle cx="7" cy="16" r="1"/></svg>`;

      const showActions = (state.selectedPart && state.selectedPart.disk_number === d.disk_number) || shareablePaths.some((p) => state.checkedPaths.has(p)) || d.disk_number === 0;
      const selPath = (state.selectedPart && state.selectedPart.disk_number === d.disk_number && state.selectedPart.path) || shareablePaths[0] || "";
      const activeShare = selPath ? (state.data.shares || []).find((s) => s.path.toLowerCase() === selPath.toLowerCase() && s.enabled !== false) : null;
      const selAccess = activeShare ? (activeShare.access || (activeShare.allow_upload ? "read_write" : "read")) : "";

      return `
        <div class="disk-block">
          <div class="disk-header">
            ${diskIcon}
            <div class="disk-title"><strong>Disk ${d.display_number}</strong> ${esc(d.partition_style)} ${esc(d.id_tag)} - ${esc(d.name)} &lt;${fmtSize(d.size)}&gt; ${activeShare ? `<span class="tag ok">Shared: ${esc(selAccess === "full" ? "Full" : selAccess === "read_write" ? "Read+Write" : "Read-Only")}</span>` : ""}</div>
          </div>
          <div class="disk-row">
            <div class="disk-chk-wrap">
              <input type="checkbox" data-check-disk="${d.disk_number}" ${allChecked ? "checked" : ""} ${shareablePaths.length ? "" : "disabled"} title="Select all mounted partitions on Disk ${d.display_number}" />
            </div>
            <div class="partitions-strip">${partsHtml}</div>
          </div>
          ${showActions && shareablePaths.length ? `
          <div class="disk-actions-row">
            <button class="disk-action-link" data-open-drive="${esc(selPath)}">Open ${esc(selPath)} in Explorer…</button>
            <button class="disk-action-link" data-browse-drive="${esc(selPath)}">Browse &amp; Select Folders…</button>
            <button class="disk-action-link" data-clone-disk="${d.disk_number}">Clone this disk…</button>
            ${activeShare
              ? `<label class="chk-line" style="font-size:11.5px;">Access:
                   <select class="win-input" style="padding:1px 4px;font-size:11px;" data-disk-access-id="${esc(activeShare.id)}">
                     <option value="read" ${selAccess === "read" ? "selected" : ""}>Read-Only</option>
                     <option value="read_write" ${selAccess === "read_write" ? "selected" : ""}>Read + Write</option>
                     <option value="full" ${selAccess === "full" ? "selected" : ""}>Full Access</option>
                   </select>
                 </label>
                 <button class="disk-action-link" data-unshare-id="${esc(activeShare.id)}" style="color:#B31B1B;">Stop Sharing</button>`
              : `<button class="disk-action-link" data-enable-drive-share="${esc(selPath)}" data-drive-label="${esc((state.selectedPart && state.selectedPart.display_label) || selPath)}">Enable Network Share (${esc(selPath)})…</button>`}
          </div>` : ""}
        </div>`;
    }).join("");

    // Wire events
    const allParts = disks.flatMap((d) => d.partitions || []);
    box.querySelectorAll(".part-box[data-part-id]").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.classList.contains("part-chk")) return;
        const p = allParts.find((x) => x.id === el.dataset.partId);
        if (p) {
          state.selectedPart = p;
          renderDisks();
          renderDetails();
        }
      });
      el.addEventListener("dblclick", () => {
        const path = el.dataset.partPath;
        if (path) {
          api("/api/open", { path });
          toast("info", `Opened ${path} in Windows Explorer`);
        }
      });
    });

    box.querySelectorAll("input.part-chk").forEach((chk) => {
      chk.addEventListener("change", () => {
        const p = chk.dataset.checkPath;
        if (chk.checked) state.checkedPaths.add(p);
        else state.checkedPaths.delete(p);
        updateSelectionCounters();
        renderDisks();
        renderQueue();
      });
    });

    box.querySelectorAll("input[data-check-disk]").forEach((chk) => {
      chk.addEventListener("change", () => {
        const dn = Number(chk.dataset.checkDisk);
        const disk = disks.find((d) => d.disk_number === dn);
        if (!disk) return;
        for (const p of disk.partitions || []) {
          if (!p.shareable) continue;
          if (chk.checked) state.checkedPaths.add(p.path);
          else state.checkedPaths.delete(p.path);
        }
        updateSelectionCounters();
        renderDisks();
        renderQueue();
      });
    });

    box.querySelectorAll("button[data-open-drive]").forEach((b) => {
      b.addEventListener("click", () => {
        const path = b.dataset.openDrive;
        if (path) {
          api("/api/open", { path });
          toast("info", `Opened ${path} in Windows Explorer`);
        }
      });
    });

    box.querySelectorAll("button[data-clone-disk]").forEach((b) => {
      b.addEventListener("click", () => openCloneModal(Number(b.dataset.cloneDisk)));
    });

    box.querySelectorAll("button[data-cmd-inline]").forEach((b) => {
      b.addEventListener("click", () => runCommand(b.dataset.cmdInline));
    });
    box.querySelectorAll("button[data-enable-drive-share]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api("/api/shares/add", { path: b.dataset.enableDriveShare, name: b.dataset.driveLabel, access: "read" });
          toast("success", `Shared ${b.dataset.enableDriveShare} (Read-Only) — adjust Access dropdown as needed`);
        } catch (e) { toast("error", e.message); }
      });
    });
    box.querySelectorAll("select[data-disk-access-id]").forEach((sel) => {
      sel.addEventListener("change", async () => {
        await api("/api/shares/update", { id: sel.dataset.diskAccessId, access: sel.value });
        toast("success", `Updated share access to ${sel.options[sel.selectedIndex].text}`);
      });
    });
    box.querySelectorAll("button[data-unshare-id]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api("/api/shares/remove", { id: b.dataset.unshareId });
        toast("info", "Stopped sharing drive");
      });
    });
    box.querySelectorAll("button[data-browse-drive]").forEach((b) => {
      b.addEventListener("click", () => openMultiFolderPicker(b.dataset.browseDrive));
    });
    // Right-click Context Menu on every disk block & partition box
    box.querySelectorAll(".disk-block").forEach((block, idx) => {
      const d = disks[idx];
      if (!d) return;
      block.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const partEl = e.target.closest(".part-box[data-part-path]");
        const clickedPath = partEl && partEl.dataset.partPath ? partEl.dataset.partPath : "";
        const diskShareable = (d.partitions || []).filter((p) => p.shareable).map((p) => p.path);
        if (clickedPath) {
          const p = allParts.find((x) => x.path === clickedPath);
          if (p) { state.selectedPart = p; renderDetails(); }
        }
        const primary = clickedPath || diskShareable[0] || "";
        const targets = state.checkedPaths.size > 0
          ? Array.from(state.checkedPaths)
          : (clickedPath ? [clickedPath] : diskShareable);
        if (!targets.length) return;
        state.ctxTargetPaths = targets;
        state.ctxPrimaryPath = primary;
        state.ctxDiskNumber = d.disk_number;
        showDiskContextMenu(e.clientX, e.clientY);
      });
    });

    updateSelectionCounters();
  }

  function updateSelectionCounters() {
    const total = getAllSelectedPaths().length;
    $("queueTabCount").textContent = String(total);
    if ($("queueSendCount")) $("queueSendCount").textContent = String(total);
  }

  function renderDetails() {
    const p = state.selectedPart;
    if (!p) {
      $("detTitle").textContent = "Select a disk or partition";
      $("detSub").textContent = "Click any partition to view details. Double-click to open it in Windows Explorer.";
      $("detTable").innerHTML = "";
      return;
    }
    $("detTitle").textContent = `${p.type} partition — ${p.display_label}`;
    $("detSub").textContent = `${p.disk_name} (${p.partition_style} · ${p.bus_type})`;
    const rows = [
      ["File System:", p.file_system],
      ["Drive Path:", p.path || "Unmounted"],
      ["Free Space:", p.has_usage ? fmtSize(p.free) : "—"],
      ["Used Space:", p.has_usage ? `${fmtSize(p.used)} (${p.used_pct}%)` : "—"],
      ["Total Size:", fmtSize(p.size)],
      ["Start Sector:", Number(p.start_sector || 0).toLocaleString()],
      ["End Sector:", Number(p.end_sector || 0).toLocaleString()],
    ];
    $("detTable").innerHTML = rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("");
  }

  function renderQueue() {
    const entries = getAllQueuedEntries();
    const box = $("queueGroupedBox");
    if (!box) return;
    if (!entries.length) {
      box.innerHTML = `<div class="simple-empty">No items staged yet. Check entire drives/partitions in <strong>Local Disks</strong>, or click <strong>+ Add Files… / + Add Folders…</strong> above to mix data from different drives.</div>`;
      updateSelectionCounters();
      return;
    }
    // Group by source drive letter (e.g. C:\, D:\, E:\)
    const groups = new Map();
    for (const e of entries) {
      const m = String(e.path).match(/^([A-Za-z]:\\)/);
      const grp = m ? `Drive ${m[1].toUpperCase()}` : "Other Locations";
      if (!groups.has(grp)) groups.set(grp, []);
      groups.get(grp).push(e);
    }
    box.innerHTML = Array.from(groups.entries()).map(([grp, items]) => `
      <div class="q-group">
        <div class="q-group-head">
          <span>${esc(grp)} (${items.length} item${items.length > 1 ? "s" : ""})</span>
          <span class="muted-inline">Final include/exclude check</span>
        </div>
        ${items.map((r) => {
          const checked = !state.queueExcluded.has(r.path);
          return `<div class="q-item-row">
            <div class="q-item-left">
              <input type="checkbox" class="q-chk" data-q-chk="${esc(r.path)}" ${checked ? "checked" : ""} />
              <span class="tag blue">${esc(r.kind)}</span>
              <code title="${esc(r.path)}">${esc(r.path)}</code>
            </div>
            <div class="inline-row">
              <button class="win-btn" data-q-open="${esc(r.path)}">Open</button>
              <button class="win-btn danger" data-q-rem="${esc(r.path)}" data-q-src="${r.source}">Remove</button>
            </div>
          </div>`;
        }).join("")}
      </div>`).join("");

    box.querySelectorAll("input.q-chk").forEach((c) => c.addEventListener("change", () => {
      if (c.checked) state.queueExcluded.delete(c.dataset.qChk);
      else state.queueExcluded.add(c.dataset.qChk);
      updateSelectionCounters();
    }));
    box.querySelectorAll("button[data-q-open]").forEach((b) => b.addEventListener("click", () => api("/api/open", { path: b.dataset.qOpen })));
    box.querySelectorAll("button[data-q-rem]").forEach((b) => b.addEventListener("click", () => {
      const p = b.dataset.qRem;
      state.queueExcluded.delete(p);
      if (b.dataset.qSrc === "disk") state.checkedPaths.delete(p);
      else state.queuedItems = state.queuedItems.filter((x) => x.path !== p);
      updateSelectionCounters(); renderDisks(); renderQueue();
    }));
    updateSelectionCounters();
  }

  function renderDevices() {
    const peers = state.data.peers || [];
    const webClients = state.data.web_clients || [];
    const lanDevices = state.data.lan_devices || [];
    const sessions = state.data.paired_sessions || [];
    const bt = (state.data.bluetooth && state.data.bluetooth.devices) || [];
    const activeId = (getActiveSession() || {}).session_id || "";
    const countUnique = Math.max(peers.length + webClients.length, lanDevices.length);
    $("miniPeerCount").textContent = String(countUnique + bt.length);

    const findSess = (p) => sessions.find((s) => s.peer_id === p.device_id || (s.peer_host === p.host && Number(s.peer_port) === Number(p.share_port)));

    // Network tab: CopyFi peers + connected Web Drop clients
    const peerRows = peers.map((p) => {
      const s = findSess(p);
      return `<tr>
        <td><strong>${esc(p.device_name)}</strong> <span class="tag blue">CopyFi</span></td>
        <td><code>${esc(p.host)}:${esc(p.share_port)}</code></td>
        <td>${s ? `<span class="tag ok">Paired (${esc(s.sas_code)})</span>` : `<span class="tag warn">Not paired</span>`}</td>
        <td>
          ${s
            ? `<button class="win-btn ${s.session_id === activeId ? "primary" : ""}" data-use-sess="${esc(s.session_id)}">${s.session_id === activeId ? "Active" : "Select"}</button> <button class="win-btn danger" data-unpair="${esc(s.session_id)}">Unpair</button>`
            : `<button class="win-btn primary" data-pair-peer="${esc(p.device_id)}">Pair &amp; Connect</button>`}
        </td>
      </tr>`;
    });
    const peerHosts = new Set(peers.map((p) => p.host));
    const webRows = webClients.filter((w) => !peerHosts.has(w.ip)).map((w) => `<tr>
      <td><strong>${esc(w.name || w.device_hint)}</strong> <span class="tag ok">Web Drop</span><div class="muted-inline">${esc(w.device_hint || "Browser")}</div></td>
      <td><code>${esc(w.ip)}</code></td>
      <td>${w.active_transfer ? `<span class="tag blue">Transferring…</span>` : `<span class="tag ok">Connected (Browser)</span>`}</td>
      <td>
        <button class="win-btn primary" data-send-web-ip="${esc(w.ip)}" data-send-web-cid="${esc(w.client_id || "")}" data-send-web-name="${esc(w.name || w.device_hint || w.ip)}">Share</button>
        ${w.client_id ? `<button class="win-btn" data-rename-web-cid="${esc(w.client_id)}" data-rename-web-cur="${esc(w.name || "")}">Rename</button>` : ""}
        <button class="win-btn" data-cmd-inline="tab-tasks">Tasks</button>
        <button class="win-btn" data-cmd-inline="tab-explorer">QR / Shares</button>
      </td>
    </tr>`);
    $("lanPeersTbody").innerHTML = [...peerRows, ...webRows].join("") || `<tr><td colspan="4" class="muted-inline" style="text-align:center;padding:14px;">No CopyFi app or active Web Drop connections yet. Check <strong>All Devices on Same Wi-Fi / LAN</strong> below, scan QR on your phone, or use <strong>Connect IP…</strong>.</td></tr>`;

    // Network tab: ALL devices discovered on the same Wi-Fi / LAN network
    const allCountNote = $("allLanCountNote");
    if (allCountNote) {
      const sub = (state.data.network && state.data.network.last_scan_subnet) || "";
      const scanning = state.data.network && state.data.network.scanning;
      allCountNote.textContent = scanning
        ? `(Scanning ${sub || "Wi-Fi"}… ${lanDevices.length} found so far)`
        : `(${lanDevices.length} device(s) found${sub ? ` on ${sub}` : ""})`;
    }
    const allLanTbody = $("allLanTbody");
    if (allLanTbody) {
      allLanTbody.innerHTML = lanDevices.length ? lanDevices.map((d) => {
        let badge = `<span class="tag">On Wi-Fi</span>`;
        if (d.is_copyfi) badge = d.paired ? `<span class="tag ok">Paired (${esc(d.sas_code)})</span>` : `<span class="tag blue">CopyFi Ready</span>`;
        else if (d.is_webdrop) badge = d.active_transfer ? `<span class="tag blue">Uploading / Active</span>` : `<span class="tag ok">Web Drop Connected</span>`;
        else if (d.is_router) badge = `<span class="tag warn">Router / Gateway</span>`;
        const acts = [];
        if (d.is_copyfi && !d.paired) acts.push(`<button class="win-btn primary" data-pair-peer="${esc(d.device_id)}">Pair &amp; Connect</button>`);
        else if (d.is_copyfi && d.paired) acts.push(`<button class="win-btn" data-use-sess="${esc(d.session_id)}">${d.session_id === activeId ? "Active" : "Select"}</button>`);
        else if (d.is_webdrop) {
          acts.push(`<button class="win-btn primary" data-send-web-ip="${esc(d.ip)}" data-send-web-cid="${esc(d.client_id || "")}" data-send-web-name="${esc(d.name || d.ip)}">Share</button>`);
          acts.push(`<button class="win-btn" data-cmd-inline="tab-tasks">View Tasks</button>`);
        }
        else if (!d.is_router) {
          acts.push(`<button class="win-btn" data-probe-ip="${esc(d.ip)}">Check CopyFi</button>`);
          acts.push(`<button class="win-btn" data-cmd-inline="tab-explorer">Phone QR</button>`);
        }
        acts.push(`<button class="win-btn" data-copy-ip="${esc(d.ip)}">Copy IP</button>`);
        return `<tr>
          <td><strong>${esc(d.name)}</strong><div class="muted-inline">${esc(d.device_hint || "")}</div></td>
          <td><code>${esc(d.ip)}${d.is_copyfi ? `:${esc(d.share_port)}` : ""}</code></td>
          <td><code>${esc(d.mac || "—")}</code></td>
          <td>${badge}</td>
          <td class="inline-row">${acts.join(" ")}</td>
        </tr>`;
      }).join("") : `<tr><td colspan="5" class="muted-inline" style="text-align:center;padding:12px;">Click <strong>Refresh Wi-Fi Scan</strong> to find all devices on the same Wi-Fi/LAN network.</td></tr>`;
    }

    // Bluetooth table
    $("btDevicesTbody").innerHTML = bt.length ? bt.map((d) => `<tr>
      <td><strong>${esc(d.name)}</strong></td>
      <td><code>${esc(d.address)}</code></td>
      <td><span class="tag">${esc(d.kind)}</span> ${d.paired ? `<span class="tag ok">Paired</span>` : ""}</td>
      <td>
        <button class="win-btn primary" data-bt-send="${esc(d.address)}" data-bt-name="${esc(d.name)}">Send (CopyFi)</button>
        <button class="win-btn" data-cmd="bt-send">Windows Send</button>
      </td>
    </tr>`).join("") : `<tr><td colspan="4" class="muted-inline" style="text-align:center;padding:12px;">Click <strong>Scan Bluetooth</strong> to list paired/nearby devices.</td></tr>`;

    // Left Devices tab compact list (CopyFi + Web Drop + all LAN devices)
    $("leftDevicesList").innerHTML = [
      ...lanDevices.map((d) => {
        const tag = d.is_copyfi
          ? (d.paired ? `<span class="tag ok">Paired</span>` : `<span class="tag blue">CopyFi</span>`)
          : d.is_webdrop
            ? (d.active_transfer ? `<span class="tag blue">Active</span>` : `<span class="tag ok">Web</span>`)
            : d.is_router
              ? `<span class="tag warn">Router</span>`
              : `<span class="tag">Wi-Fi</span>`;
        const btn = d.is_copyfi
          ? (d.paired ? `<button class="win-btn" data-use-sess="${esc(d.session_id)}">Use</button> <button class="win-btn danger" data-unpair="${esc(d.session_id)}">Unpair</button>` : `<button class="win-btn primary" data-pair-peer="${esc(d.device_id)}">Pair</button>`)
          : d.is_webdrop
            ? `<button class="win-btn primary" data-send-web-ip="${esc(d.ip)}" data-send-web-cid="${esc(d.client_id || "")}" data-send-web-name="${esc(d.name || d.ip)}">Share</button> <button class="win-btn" data-cmd-inline="tab-tasks">Tasks</button>`
            : (!d.is_router ? `<button class="win-btn" data-probe-ip="${esc(d.ip)}">Check</button>` : "");
        return `<div class="c-item">
          <div class="c-item-top"><span>${esc(d.name)}</span>${tag}</div>
          <div class="c-item-sub">${esc(d.ip)}${d.mac ? ` · ${esc(d.mac)}` : ""}</div>
          ${btn}
        </div>`;
      }),
      ...bt.map((d) => `<div class="c-item"><div class="c-item-top"><span>${esc(d.name)}</span><span class="tag">BT</span></div><div class="c-item-sub">${esc(d.address)}</div></div>`),
    ].join("") || `<div class="muted-inline">No devices found yet. Click <strong>Scan LAN</strong>.</div>`;

    document.querySelectorAll("button[data-pair-peer]").forEach((b) => b.addEventListener("click", () => startHandshakeWithPeer(b.dataset.pairPeer)));
    document.querySelectorAll("button[data-use-sess]").forEach((b) => b.addEventListener("click", async () => {
      await api("/api/session/select", { session_id: b.dataset.useSess });
      await loadState();
    }));
    document.querySelectorAll("button[data-unpair]").forEach((b) => b.addEventListener("click", () => api("/api/sessions/unpair", { session_id: b.dataset.unpair })));
    document.querySelectorAll("button[data-probe-ip]").forEach((b) => b.addEventListener("click", async () => {
      const ip = b.dataset.probeIp;
      try {
        const r = await api("/api/peer/connect", { host: ip });
        toast("success", `Found CopyFi on ${r.peer.device_name} (${ip})`);
        await loadState();
      } catch (e) {
        toast("info", `CopyFi app not running on ${ip}. For phones/tablets, scan the Web Drop QR code instead.`);
      }
    }));
    document.querySelectorAll("button[data-copy-ip]").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.copyIp)));
    document.querySelectorAll("button[data-send-web-ip]").forEach((b) => b.addEventListener("click", () => {
      shareDirectlyToWebClient(b.dataset.sendWebIp, b.dataset.sendWebCid || "", b.dataset.sendWebName || b.dataset.sendWebIp);
    }));
    document.querySelectorAll("button[data-rename-web-cid]").forEach((b) => b.addEventListener("click", async () => {
      const next = prompt("Friendly name for this phone:", b.dataset.renameWebCur || "");
      if (next === null) return;
      try {
        await api("/api/webclient/rename", { client_id: b.dataset.renameWebCid, custom_name: next.trim() });
        await loadState();
      } catch (e) { toast("error", e.message); }
    }));
    document.querySelectorAll("#lanPeersTbody button[data-cmd-inline], #allLanTbody button[data-cmd-inline], #leftDevicesList button[data-cmd-inline]").forEach((b) => b.addEventListener("click", () => runCommand(b.dataset.cmdInline)));
    document.querySelectorAll("button[data-bt-send]").forEach((b) => b.addEventListener("click", async () => {
      const paths = getAllSelectedPaths();
      if (!paths.length) {
        const res = await api("/api/pick/files", {});
        if (!res.paths || !res.paths.length) return;
        await api("/api/transfer/send/bluetooth", { address: b.dataset.btSend, name: b.dataset.btName, paths: res.paths, channel: 4 });
      } else {
        await api("/api/transfer/send/bluetooth", { address: b.dataset.btSend, name: b.dataset.btName, paths, channel: 4 });
      }
      setRightTab("tasks");
    }));

    // Update remote peer select dropdowns
    const sel = $("remotePeerSelect");
    const sdSel = $("sdPeerSelect");
    const cur = sel.value;
    const sdCur = sdSel ? sdSel.value : "";
    const optsHtml = `<option value="">Choose paired / online device…</option>` + peers.map((p) => `<option value="${esc(p.host)}:${esc(p.share_port)}">${esc(p.device_name)} (${esc(p.host)})</option>`).join("");
    sel.innerHTML = optsHtml;
    if (cur) sel.value = cur;
    if (sdSel) { sdSel.innerHTML = optsHtml; if (sdCur) sdSel.value = sdCur; }

    // Keep Pair & Connect modal live-updated while open
    if ($("modalPairSelect") && !$("modalPairSelect").classList.contains("hidden")) {
      renderPairModalList();
    }
  }

  function renderSharedDisksTab() {
    const shares = (state.data && state.data.shares) || [];
    const disks = (state.data && state.data.disks) || [];
    const drives = (state.data && state.data.drives) || [];
    const activeCount = shares.filter((s) => s.enabled !== false).length;
    if ($("sharedTabCount")) $("sharedTabCount").textContent = String(activeCount);
    const myBox = $("mySharedDisksBox");
    if (!myBox) return;

    const svgDisk = `<svg class="disk-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="5" width="18" height="14" rx="2"/><line x1="3" y1="13" x2="21" y2="13"/><circle cx="7" cy="16" r="1"/></svg>`;
    const svgFolder = `<svg class="disk-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`;
    const svgWin = `<svg viewBox="0 0 16 16" fill="#0E7A48"><rect x="2" y="3" width="12" height="10" rx="1"/><line x1="2" y1="9" x2="14" y2="9" stroke="#FFFFFF" stroke-width="1.2"/></svg>`;

    if (!shares.length) {
      myBox.innerHTML = `<div class="simple-empty">No drives or folders are shared yet. Click <strong>+ Share Folders…</strong>, <strong>Share All Drives</strong>, or right-click any disk in <strong>Local Disks</strong>.</div>`;
    } else {
      myBox.innerHTML = shares.map((s) => {
        const acc = s.access || (s.allow_upload ? "read_write" : "read");
        const drv = drives.find((d) => d.path.toLowerCase() === String(s.path).toLowerCase());
        const partObj = disks.flatMap((d) => d.partitions || []).find((p) => p.path && p.path.toLowerCase() === String(s.path).toLowerCase());
        const total = drv ? drv.total : 0;
        const used = drv ? drv.used : 0;
        const free = drv ? drv.free : 0;
        const pct = total > 0 ? Math.min(100, Math.round((used / total) * 1000) / 10) : 0;
        const isFull = pct >= 85;
        const fs = drv ? (drv.filesystem || "NTFS") : (s.kind === "file" ? "File" : "Folder");
        const slug = String(s.name || s.id).replace(/[<>:"/\\|?*]/g, "_").trim() || s.id;
        const davUrl = `${state.data.network.webdav_url}${encodeURIComponent(slug)}/`;
        return `<div class="disk-block">
          <div class="disk-header">
            ${s.kind === "drive" ? svgDisk : svgFolder}
            <div class="disk-title"><strong>${esc(s.name)}</strong> (${esc(s.kind)}) — <code>${esc(s.path)}</code> ${total > 0 ? `&lt;${fmtSize(total)}&gt;` : ""} <span class="tag ${acc === "full" ? "warn" : acc === "read_write" ? "ok" : "blue"}">${acc === "full" ? "Full Access" : acc === "read_write" ? "Read + Write" : "Read-Only"}</span></div>
          </div>
          <div class="disk-row">
            <div class="partitions-strip">
              <div class="part-box" data-my-sd-path="${esc(s.path)}" data-my-sd-id="${esc(s.id)}" title="Click for Details · Double-click to open in Windows Explorer">
                <div>
                  <div class="part-name">${svgWin}<span>${esc(s.name)}</span></div>
                  <div class="part-type">${esc(s.kind === "drive" ? "Shared Drive" : "Shared Folder")} - ${esc(fs)}</div>
                </div>
                <div class="part-bar">${total > 0 ? `<div class="part-fill ${isFull ? "full" : ""}" style="width:${pct}%"></div>` : ""}</div>
                <div class="part-bot">
                  <span>${total > 0 ? `${fmtSize(used)}<br>${fmtSize(total)} (${fmtSize(free)} free)` : esc(s.path)}</span>
                  <span class="tag ok">Active</span>
                </div>
              </div>
            </div>
          </div>
          <div class="disk-actions-row">
            <button class="disk-action-link" data-sd-open="${esc(s.path)}">Open in Windows Explorer…</button>
            <button class="disk-action-link" data-sd-copy-url="${esc(davUrl)}">Copy WebDAV URL</button>
            ${s.kind !== "file" ? `<label class="chk-line" style="font-size:11.5px;">Access:
              <select class="win-input" style="padding:1px 4px;font-size:11px;" data-sd-acc="${esc(s.id)}">
                <option value="read" ${acc === "read" ? "selected" : ""}>Read-Only</option>
                <option value="read_write" ${acc === "read_write" ? "selected" : ""}>Read + Write</option>
                <option value="full" ${acc === "full" ? "selected" : ""}>Full Access (Delete)</option>
              </select>
            </label>` : ""}
            <button class="disk-action-link" data-sd-del="${esc(s.id)}" style="color:#B31B1B;">Stop Sharing</button>
          </div>
        </div>`;
      }).join("");

      myBox.querySelectorAll(".part-box[data-my-sd-path]").forEach((el) => {
        el.addEventListener("click", () => {
          const s = shares.find((x) => x.id === el.dataset.mySdId);
          const partObj = disks.flatMap((d) => d.partitions || []).find((p) => p.path && p.path.toLowerCase() === String(el.dataset.mySdPath).toLowerCase());
          if (partObj) { state.selectedPart = partObj; renderDetails(); }
          else if (s) {
            $("detTitle").textContent = `Shared ${s.kind} — ${s.name}`;
            $("detSub").textContent = s.path;
            $("detTable").innerHTML = `<tr><td>Access:</td><td>${esc(s.access || "read")}</td></tr><tr><td>WebDAV URL:</td><td>${esc(state.data.network.webdav_url + s.name)}</td></tr>`;
          }
        });
        el.addEventListener("dblclick", () => {
          api("/api/open", { path: el.dataset.mySdPath });
          toast("info", `Opened ${el.dataset.mySdPath} in Windows Explorer`);
        });
      });
      myBox.querySelectorAll("select[data-sd-acc]").forEach((sel) => sel.addEventListener("change", () => {
        api("/api/shares/update", { id: sel.dataset.sdAcc, access: sel.value });
        toast("success", `Access set to ${sel.options[sel.selectedIndex].text}`);
      }));
      myBox.querySelectorAll("button[data-sd-copy-url]").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.sdCopyUrl)));
      myBox.querySelectorAll("button[data-sd-open]").forEach((b) => b.addEventListener("click", () => api("/api/open", { path: b.dataset.sdOpen })));
      myBox.querySelectorAll("button[data-sd-del]").forEach((b) => b.addEventListener("click", () => api("/api/shares/remove", { id: b.dataset.sdDel })));
    }
    renderRemoteSharedDisks();
  }

  function renderRemoteSharedDisks() {
    const r = state.remote;
    const box = $("remoteSharedDisksBox");
    if (!box) return;
    const svgDisk = `<svg class="disk-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="5" width="18" height="14" rx="2"/><line x1="3" y1="13" x2="21" y2="13"/><circle cx="7" cy="16" r="1"/></svg>`;
    const svgFolder = `<svg class="disk-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`;
    const svgWin = `<svg viewBox="0 0 16 16" fill="#0078D7"><path d="M1 3l6-.9v5.4H1V3zm7-1L15 1v6.5H8V2zM1 8.5h6v5.4L1 13V8.5zm7 0h7V15l-7-1V8.5z"/></svg>`;

    if (!r.host) {
      box.innerHTML = `<div class="simple-empty">Connect/pair with a device or select one above to access its shared disks in Windows Explorer.</div>`;
      return;
    }
    if (!r.shares.length) {
      box.innerHTML = `<div class="simple-empty">${esc(r.peerName)} currently has no shared disks or folders.</div>`;
      return;
    }
    box.innerHTML = r.shares.map((s) => {
      const accLbl = s.access === "full" ? "Full Access" : s.access === "read_write" ? "Read + Write" : "Read-Only";
      const total = Number(s.total || s.size || 0);
      const used = Number(s.used || 0);
      const free = Number(s.free || 0);
      const hasUsage = Boolean(s.has_usage && total > 0);
      const pct = hasUsage ? Math.min(100, Math.round((used / total) * 1000) / 10) : 0;
      const isFull = pct >= 85;
      const slug = s.slug || s.name;
      const davUrl = `http://${r.host}:${r.port}/dav/${encodeURIComponent(slug)}/`;
      return `<div class="disk-block">
        <div class="disk-header">
          ${s.kind === "drive" ? svgDisk : svgFolder}
          <div class="disk-title"><strong>${esc(r.peerName)}</strong> — ${esc(s.name)} ${total > 0 ? `&lt;${fmtSize(total)}&gt;` : ""} <span class="tag ${s.access === "full" ? "warn" : s.access === "read_write" ? "ok" : "blue"}">${accLbl}</span></div>
        </div>
        <div class="disk-row">
          <div class="partitions-strip">
            <div class="part-box" data-rsd-card="${esc(s.id)}" data-rsd-slug="${esc(slug)}" title="Click for Details · Double-click to open in Windows Explorer">
              <div>
                <div class="part-name">${svgWin}<span>${esc(s.name)}</span></div>
                <div class="part-type">${esc(s.drive_type || s.kind)} - ${esc(s.file_system || s.kind)} (${esc(accLbl)})</div>
              </div>
              <div class="part-bar">${hasUsage ? `<div class="part-fill ${isFull ? "full" : ""}" style="width:${pct}%"></div>` : ""}</div>
              <div class="part-bot">
                <span>${hasUsage ? `${fmtSize(used)}<br>${fmtSize(total)} (${fmtSize(free)} free)` : `Remote ${esc(s.kind)} · ${esc(r.host)}:${esc(r.port)}`}</span>
                <span class="tag blue">${esc(accLbl)}</span>
              </div>
            </div>
          </div>
        </div>
        <div class="disk-actions-row">
          <button class="disk-action-link" data-rsd-explorer="${esc(slug)}">Open in Windows Explorer…</button>
          <button class="disk-action-link" data-rsd-open="${esc(s.id)}" data-rsd-name="${esc(s.name)}">Browse / Write inside CopyFi…</button>
          <button class="disk-action-link" data-rsd-copy="${esc(s.id)}" data-rsd-name="${esc(s.name)}">Copy to Local Destination…</button>
          <button class="disk-action-link" data-rsd-url="${esc(davUrl)}">Copy WebDAV URL</button>
        </div>
      </div>`;
    }).join("");

    const openRemoteExplorer = (slug) => openRemoteInExplorerOnly(r.host, r.port, slug);

    box.querySelectorAll(".part-box[data-rsd-card]").forEach((el) => {
      el.addEventListener("click", () => {
        const s = r.shares.find((x) => x.id === el.dataset.rsdCard);
        if (!s) return;
        $("detTitle").textContent = `Remote ${s.kind} — ${s.name}`;
        $("detSub").textContent = `${r.peerName} (${r.host}:${r.port})`;
        $("detTable").innerHTML = [
          ["Access:", s.access === "full" ? "Full Access" : s.access === "read_write" ? "Read + Write" : "Read-Only"],
          ["File System:", s.file_system || s.kind],
          ["Free Space:", s.has_usage ? fmtSize(s.free) : "—"],
          ["Used Space:", s.has_usage ? `${fmtSize(s.used)} (${s.used_pct}%)` : "—"],
          ["Total Size:", s.total ? fmtSize(s.total) : "—"],
          ["WebDAV Path:", `\\\\${r.host}@${r.port}\\DavWWWRoot\\dav\\${s.slug || s.name}`],
        ].map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("");
      });
      el.addEventListener("dblclick", () => openRemoteExplorer(el.dataset.rsdSlug));
    });
    box.querySelectorAll("button[data-rsd-explorer]").forEach((b) => b.addEventListener("click", () => openRemoteExplorer(b.dataset.rsdExplorer)));
    box.querySelectorAll("button[data-rsd-open]").forEach((b) => b.addEventListener("click", () => {
      openRemoteFolder(b.dataset.rsdOpen, b.dataset.rsdName, "");
      if ($("remoteBrowserBox")) $("remoteBrowserBox").scrollIntoView({ behavior: "smooth", block: "nearest" });
    }));
    box.querySelectorAll("button[data-rsd-copy]").forEach((b) => b.addEventListener("click", () => pullWithDestPicker(b.dataset.rsdCopy, b.dataset.rsdName, "")));
    box.querySelectorAll("button[data-rsd-url]").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.rsdUrl)));
  }

  // ------------------------------------------------------------------
  // Disk Clone Wizard (Macrium-Reflect-style Drag & Drop + Smart Sizing)
  // ------------------------------------------------------------------
  const MIB = 1024 * 1024;
  const GIB = 1024 * 1024 * 1024;

  function isOsDiskObj(d) {
    return Boolean(d && (d.partitions || []).some((p) => p.is_boot || String(p.drive_letter || "").toUpperCase() === "C"));
  }

  function getDiskByNum(num) {
    const disks = (state.data && state.data.disks) || [];
    return disks.find((d) => Number(d.disk_number) === Number(num)) || null;
  }

  function openCloneModal(srcDiskNum) {
    const disks = (state.data && state.data.disks) || [];
    if (disks.length < 2) {
      toast("error", "At least 2 physical disks are required to clone a disk.");
      return;
    }
    const cd = (state.data && state.data.config && state.data.config.clone_defaults) || {};
    state.clone.options = {
      copy_mode: cd.copy_mode || "intelligent",
      verify_fs: Boolean(cd.verify_fs),
      rapid_delta: Boolean(cd.rapid_delta),
      ssd_trim: cd.ssd_trim !== false,
      power_action_enabled: Boolean(cd.power_action_enabled),
      power_action: cd.power_action || "shutdown",
    };
    const src = (srcDiskNum !== undefined && srcDiskNum !== null) ? (getDiskByNum(srcDiskNum) || disks[0]) : disks[0];
    state.clone.srcDisk = Number(src.disk_number);
    state.clone.selectedPartIds = (src.partitions || []).map((p) => p.id);
    state.clone.manualSizes = {};
    // Pick first non-source, non-OS disk as default destination
    const candidates = disks.filter((d) => Number(d.disk_number) !== state.clone.srcDisk);
    const nonOs = candidates.find((d) => !isOsDiskObj(d)) || candidates[0];
    state.clone.dstDisk = nonOs ? Number(nonOs.disk_number) : -1;
    state.clone.mode = "proportional";
    renderCloneSelectors();
    updateCloneOptsBadge();
    refreshClonePlan();
    openModal("modalClone");
  }

  function updateCloneOptsBadge() {
    const o = state.clone.options || {};
    const parts = [o.copy_mode === "forensic" ? "Full Copy" : "Intelligent Copy"];
    if (o.verify_fs) parts.push("Verify FS");
    if (o.rapid_delta) parts.push("Rapid Delta");
    if (o.ssd_trim) parts.push("SSD TRIM");
    if (o.power_action_enabled) parts.push(`After: ${o.power_action}`);
    if ($("cloneOptsBadge")) $("cloneOptsBadge").textContent = parts.join(" · ");
  }

  function openDiskPicker(role) {
    state.clone.diskPickerRole = role;
    const disks = (state.data && state.data.disks) || [];
    $("diskPickerTitle").textContent = role === "src" ? "Select Source Disk" : "Select Destination Disk to Clone To";
    $("diskPickerHint").textContent = role === "src"
      ? "Click any disk to use it as the clone source."
      : "Click a destination disk. The active OS/Boot disk and the source disk are protected and disabled.";
    $("diskPickerList").innerHTML = disks.map((d) => {
      const isOs = isOsDiskObj(d);
      const isSrc = Number(d.disk_number) === state.clone.srcDisk;
      const isDst = Number(d.disk_number) === state.clone.dstDisk;
      const disabled = role === "dst" && (isOs || isSrc);
      const selected = (role === "src" && isSrc) || (role === "dst" && isDst);
      const parts = d.partitions || [];
      const barHtml = parts.length
        ? parts.map((p) => {
            const pct = Math.min(100, p.used_pct || 0);
            const flex = d.size > 0 ? Math.max(10, (p.partition_size / d.size) * 100) : 100;
            return `<div class="dp-part" style="flex-grow:${flex.toFixed(1)}">
              <div><strong>${p.partition_number} - ${esc(p.display_label)}</strong></div>
              <div class="muted-inline">${esc(p.type)} · ${esc(p.file_system)}</div>
              <div class="dp-part-fill-wrap">${p.has_usage ? `<div class="dp-part-fill ${pct >= 88 ? "full" : ""}" style="width:${pct}%"></div>` : ""}</div>
              <div>${p.has_usage ? `${fmtSize(p.used)} / ` : ""}${fmtSize(p.partition_size)}</div>
            </div>`;
          }).join("")
        : `<div class="dp-part" style="flex:1;text-align:center;color:#666;">Unallocated (${fmtSize(d.size)})</div>`;
      const badges = [
        d.media_type && d.media_type !== "Unspecified" ? `<span class="tag">${esc(d.media_type)}</span>` : "",
        isOs ? `<span class="tag warn">OS / Boot</span>` : "",
        disabled ? `<span class="tag err">${isSrc ? "Source" : "Protected"}</span>` : "",
      ].filter(Boolean).join(" ");
      return `<div class="dp-card ${disabled ? "disabled" : ""} ${selected ? "selected" : ""}" data-dp-num="${d.disk_number}" data-dp-dis="${disabled ? "1" : "0"}">
        <div class="dp-head"><span>Disk ${d.display_number} ${esc(d.partition_style)} ${esc(d.id_tag || "")} — ${esc(d.name)} &lt;${fmtSize(d.size)}&gt;</span><span>${badges}</span></div>
        <div class="dp-bar">${barHtml}</div>
      </div>`;
    }).join("");

    $("diskPickerList").querySelectorAll(".dp-card").forEach((el) => {
      el.addEventListener("click", () => {
        if (el.dataset.dpDis === "1") return;
        const num = Number(el.dataset.dpNum);
        if (role === "src") {
          state.clone.srcDisk = num;
          const src = getDiskByNum(num);
          state.clone.selectedPartIds = src ? (src.partitions || []).map((p) => p.id) : [];
          state.clone.manualSizes = {};
        } else {
          state.clone.dstDisk = num;
          state.clone.manualSizes = {};
        }
        renderCloneSelectors();
        refreshClonePlan();
        openModal("modalClone");
      });
    });
    openModal("modalDiskPicker");
  }

  function openCloneOptionsModal() {
    const o = state.clone.options;
    document.querySelectorAll('input[name="clCopyMode"]').forEach((r) => { r.checked = r.value === (o.copy_mode || "intelligent"); });
    $("clOptVerifyFs").checked = Boolean(o.verify_fs);
    $("clOptRapidDelta").checked = Boolean(o.rapid_delta);
    $("clOptSsdTrim").checked = o.ssd_trim !== false;
    $("clOptPowerEn").checked = Boolean(o.power_action_enabled);
    $("clOptPowerAct").value = o.power_action || "shutdown";
    openModal("modalCloneOptions");
  }

  // ------------------------------------------------------------------
  // Disk Image (.cfimg), Restore, Existing Images, Definitions & Schedules
  // ------------------------------------------------------------------
  function updateImgSummary() {
    const o = state.image.options;
    const compLbl = o.compression.charAt(0).toUpperCase() + o.compression.slice(1);
    const bits = [`Compression: ${compLbl}`];
    if (o.split_size_mb > 0) bits.push(`Split: ${o.split_size_mb} MB`);
    if (o.password) bits.push("AES-256 Encrypted");
    if (o.auto_verify) bits.push("Auto-Verify");
    if (o.verify_fs) bits.push("Verify FS");
    if (o.rate_limit_enabled) bits.push(`Limit: ${o.rate_limit_mbps} Mb/s`);
    if (o.power_action_enabled) bits.push(`After: ${o.power_action}`);
    if ($("imgOptsSummary")) $("imgOptsSummary").textContent = bits.join(" · ");
  }

  function renderImgSourcePicker() {
    const disks = (state.data && state.data.disks) || [];
    let totalBytes = 0;
    const diskRows = disks.map((d) => {
      const mounted = (d.partitions || []).filter((p) => p.is_mounted && p.path);
      if (!mounted.length) return "";
      const pHtml = mounted.map((p) => {
        const chk = state.image.selectedPaths.has(p.path);
        if (chk) totalBytes += Number(p.used || p.size || 0);
        return `<label class="chk-line" style="padding:3px 6px;border:1px solid #CBD5E1;background:#FFFFFF;">
          <input type="checkbox" class="img-src-chk" data-img-path="${esc(p.path)}" ${chk ? "checked" : ""} />
          <strong>${esc(p.display_label)}</strong> <span class="muted-inline">${esc(p.file_system)} · ${fmtSize(p.used)} used / ${fmtSize(p.size)}</span>
        </label>`;
      }).join("");
      return `<div style="padding:4px 0;"><div class="muted-inline" style="font-weight:700;margin-bottom:3px;">Disk ${d.display_number} — ${esc(d.name)} (${fmtSize(d.size)})</div><div style="display:flex;flex-wrap:wrap;gap:6px;">${pHtml}</div></div>`;
    }).join("");

    const extraHtml = state.image.extraFolders.map((fp) => {
      const chk = state.image.selectedPaths.has(fp);
      return `<label class="chk-line" style="padding:3px 6px;border:1px solid #93C5FD;background:#EFF6FF;">
        <input type="checkbox" class="img-src-chk" data-img-path="${esc(fp)}" ${chk ? "checked" : ""} />
        📁 <code>${esc(fp)}</code>
        <button type="button" class="clone-part-x" data-img-rm-extra="${esc(fp)}" title="Remove folder">×</button>
      </label>`;
    }).join("");

    $("imgSourceList").innerHTML = diskRows + (extraHtml ? `<div style="padding-top:6px;border-top:1px solid #D8D8D8;"><div class="muted-inline" style="font-weight:700;margin-bottom:3px;">Extra Folders</div><div style="display:flex;flex-wrap:wrap;gap:6px;">${extraHtml}</div></div>` : "") || `<div class="muted-inline">No mounted drives found.</div>`;
    $("imgTotalSelected").textContent = fmtSize(totalBytes) + (state.image.extraFolders.some((f) => state.image.selectedPaths.has(f)) ? " + selected folder(s)" : "");

    $("imgSourceList").querySelectorAll("input.img-src-chk").forEach((c) => c.addEventListener("change", () => {
      if (c.checked) state.image.selectedPaths.add(c.dataset.imgPath);
      else state.image.selectedPaths.delete(c.dataset.imgPath);
      renderImgSourcePicker();
    }));
    $("imgSourceList").querySelectorAll("button[data-img-rm-extra]").forEach((b) => b.addEventListener("click", (e) => {
      e.preventDefault();
      state.image.extraFolders = state.image.extraFolders.filter((x) => x !== b.dataset.imgRmExtra);
      state.image.selectedPaths.delete(b.dataset.imgRmExtra);
      renderImgSourcePicker();
    }));
  }

  function openImageModal(preselectPath = "") {
    const bd = (state.data && state.data.config && state.data.config.backup_defaults) || {};
    state.image.options = {
      compression: bd.compression || "medium",
      copy_mode: bd.copy_mode || "intelligent",
      split_size_mb: Number(bd.split_size_mb || 0),
      password: "",
      auto_verify: bd.auto_verify !== false,
      rate_limit_enabled: Boolean(bd.rate_limit_enabled),
      rate_limit_mbps: Number(bd.rate_limit_mbps || 500),
      verify_fs: Boolean(bd.verify_fs),
      filename_prefix: bd.filename_prefix || "{HOST}-{DATE}-{IMAGEID}",
      comments: bd.comments || "",
      retention_full_keep: Number(bd.retention_full_keep ?? 4),
      retention_auto_purge_gb: Number(bd.retention_auto_purge_gb ?? 5),
      power_action_enabled: Boolean(bd.power_action_enabled),
      power_action: bd.power_action || "shutdown",
    };
    state.image.selectedPaths = new Set();
    state.image.extraFolders = [];
    if (preselectPath) {
      state.image.selectedPaths.add(preselectPath);
      const isDriveRoot = /^[A-Za-z]:\\?$/.test(preselectPath);
      if (!isDriveRoot) state.image.extraFolders.push(preselectPath);
    } else if (state.selectedPart && state.selectedPart.path) {
      state.image.selectedPaths.add(state.selectedPart.path);
    }
    $("imgDestDir").value = $("imgDestDir").value || (state.data && state.data.config.receive_dir) || "";
    $("imgFileName").value = state.image.options.filename_prefix;
    $("imgDefName").value = "";

    const drives = ((state.data && state.data.drives) || []).filter((d) => d.ready);
    $("imgQuickDrives").innerHTML = drives.map((d) => `<button type="button" class="qd-btn" data-img-qd="${esc(d.path)}CopyFi_Images">${esc(d.letter)}: (${fmtSize(d.free)} free)</button>`).join("");
    $("imgQuickDrives").querySelectorAll("button[data-img-qd]").forEach((b) => b.addEventListener("click", () => { $("imgDestDir").value = b.dataset.imgQd; }));

    renderImgSourcePicker();
    updateImgSummary();
    openModal("modalImage");
  }

  function openImageOptionsModal() {
    const o = state.image.options;
    $("imgOptComp").value = o.compression || "medium";
    document.querySelectorAll('input[name="imgCopyMode"]').forEach((r) => { r.checked = r.value === (o.copy_mode || "intelligent"); });
    $("imgOptSplitMb").value = o.split_size_mb || 0;
    $("imgOptPassword").value = o.password || "";
    $("imgOptAutoVerify").checked = o.auto_verify !== false;
    $("imgOptRateEn").checked = Boolean(o.rate_limit_enabled);
    $("imgOptRateMbps").value = o.rate_limit_mbps || 500;
    $("imgOptVerifyFs").checked = Boolean(o.verify_fs);
    $("imgOptPrefix").value = o.filename_prefix || "{HOST}-{DATE}-{IMAGEID}";
    $("imgOptComments").value = o.comments || "";
    $("imgOptPowerEn").checked = Boolean(o.power_action_enabled);
    $("imgOptPowerAct").value = o.power_action || "shutdown";
    openModal("modalImageOptions");
  }

  async function openRestoreModal(presetPath = "") {
    $("rstImagePath").value = presetPath || "";
    $("rstPassword").value = "";
    $("rstPasswordWrap").classList.add("hidden");
    $("rstDestDir").value = (state.data && state.data.config.receive_dir) || "";
    $("rstManifestBox").innerHTML = `<span class="muted-inline">Pick an image and click <strong>Inspect</strong> to preview its contents.</span>`;
    openModal("modalRestore");
    if (presetPath) await inspectRestoreImage();
  }

  async function inspectRestoreImage() {
    const p = $("rstImagePath").value.trim();
    if (!p) return;
    try {
      const res = await api("/api/images/inspect", { path: p });
      const m = res.manifest;
      $("rstPasswordWrap").classList.toggle("hidden", !m.encrypted);
      const srcs = (m.sources || []).map((s) => esc(s.label)).join(", ");
      $("rstManifestBox").innerHTML = `
        <div><strong>${esc(m.name || p)}</strong> ${m.encrypted ? `<span class="tag warn">AES-256 Encrypted</span>` : `<span class="tag ok">Unencrypted</span>`} <span class="tag blue">${m.part_count || 1} part(s)</span></div>
        <div class="muted-inline">Sources: ${srcs || "—"} · ${m.total_files} file(s) · ${fmtSize(m.total_bytes)} uncompressed · Archive: ${fmtSize(m.archive_size)}</div>
        ${m.comments ? `<div class="muted-inline">Comment: ${esc(m.comments)}</div>` : ""}
      `;
    } catch (e) {
      $("rstManifestBox").innerHTML = `<div class="sp-err">${esc(e.message)}</div>`;
    }
  }

  function renderImagesTab() {
    const imgs = (state.data && state.data.images) || [];
    if ($("imagesTabCount")) $("imagesTabCount").textContent = String(imgs.length);
    const box = $("imagesListBox");
    if (!box) return;
    box.innerHTML = imgs.length ? imgs.map((im) => {
      const vBadge = im.verified === true ? `<span class="tag ok">Verified</span>` : im.verified === false ? `<span class="tag err">Verify Failed</span>` : `<span class="tag">Unverified</span>`;
      const srcs = (im.sources || []).map((s) => esc(s.label)).join(", ");
      return `<div class="img-card">
        <div style="min-width:0;flex:1;">
          <div><strong>${esc(im.name)}</strong> ${vBadge} ${im.encrypted ? `<span class="tag warn">Encrypted</span>` : ""} ${im.exists === false ? `<span class="tag err">Missing</span>` : ""}</div>
          <div class="img-card-meta"><code>${esc(im.path)}</code></div>
          <div class="img-card-meta">Sources: ${srcs || "—"} · ${im.total_files || 0} file(s) · ${fmtSize(im.total_bytes)} data · ${fmtSize(im.archive_size)} archive (${im.part_count || 1} part) · ${fmtTime(im.created_at)}</div>
        </div>
        <div class="inline-row">
          <button class="win-btn" data-im-open="${esc(im.dest_dir)}">Open Folder</button>
          <button class="win-btn" data-im-ver="${esc(im.image_id)}" data-im-path="${esc(im.path)}" data-im-enc="${im.encrypted ? "1" : "0"}">Verify</button>
          <button class="win-btn primary" data-im-rst="${esc(im.path)}">Restore…</button>
          <button class="win-btn danger" data-im-del="${esc(im.image_id)}">Remove</button>
        </div>
      </div>`;
    }).join("") : `<div class="simple-empty">No backup images registered yet. Click <strong>+ Create Image…</strong> or <strong>Scan Folder…</strong>.</div>`;

    box.querySelectorAll("button[data-im-open]").forEach((b) => b.addEventListener("click", () => api("/api/open", { path: b.dataset.imOpen })));
    box.querySelectorAll("button[data-im-rst]").forEach((b) => b.addEventListener("click", () => openRestoreModal(b.dataset.imRst)));
    box.querySelectorAll("button[data-im-ver]").forEach((b) => b.addEventListener("click", async () => {
      let pw = "";
      if (b.dataset.imEnc === "1") { pw = prompt("Enter image password to verify:") || ""; if (!pw) return; }
      try { await api("/api/images/verify", { image_id: b.dataset.imVer, path: b.dataset.imPath, password: pw }); setRightTab("tasks"); }
      catch (e) { toast("error", e.message); }
    }));
    box.querySelectorAll("button[data-im-del]").forEach((b) => b.addEventListener("click", async () => {
      const delOk = confirm("Remove this image from the Existing Images list?\n(Image files on disk are kept safely — use Open Folder to delete them manually.)");
      if (!delOk) return;
      await api("/api/images/delete", { image_id: b.dataset.imDel, delete_files: false });
    }));
  }

  function renderSchedulesTab() {
    const defs = (state.data && state.data.definitions) || [];
    const schs = (state.data && state.data.schedules) || [];
    const dBox = $("definitionsListBox");
    if (dBox) {
      dBox.innerHTML = defs.length ? defs.map((d) => `
        <div class="img-card">
          <div style="min-width:0;flex:1;">
            <div><strong>${esc(d.name)}</strong> <span class="tag blue">${esc((d.options && d.options.compression) || "medium")}</span></div>
            <div class="img-card-meta">Sources: ${(d.sources || []).map(esc).join(", ")} → <code>${esc(d.dest_dir)}</code></div>
          </div>
          <div class="inline-row">
            <button class="win-btn primary" data-def-run="${esc(d.id)}">Run Now</button>
            <button class="win-btn" data-def-script="${esc(d.id)}">Export Script</button>
            <button class="win-btn danger" data-def-del="${esc(d.id)}">Delete</button>
          </div>
        </div>`).join("") : `<div class="simple-empty">No saved backup definitions yet. Inside <strong>Create Image…</strong> click <strong>Save as Definition</strong>.</div>`;
      dBox.querySelectorAll("button[data-def-run]").forEach((b) => b.addEventListener("click", async () => {
        try { await api("/api/definitions/run", { id: b.dataset.defRun }); setRightTab("tasks"); toast("info", "Backup definition started"); }
        catch (e) { toast("error", e.message); }
      }));
      dBox.querySelectorAll("button[data-def-script]").forEach((b) => b.addEventListener("click", async () => {
        try {
          state.scriptDefId = b.dataset.defScript;
          const res = await api("/api/scripts/export", { definition_id: state.scriptDefId });
          $("scriptPreview").value = res.script || "";
          openModal("modalScript");
        } catch (e) { toast("error", e.message); }
      }));
      dBox.querySelectorAll("button[data-def-del]").forEach((b) => b.addEventListener("click", async () => {
        await api("/api/definitions/delete", { id: b.dataset.defDel });
      }));
    }

    const tbody = $("schedulesTbody");
    if (!tbody) return;
    const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    tbody.innerHTML = schs.length ? schs.map((s) => `
      <tr>
        <td><strong>${esc(s.definition_name)}</strong></td>
        <td>${esc(s.frequency)}</td>
        <td>${s.frequency === "hourly" ? `Every ${s.every_hours}h` : `${s.frequency === "weekly" ? days[s.weekday] + " " : ""}${esc(s.time_hhmm)}`}</td>
        <td>${s.last_run_at ? fmtTime(s.last_run_at) : "Never"}</td>
        <td><input type="checkbox" data-sch-tog="${esc(s.id)}" ${s.enabled ? "checked" : ""} /></td>
        <td class="inline-row">
          <button class="win-btn" data-sch-win="${esc(s.id)}" title="Register Windows Task Scheduler job so backup runs even when CopyFi is closed">Win Task</button>
          <button class="win-btn danger" data-sch-del="${esc(s.id)}">Delete</button>
        </td>
      </tr>`).join("") : `<tr><td colspan="6" class="muted-inline" style="text-align:center;padding:12px;">No scheduled backups yet. Save a backup definition, then click <strong>+ Add Schedule…</strong>.</td></tr>`;
    tbody.querySelectorAll("input[data-sch-tog]").forEach((c) => c.addEventListener("change", () => api("/api/schedules/toggle", { id: c.dataset.schTog, enabled: c.checked })));
    tbody.querySelectorAll("button[data-sch-win]").forEach((b) => b.addEventListener("click", async () => {
      try {
        const r = await api("/api/schedules/task_scheduler", { schedule_id: b.dataset.schWin, enabled: true });
        toast(r.ok ? "success" : "error", r.message || r.error);
      } catch (e) { toast("error", e.message); }
    }));
    tbody.querySelectorAll("button[data-sch-del]").forEach((b) => b.addEventListener("click", () => api("/api/schedules/delete", { id: b.dataset.schDel })));
  }

  function openScheduleModal() {
    const defs = (state.data && state.data.definitions) || [];
    if (!defs.length) {
      toast("info", "Create and save a Backup Definition first inside Create Image…");
      openImageModal();
      return;
    }
    $("schDefSelect").innerHTML = defs.map((d) => `<option value="${esc(d.id)}">${esc(d.name)}</option>`).join("");
    $("schFreq").value = "daily";
    $("schTimeWrap").classList.remove("hidden");
    $("schDayWrap").classList.add("hidden");
    $("schHoursWrap").classList.add("hidden");
    openModal("modalSchedule");
  }

  function renderCloneSelectors() {
    const disks = (state.data && state.data.disks) || [];
    const srcSel = $("cloneSrcSelect");
    const dstSel = $("cloneDstSelect");
    srcSel.innerHTML = disks.map((d) => `<option value="${d.disk_number}">Disk ${d.display_number} — ${esc(d.name)} (${fmtSize(d.size)} · ${esc(d.partition_style)})</option>`).join("");
    srcSel.value = String(state.clone.srcDisk);

    const dstDisks = disks.filter((d) => Number(d.disk_number) !== state.clone.srcDisk);
    dstSel.innerHTML = dstDisks.map((d) => {
      const osTag = isOsDiskObj(d) ? " [OS/Boot — Protected]" : "";
      const pCount = (d.partitions || []).length;
      const pTag = pCount ? ` · ${pCount} partition(s)` : " · Unallocated";
      return `<option value="${d.disk_number}">Disk ${d.display_number} — ${esc(d.name)} (${fmtSize(d.size)}${pTag})${osTag}</option>`;
    }).join("");
    if (dstDisks.some((d) => Number(d.disk_number) === state.clone.dstDisk)) {
      dstSel.value = String(state.clone.dstDisk);
    } else if (dstDisks.length) {
      state.clone.dstDisk = Number(dstDisks[0].disk_number);
      dstSel.value = String(state.clone.dstDisk);
    }
  }

  function updateCloneModeButtons(plan) {
    ["proportional", "exact", "manual"].forEach((m) => {
      const id = m === "proportional" ? "btnModeProp" : m === "exact" ? "btnModeExact" : "btnModeManual";
      const btn = $(id);
      if (!btn) return;
      btn.classList.toggle("active", state.clone.mode === m);
    });
    const exactBtn = $("btnModeExact");
    if (exactBtn && plan) {
      const fits = plan.total_exact_bytes <= plan.usable_dest_bytes;
      exactBtn.disabled = !fits && state.clone.mode !== "exact";
      exactBtn.title = fits ? "Preserve exact source partition sizes" : "Destination disk is smaller than exact source layout";
    }
  }

  async function refreshClonePlan() {
    const src = getDiskByNum(state.clone.srcDisk);
    const dst = getDiskByNum(state.clone.dstDisk);
    renderCloneSrcStrip(src);
    if (!src || !dst) return;
    $("cloneSrcTitle").innerHTML = `<strong>Source: Disk ${src.display_number}</strong> — ${esc(src.name)} &lt;${fmtSize(src.size)} · ${esc(src.partition_style)}&gt;`;
    $("cloneDstTitle").innerHTML = `<strong>Destination: Disk ${dst.display_number}</strong> — ${esc(dst.name)} &lt;${fmtSize(dst.size)} · ${esc(dst.partition_style)}&gt;`;

    const existingParts = dst.partitions || [];
    const warnBar = $("cloneExistingWarn");
    if (existingParts.length > 0 && !isOsDiskObj(dst)) {
      warnBar.classList.remove("hidden");
      $("cloneExistingWarnText").textContent = `Disk ${dst.display_number} (${dst.name}) has ${existingParts.length} existing partition(s). Unallocate/delete them before cloning, or confirm erasure when starting clone.`;
    } else {
      warnBar.classList.add("hidden");
    }

    try {
      const res = await api("/api/clone/plan", {
        source_disk_number: state.clone.srcDisk,
        dest_disk_number: state.clone.dstDisk,
        selected_part_ids: state.clone.selectedPartIds,
        mode: state.clone.mode,
        manual_sizes: state.clone.mode === "manual" ? state.clone.manualSizes : null,
      });
      state.clone.plan = res.plan;
      // Seed manualSizes from latest computed layout so switching to manual keeps current sizes
      if (state.clone.mode !== "manual" && res.plan && res.plan.partitions) {
        const ms = {};
        for (const p of res.plan.partitions) ms[p.id] = p.target_size;
        state.clone.manualSizes = ms;
      }
      renderCloneDestAndTable(res.plan);
    } catch (e) {
      $("cloneErrors").textContent = e.message;
      $("cloneErrors").classList.remove("hidden");
      $("btnCloneStart").disabled = true;
    }
  }

  function renderCloneSrcStrip(src) {
    const strip = $("cloneSrcStrip");
    if (!src) { strip.innerHTML = ""; return; }
    const parts = src.partitions || [];
    if (!parts.length) {
      strip.innerHTML = `<div class="clone-empty-drop">No partitions on source disk.</div>`;
      return;
    }
    strip.innerHTML = parts.map((p) => {
      const ratio = src.size > 0 ? Math.max(10, (p.partition_size / src.size) * 100) : 100;
      const inDst = state.clone.selectedPartIds.includes(p.id);
      const isFixed = ["EFI System", "Reserved", "Recovery"].includes(p.type);
      return `<div class="clone-part ${isFixed ? "fixed" : ""}" style="flex-grow:${ratio.toFixed(1)}" draggable="true" data-src-pid="${esc(p.id)}" title="Drag onto Destination strip below to clone this partition">
        <div class="clone-part-top"><span>${p.partition_number} - ${esc(p.display_label)}</span>${inDst ? `<span class="tag ok">Added</span>` : ""}</div>
        <div class="muted-inline">${esc(p.type)} · ${esc(p.file_system)}</div>
        <div class="clone-part-bar">${p.has_usage ? `<div class="clone-part-fill" style="width:${Math.min(100, p.used_pct || 0)}%"></div>` : ""}</div>
        <div><strong>${fmtSize(p.partition_size)}</strong>${p.has_usage ? ` <span class="muted-inline">(${fmtSize(p.used)} used)</span>` : ""}</div>
      </div>`;
    }).join("");

    strip.querySelectorAll(".clone-part[data-src-pid]").forEach((el) => {
      el.addEventListener("dragstart", (e) => {
        state.clone.dragPayload = { kind: "src-part", pid: el.dataset.srcPid };
        e.dataTransfer.setData("text/plain", el.dataset.srcPid);
        e.dataTransfer.effectAllowed = "copy";
      });
    });
  }

  function renderCloneDestAndTable(plan) {
    updateCloneModeButtons(plan);
    const strip = $("cloneDstStrip");
    const tbody = $("clonePlanTbody");
    const usable = Math.max(1, plan.usable_dest_bytes || 1);
    const parts = plan.partitions || [];

    if (!parts.length) {
      strip.innerHTML = `<div class="clone-empty-drop">Drag partitions or <strong>Drag Entire Disk</strong> here, or click <strong>Copy All Partitions ↓</strong></div>`;
      tbody.innerHTML = `<tr><td colspan="6" class="muted-inline" style="text-align:center;padding:10px;">No partitions queued on destination disk.</td></tr>`;
    } else {
      const blocks = parts.map((p, idx) => {
        const flex = Math.max(10, (p.target_size / usable) * 100);
        const usedPct = p.target_size > 0 && p.has_usage ? Math.min(100, (p.used_bytes / p.target_size) * 100) : 0;
        const canResize = !p.is_fixed;
        return `<div class="clone-part ${p.is_fixed ? "fixed" : ""}" style="flex-grow:${flex.toFixed(1)}" draggable="true" data-dst-pid="${esc(p.id)}" data-dst-idx="${idx}">
          <div class="clone-part-top">
            <span>${esc(p.display_label)}</span>
            <button type="button" class="clone-part-x" data-rm-pid="${esc(p.id)}" title="Remove from clone layout">×</button>
          </div>
          <div class="muted-inline">${esc(p.type)} · ${esc(p.file_system)}</div>
          <div class="clone-part-bar">${p.has_usage ? `<div class="clone-part-fill" style="width:${usedPct.toFixed(1)}%"></div>` : ""}</div>
          <div><strong>${fmtSize(p.target_size)}</strong> <span class="muted-inline">(${p.pct_of_disk}%)</span></div>
          ${canResize ? `<div class="clone-resize-handle" data-resize-pid="${esc(p.id)}" title="Drag to resize partition"></div>` : ""}
        </div>`;
      });
      if (plan.unallocated_bytes > 0) {
        const uFlex = Math.max(8, (plan.unallocated_bytes / usable) * 100);
        const uPct = ((plan.unallocated_bytes / usable) * 100).toFixed(1);
        blocks.push(`<div class="clone-part unalloc" style="flex-grow:${uFlex.toFixed(1)}"><strong>Unallocated</strong><span>${fmtSize(plan.unallocated_bytes)} (${uPct}%)</span></div>`);
      }
      strip.innerHTML = blocks.join("");

      strip.querySelectorAll("button[data-rm-pid]").forEach((b) => b.addEventListener("click", (e) => {
        e.stopPropagation();
        state.clone.selectedPartIds = state.clone.selectedPartIds.filter((x) => x !== b.dataset.rmPid);
        delete state.clone.manualSizes[b.dataset.rmPid];
        refreshClonePlan();
      }));

      // Drag-reorder destination partitions
      strip.querySelectorAll(".clone-part[data-dst-pid]").forEach((el) => {
        el.addEventListener("dragstart", (e) => {
          if (e.target.classList.contains("clone-resize-handle")) { e.preventDefault(); return; }
          state.clone.dragPayload = { kind: "dst-part", pid: el.dataset.dstPid, fromIdx: Number(el.dataset.dstIdx) };
          e.dataTransfer.setData("text/plain", el.dataset.dstPid);
          e.dataTransfer.effectAllowed = "move";
        });
        el.addEventListener("dragover", (e) => { e.preventDefault(); el.classList.add("drag-target"); });
        el.addEventListener("dragleave", () => el.classList.remove("drag-target"));
        el.addEventListener("drop", (e) => {
          e.preventDefault();
          e.stopPropagation();
          el.classList.remove("drag-target");
          strip.classList.remove("drag-over");
          handleCloneDrop(Number(el.dataset.dstIdx));
        });
      });

      // Right-edge drag resize handles
      strip.querySelectorAll(".clone-resize-handle[data-resize-pid]").forEach((handle) => {
        handle.addEventListener("mousedown", (e) => {
          e.preventDefault();
          e.stopPropagation();
          const pid = handle.dataset.resizePid;
          const partObj = parts.find((x) => x.id === pid);
          if (!partObj) return;
          const startX = e.clientX;
          const startSize = partObj.target_size;
          const stripWidth = Math.max(200, strip.getBoundingClientRect().width);
          const bytesPerPx = usable / stripWidth;
          state.clone.mode = "manual";

          const onMove = (me) => {
            const dx = me.clientX - startX;
            const otherTotal = parts.reduce((acc, p) => acc + (p.id === pid ? 0 : (state.clone.manualSizes[p.id] ?? p.target_size)), 0);
            const maxSize = Math.max(partObj.min_size, usable - otherTotal);
            const next = Math.max(partObj.min_size, Math.min(maxSize, Math.round((startSize + dx * bytesPerPx) / MIB) * MIB));
            state.clone.manualSizes[pid] = next;
            const box = strip.querySelector(`.clone-part[data-dst-pid="${CSS.escape(pid)}"]`);
            if (box) {
              const pct = ((next / usable) * 100).toFixed(1);
              box.querySelector("strong").textContent = fmtSize(next);
              const span = box.querySelector("strong + span");
              if (span) span.textContent = `(${pct}%)`;
            }
          };
          const onUp = () => {
            window.removeEventListener("mousemove", onMove);
            window.removeEventListener("mouseup", onUp);
            refreshClonePlan();
          };
          window.addEventListener("mousemove", onMove);
          window.addEventListener("mouseup", onUp);
        });
      });

      // Sizing Table
      tbody.innerHTML = parts.map((p) => {
        const tgtGb = (p.target_size / GIB).toFixed(2);
        const minGb = (p.min_size / GIB).toFixed(2);
        const maxGb = Math.max(Number(minGb), (usable - parts.reduce((acc, q) => acc + (q.id === p.id ? 0 : q.min_size), 0)) / GIB).toFixed(2);
        return `<tr>
          <td><strong>${esc(p.display_label)}</strong><div class="muted-inline">${esc(p.type)} · ${esc(p.file_system)}</div></td>
          <td>${fmtSize(p.original_size)}</td>
          <td>${p.has_usage ? fmtSize(p.used_bytes) : fmtSize(p.min_size)}</td>
          <td>
            ${p.is_fixed
              ? `<span class="tag">Locked (Exact ${fmtSize(p.target_size)})</span>`
              : `<div class="clone-size-cell">
                   <input type="range" min="${minGb}" max="${maxGb}" step="0.1" value="${tgtGb}" data-sz-range="${esc(p.id)}" />
                   <input type="number" class="win-input" min="${minGb}" max="${maxGb}" step="0.1" value="${tgtGb}" data-sz-num="${esc(p.id)}" />
                 </div>`}
          </td>
          <td>${p.pct_of_disk}%</td>
          <td><button type="button" class="win-btn danger" data-tbl-rm="${esc(p.id)}">×</button></td>
        </tr>`;
      }).join("");

      tbody.querySelectorAll("button[data-tbl-rm]").forEach((b) => b.addEventListener("click", () => {
        state.clone.selectedPartIds = state.clone.selectedPartIds.filter((x) => x !== b.dataset.tblRm);
        delete state.clone.manualSizes[b.dataset.tblRm];
        refreshClonePlan();
      }));
      tbody.querySelectorAll("input[data-sz-range]").forEach((rng) => {
        rng.addEventListener("change", () => {
          const pid = rng.dataset.szRange;
          state.clone.mode = "manual";
          state.clone.manualSizes[pid] = Math.round(Number(rng.value) * GIB);
          refreshClonePlan();
        });
      });
      tbody.querySelectorAll("input[data-sz-num]").forEach((num) => {
        num.addEventListener("change", () => {
          const pid = num.dataset.szNum;
          const val = Number(num.value);
          if (!Number.isFinite(val) || val <= 0) return;
          state.clone.mode = "manual";
          state.clone.manualSizes[pid] = Math.round(val * GIB);
          refreshClonePlan();
        });
      });
    }

    $("cloneSummary").innerHTML = [
      `<span><strong>Style:</strong> ${esc(plan.partition_style)}</span>`,
      `<span><strong>Min Required:</strong> ${fmtSize(plan.total_min_bytes)}</span>`,
      `<span><strong>Planned:</strong> ${fmtSize(plan.planned_total_bytes)}</span>`,
      `<span><strong>Dest Usable:</strong> ${fmtSize(plan.usable_dest_bytes)}</span>`,
      `<span><strong>Unallocated:</strong> ${fmtSize(plan.unallocated_bytes)}</span>`,
    ].join("");

    const errs = plan.errors || [];
    const errBox = $("cloneErrors");
    if (errs.length) {
      errBox.innerHTML = errs.map((x) => `<div>✗ ${esc(x)}</div>`).join("");
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
      errBox.innerHTML = "";
    }
    $("btnCloneStart").disabled = !plan.ok;
  }

  function handleCloneDrop(insertAtIdx = -1) {
    const payload = state.clone.dragPayload;
    state.clone.dragPayload = null;
    if (!payload) return;
    const src = getDiskByNum(state.clone.srcDisk);
    if (!src) return;

    if (payload.kind === "src-disk") {
      state.clone.selectedPartIds = (src.partitions || []).map((p) => p.id);
      state.clone.manualSizes = {};
    } else if (payload.kind === "src-part") {
      const pid = payload.pid;
      const cur = state.clone.selectedPartIds.filter((x) => x !== pid);
      if (insertAtIdx >= 0 && insertAtIdx <= cur.length) cur.splice(insertAtIdx, 0, pid);
      else cur.push(pid);
      state.clone.selectedPartIds = cur;
    } else if (payload.kind === "dst-part") {
      const from = payload.fromIdx;
      const cur = [...state.clone.selectedPartIds];
      if (from >= 0 && from < cur.length) {
        const [moved] = cur.splice(from, 1);
        const to = insertAtIdx >= 0 ? Math.min(cur.length, insertAtIdx) : cur.length;
        cur.splice(to, 0, moved);
        state.clone.selectedPartIds = cur;
      }
    }
    refreshClonePlan();
  }

  function openCloneConfirmPopup(action) {
    const dst = getDiskByNum(state.clone.dstDisk);
    const src = getDiskByNum(state.clone.srcDisk);
    if (!dst) return;
    state.clone.confirmAction = action;
    const actionLabel = action === "unallocate"
      ? `unallocate and delete ALL partitions on`
      : `clone Disk ${src ? src.display_number : "?"} onto`;
    $("cloneConfirmDesc").innerHTML = `You are about to ${actionLabel}:<br><strong>Disk ${dst.display_number} — ${esc(dst.name)}</strong> (${fmtSize(dst.size)} · ${esc(dst.bus_type)} · ${esc(dst.partition_style)})`;
    const parts = dst.partitions || [];
    $("cloneConfirmParts").innerHTML = parts.length
      ? `<strong>Existing partitions that will be permanently erased:</strong>` + parts.map((p) => `<div>• Partition ${p.partition_number}: ${esc(p.display_label)} — ${esc(p.type)} / ${esc(p.file_system)} (${fmtSize(p.partition_size)})</div>`).join("")
      : `<em>Destination disk is currently unallocated (no existing partitions). Still, the disk will be initialized and overwritten.</em>`;
    $("btnCloneConfirmYes").textContent = action === "unallocate" ? "Yes, Erase All Partitions" : "Yes, Erase Disk & Clone";
    openModal("modalCloneConfirm");
  }

  // Right-click Context Menu
  function showDiskContextMenu(x, y) {
    const m = $("diskCtxMenu");
    m.classList.remove("hidden");
    const vw = window.innerWidth, vh = window.innerHeight;
    m.style.left = `${Math.min(x, vw - 290)}px`;
    m.style.top = `${Math.min(y, vh - 240)}px`;
  }
  function hideDiskContextMenu() { $("diskCtxMenu").classList.add("hidden"); }

  async function runLocalCopy(paths) {
    if (!paths || !paths.length) { toast("info", "Select a drive, folder, or file first."); return; }
    try {
      const r = await api("/api/copy/local", { paths });
      if (r.cancelled) return;
      toast("info", `Copying ${r.file_count} item(s) to ${r.dest_dir} (Merge / No Duplicates)`);
      setRightTab("tasks");
    } catch (e) { toast("error", e.message); }
  }

  // Multi-Folder & Drive Picker Modal
  async function openMultiFolderPicker(startPath = "") {
    state.mf.selected = new Map();
    await mfNavigate(startPath);
    openModal("modalMultiFolder");
  }
  function syncMfSelectAll() {
    const master = $("mfChkSelectAll");
    if (!master) return;
    const boxes = Array.from($("mfEntriesList").querySelectorAll("input.mf-chk"));
    if (!boxes.length) {
      master.checked = false;
      master.indeterminate = false;
      master.disabled = true;
      return;
    }
    master.disabled = false;
    const checkedCount = boxes.filter((c) => c.checked).length;
    master.checked = checkedCount === boxes.length;
    master.indeterminate = checkedCount > 0 && checkedCount < boxes.length;
  }
  async function mfNavigate(path) {
    try {
      const res = await api("/api/fs/list", { path });
      state.mf.path = res.path || "";
      state.mf.parent = res.parent || "";
      $("mfPathInput").value = state.mf.path || "This PC";
      $("mfEntriesList").innerHTML = (res.entries || []).map((e) => {
        const chk = state.mf.selected.has(e.path);
        const kind = e.is_drive ? "Drive" : e.is_dir ? "Folder" : "File";
        return `<div class="mf-row">
          <div class="mf-left">
            <input type="checkbox" class="mf-chk" data-mf-path="${esc(e.path)}" data-mf-kind="${kind}" ${chk ? "checked" : ""} />
            <span>${e.is_drive ? "💾" : e.is_dir ? "📁" : "📄"}</span>
            <button class="mf-name" data-mf-open="${esc(e.path)}" data-mf-dir="${e.is_dir ? "1" : "0"}">${esc(e.name)}</button>
          </div>
          <span class="muted-inline">${e.is_dir ? (e.is_drive ? `${fmtSize(e.free)} free` : "Folder") : fmtSize(e.size)}</span>
        </div>`;
      }).join("") || `<div class="simple-empty">Empty folder</div>`;
      $("mfEntriesList").querySelectorAll("input.mf-chk").forEach((c) => c.addEventListener("change", () => {
        if (c.checked) state.mf.selected.set(c.dataset.mfPath, c.dataset.mfKind);
        else state.mf.selected.delete(c.dataset.mfPath);
        syncMfSelectAll();
      }));
      $("mfEntriesList").querySelectorAll("button[data-mf-open]").forEach((b) => b.addEventListener("click", () => {
        if (b.dataset.mfDir === "1") mfNavigate(b.dataset.mfOpen);
      }));
      syncMfSelectAll();
    } catch (e) { toast("error", e.message); }
  }

  function renderExplorerTab() {
    const shares = state.data.shares || [];
    $("activeSharesBox").innerHTML = shares.length ? `<table class="classic-table"><thead><tr><th>Active Share</th><th>Access Control</th><th>Action</th></tr></thead><tbody>` + shares.map((s) => {
      const acc = s.access || (s.allow_upload ? "read_write" : "read");
      return `
      <tr>
        <td><strong>${esc(s.name)}</strong><div class="muted-inline"><code>${esc(s.path)}</code></div></td>
        <td>
          ${s.kind === "file"
            ? `<span class="tag">Read-Only</span>`
            : `<select class="win-input" data-sh-acc="${esc(s.id)}">
                 <option value="read" ${acc === "read" ? "selected" : ""}>Read-Only</option>
                 <option value="read_write" ${acc === "read_write" ? "selected" : ""}>Read + Write</option>
                 <option value="full" ${acc === "full" ? "selected" : ""}>Full Access (Delete)</option>
               </select>`}
        </td>
        <td><button class="win-btn danger" data-sh-del="${esc(s.id)}">Remove</button></td>
      </tr>`;
    }).join("") + `</tbody></table>` : `<div class="muted-inline">No WebDAV shares active yet. Shares remain private until you explicitly add them.</div>`;
    $("activeSharesBox").querySelectorAll("select[data-sh-acc]").forEach((sel) => sel.addEventListener("change", () => {
      api("/api/shares/update", { id: sel.dataset.shAcc, access: sel.value });
      toast("success", `Access set to ${sel.options[sel.selectedIndex].text}`);
    }));
    $("activeSharesBox").querySelectorAll("button[data-sh-del]").forEach((b) => b.addEventListener("click", () => api("/api/shares/remove", { id: b.dataset.shDel })));

    const clips = state.data.clipboard || [];
    $("clipBox").innerHTML = clips.length ? clips.map((c) => `<div style="border-bottom:1px solid #E5E5E5;padding:5px 0;"><div style="display:flex;justify-content:space-between;font-size:11px;color:#555;"><span>${esc(c.sender_name)} · ${fmtTime(c.timestamp)}</span><button class="win-btn" data-cp="${esc(c.id)}">Copy</button></div><div style="white-space:pre-wrap;">${esc(c.text)}</div></div>`).join("") : `<div class="muted-inline">No text received yet.</div>`;
    $("clipBox").querySelectorAll("button[data-cp]").forEach((b) => {
      const it = clips.find((x) => x.id === b.dataset.cp);
      b.addEventListener("click", () => it && copyText(it.text));
    });
  }

  function renderTasks() {
    const active = Array.from(state.activeTransfers.values());
    const resumable = Array.from(state.resumableTransfers.values());
    const history = (state.data && state.data.transfers.history) || [];
    $("activeCount").textContent = String(active.length);
    $("resumableCount").textContent = String(resumable.length);
    $("historyCount").textContent = String(history.length);
    $("btnResumeAll").classList.toggle("hidden", !resumable.some((r) => r.kind !== "receive"));
    const badge = active.length + resumable.length;
    $("tasksTabBadge").textContent = String(badge);
    $("tasksTabBadge").classList.toggle("hidden", badge === 0);

    $("activeTransfersList").innerHTML = active.length ? active.map((t) => {
      const pct = t.total_bytes > 0 ? Math.min(100, Math.round((t.bytes_done / t.total_bytes) * 100)) : 0;
      const isWebPush = t.transport === "web" && t.direction === "outgoing";
      return `<div class="t-card active">
        <div class="t-top">
          <span><strong>${t.direction === "incoming" ? "Receiving from" : "Sending to"} ${esc(t.peer_name || t.peer_host)}</strong> <span class="tag blue">${pct}%</span> ${t.encrypted ? `<span class="tag ok">AES-256-GCM</span>` : ""} ${isWebPush ? `<span class="tag ok">Web Drop</span>` : ""}</span>
          <div class="inline-row">${isWebPush ? "" : `<button class="win-btn" data-pause="${esc(t.transfer_id)}">Pause</button>`}<button class="win-btn danger" data-cancel="${esc(t.transfer_id)}">Cancel</button></div>
        </div>
        <div class="t-sub">${esc(t.current_file || t.status)}</div>
        <div class="pbar"><div class="pfill" style="width:${pct}%"></div></div>
        <div class="t-stats"><span>${fmtSize(t.bytes_done)} / ${fmtSize(t.total_bytes)} (${t.files_done || 0}/${t.file_count || 1})</span><span>${isWebPush && t.status === "waiting" ? "Waiting for phone…" : `${fmtSpeed(t.speed)} · ETA ${fmtEta(t.eta)}`}</span></div>
      </div>`;
    }).join("") : `<div class="simple-empty">No active transfers.</div>`;

    $("resumableList").innerHTML = resumable.length ? resumable.map((t) => {
      const pct = t.total_bytes > 0 ? Math.min(100, Math.round((t.bytes_done / t.total_bytes) * 100)) : 0;
      return `<div class="t-card paused">
        <div class="t-top">
          <span><strong>${t.direction === "incoming" ? "Receive from" : "Send to"} ${esc(t.peer_name || t.peer_host)}</strong> <span class="tag warn">${esc(t.status)}</span> <span class="tag blue">${pct}% saved</span></span>
          <div class="inline-row">${t.kind !== "receive" ? `<button class="win-btn primary" data-resume="${esc(t.transfer_id)}">Resume</button>` : `<span class="muted-inline">Sender resumes</span>`}<button class="win-btn danger" data-cancel="${esc(t.transfer_id)}">Delete</button></div>
        </div>
        <div class="t-sub">${esc(t.error || "Saved checkpoint ready to resume")}</div>
        <div class="pbar"><div class="pfill" style="width:${pct}%"></div></div>
        <div class="t-stats"><span>${fmtSize(t.bytes_done)} / ${fmtSize(t.total_bytes)}</span><span>Checkpoint persisted on disk</span></div>
      </div>`;
    }).join("") : `<div class="simple-empty">No paused or interrupted transfers.</div>`;

    $("historyList").innerHTML = history.length ? history.map((h) => {
      const dest = (h.saved_paths && h.saved_paths[0]) || h.dest_dir || "";
      return `<div class="t-card">
        <div class="t-top">
          <span><strong>${h.direction === "incoming" ? "↙ Received from" : "↗ Sent to"} ${esc(h.peer_name || "Peer")}</strong> <span class="tag ${h.status === "completed" ? "ok" : h.status === "cancelled" ? "warn" : "err"}">${esc(h.status)}</span></span>
          <div class="inline-row">${dest && h.status === "completed" ? `<button class="win-btn" data-open-dest="${esc(dest)}">Open in Explorer</button>` : ""}<span class="muted-inline">${fmtTime(h.finished_at)}</span></div>
        </div>
        <div class="t-sub">${h.file_count || 1} item(s) · ${fmtSize(h.bytes_done || h.total_bytes)} ${h.speed ? `· avg ${fmtSpeed(h.speed)}` : ""} ${h.error ? `· ${esc(h.error)}` : ""}</div>
      </div>`;
    }).join("") : `<div class="simple-empty">No completed transfers yet.</div>`;

    document.querySelectorAll("button[data-pause]").forEach((b) => b.addEventListener("click", () => api("/api/transfer/pause", { transfer_id: b.dataset.pause })));
    document.querySelectorAll("button[data-resume]").forEach((b) => b.addEventListener("click", async () => { try { await api("/api/transfer/resume", { transfer_id: b.dataset.resume }); } catch (e) { toast("error", e.message); } }));
    document.querySelectorAll("button[data-cancel]").forEach((b) => b.addEventListener("click", () => api("/api/transfer/cancel", { transfer_id: b.dataset.cancel, delete_parts: true })));
    document.querySelectorAll("button[data-open-dest]").forEach((b) => b.addEventListener("click", () => api("/api/open", { path: b.dataset.openDest })));
  }

  function renderLogs() {
    const lv = $("logLevelFilter") ? $("logLevelFilter").value : "all";
    const q = $("logSearchInput") ? $("logSearchInput").value.trim().toLowerCase() : "";
    const filtered = state.logs.filter((l) => {
      if (lv !== "all" && l.level !== lv) return false;
      if (q && !String(l.message || "").toLowerCase().includes(q)) return false;
      return true;
    });
    $("logsList").innerHTML = filtered.map((l) => `<div class="log-row ${esc(l.level)}">[${fmtTime(l.ts)}] ${esc(l.message)}</div>`).join("") || `<div class="muted-inline">No matching events logged.</div>`;
  }

  // Strict 4-Step Workflow Commands
  function renderPairModalList() {
    if (!state.data) return;
    const lanDevices = state.data.lan_devices || [];
    const net = state.data.network || {};
    const statusEl = $("pairScanStatus");
    if (statusEl) {
      const sub = net.last_scan_subnet ? ` on ${net.last_scan_subnet}` : "";
      statusEl.textContent = net.scanning
        ? `Scanning Wi-Fi / LAN${sub}… ${lanDevices.length} device(s) found so far`
        : `${lanDevices.length} device(s) found on same Wi-Fi / LAN${sub}`;
    }
    $("pairDeviceList").innerHTML = lanDevices.length ? lanDevices.map((d) => {
      let badge = `<span class="tag">On Wi-Fi</span>`;
      let act = `<button class="win-btn" data-pair-probe="${esc(d.ip)}">Check CopyFi</button> <button class="win-btn" data-pair-qr="1">Phone QR</button>`;
      if (d.is_copyfi) {
        badge = d.paired ? `<span class="tag ok">Paired (${esc(d.sas_code)})</span>` : `<span class="tag blue">CopyFi Ready</span>`;
        act = d.paired
          ? `<button class="win-btn primary" data-pair-use="${esc(d.session_id)}">Select</button> <button class="win-btn danger" data-pair-disc-sess="${esc(d.session_id)}">Disconnect</button>`
          : `<button class="win-btn primary" data-do-pair="${esc(d.device_id)}">Pair &amp; Connect</button>`;
      } else if (d.is_webdrop) {
        badge = d.active_transfer ? `<span class="tag blue">Transferring…</span>` : `<span class="tag ok">Connected (Web Drop)</span>`;
        act = `<button class="win-btn primary" data-pair-send-web="${esc(d.ip)}" data-pair-send-cid="${esc(d.client_id || "")}" data-pair-send-name="${esc(d.name || d.ip)}">Share</button> <button class="win-btn" data-pair-tasks="1">Tasks</button> <button class="win-btn danger" data-pair-disc-web="${esc(d.ip)}">Disconnect</button>`;
      } else if (d.is_router) {
        badge = `<span class="tag warn">Router / Gateway</span>`;
        act = `<span class="muted-inline">Gateway</span>`;
      }
      return `
        <div class="pair-row">
          <div style="min-width:0;flex:1;">
            <div><strong>${esc(d.name)}</strong> ${badge}</div>
            <div class="pair-meta">${esc(d.ip)}${d.is_copyfi ? `:${esc(d.share_port)}` : ""}${d.mac ? ` · ${esc(d.mac)}` : ""}${d.device_hint ? ` · ${esc(d.device_hint)}` : ""}</div>
          </div>
          <div class="inline-row">${act}</div>
        </div>`;
    }).join("") : `<div class="muted-inline" style="padding:10px;text-align:center;">${net.scanning ? "Scanning Wi-Fi network for all devices…" : "No devices found yet. Enter IP above or click <strong>Scan Wi-Fi</strong>."}</div>`;

    $("pairDeviceList").querySelectorAll("button[data-do-pair]").forEach((b) => b.addEventListener("click", () => startHandshakeWithPeer(b.dataset.doPair)));
    $("pairDeviceList").querySelectorAll("button[data-pair-use]").forEach((b) => b.addEventListener("click", async () => {
      await api("/api/session/select", { session_id: b.dataset.pairUse });
      closeModals();
      await loadState();
    }));
    $("pairDeviceList").querySelectorAll("button[data-pair-disc-sess]").forEach((b) => b.addEventListener("click", async () => {
      try {
        await api("/api/sessions/unpair", { session_id: b.dataset.pairDiscSess });
        toast("info", "Device disconnected");
        await loadState();
        renderPairModalList();
      } catch (e) { toast("error", e.message); }
    }));
    $("pairDeviceList").querySelectorAll("button[data-pair-disc-web]").forEach((b) => b.addEventListener("click", async () => {
      try {
        await api("/api/webclient/disconnect", { ip: b.dataset.pairDiscWeb });
        await loadState();
        renderPairModalList();
      } catch (e) { toast("error", e.message); }
    }));
    $("pairDeviceList").querySelectorAll("button[data-pair-tasks]").forEach((b) => b.addEventListener("click", () => {
      closeModals();
      setRightTab("tasks");
    }));
    $("pairDeviceList").querySelectorAll("button[data-pair-send-web]").forEach((b) => b.addEventListener("click", () => {
      closeModals();
      shareDirectlyToWebClient(b.dataset.pairSendWeb, b.dataset.pairSendCid || "", b.dataset.pairSendName || b.dataset.pairSendWeb);
    }));
    $("pairDeviceList").querySelectorAll("button[data-pair-qr]").forEach((b) => b.addEventListener("click", () => {
      closeModals();
      focusLocalQr();
    }));
    $("pairDeviceList").querySelectorAll("button[data-pair-probe]").forEach((b) => b.addEventListener("click", async () => {
      const ip = b.dataset.pairProbe;
      try {
        const r = await api("/api/peer/connect", { host: ip });
        toast("success", `Found CopyFi on ${r.peer.device_name}`);
        await loadState();
        startHandshakeWithPeer(r.peer.device_id);
      } catch {
        toast("info", `CopyFi isn't running on ${ip}. For Android/iOS phones, tap Phone QR to connect via browser.`);
      }
    }));
  }

  function openPairModal() {
    renderPairModalList();
    openModal("modalPairSelect");
    // Auto-trigger fresh Wi-Fi scan when Pair & Connect opens so all devices show up
    if (state.data && !(state.data.network && state.data.network.scanning)) {
      api("/api/scan/lan", {}).catch(() => {});
    }
  }

  async function startHandshakeWithPeer(peerId) {
    const peer = (state.data.peers || []).find((p) => p.device_id === peerId);
    if (!peer) return;
    $("hsOutDesc").textContent = `Sending secure pairing request to ${peer.device_name} (${peer.host})…`;
    $("hsOutCode").textContent = "···-···";
    openModal("modalHsOut");
    try { await api("/api/handshake/start", { peer_id: peerId, requested_roles: ["receive", "browse", "send"] }); }
    catch (e) { closeModals(); toast("error", e.message); }
  }

  async function shareDirectlyToWebClient(targetIp, targetClientId = "", targetName = "", explicitPaths = null) {
    let paths = Array.isArray(explicitPaths) ? explicitPaths : getAllSelectedPaths();
    if (!paths.length) {
      const picked = await api("/api/pick/files", {});
      paths = picked.paths || [];
      if (!paths.length) return;
    }
    const label = targetName || (targetIp === "*" ? "All Connected Phones" : targetIp);
    toast("info", `Scanning & sharing ${paths.length} item(s) to ${label}…`);
    try {
      const r = await api("/api/webclient/send", {
        target_ip: targetIp || "*",
        client_id: targetClientId || "",
        target_name: label,
        paths,
        message: "",
      });
      if (r.status === "scanning") {
        toast("success", `Preparing transfer for ${r.target_name} — check Task Status & phone Receive tab!`);
      } else {
        toast("success", `Shared ${r.file_count} item(s) to ${r.target_name} — check the phone's Receive tab!`);
      }
      setRightTab("tasks");
    } catch (e) {
      toast("error", e.message);
    }
  }

  async function startShareFlow() {
    const sess = getActiveSession();
    const paths = getAllSelectedPaths();
    if (!sess) {
      const webClients = (state.data && state.data.web_clients) || [];
      if (webClients.length > 0) {
        if (!paths.length) {
          toast("info", "Check drives/partitions on Local Disks or click + Add Files / + Add Folder first.");
          setRightTab("disks");
          return;
        }
        const single = webClients.length === 1;
        await shareDirectlyToWebClient(
          single ? webClients[0].ip : "*",
          single ? (webClients[0].client_id || "") : "",
          single ? (webClients[0].name || webClients[0].device_hint || webClients[0].ip) : "All Connected Phones",
          paths,
        );
        return;
      }
      toast("info", "Step 1 required: Please pair & connect with a device (or scan QR on your phone) first.");
      openPairModal();
      return;
    }
    if (!paths.length) {
      toast("info", "Check one or more drives/partitions on Local Disks, or click + Add Files / + Add Folder.");
      setRightTab("disks");
      return;
    }
    try {
      await api("/api/transfer/send", { host: sess.peer_host, port: sess.peer_port, peer_name: sess.peer_name, paths });
      toast("info", `Offer sent to ${sess.peer_name} — waiting for receiver to choose destination path.`);
      setRightTab("tasks");
    } catch (e) { toast("error", e.message); }
  }

  function startReceiveFlow() {
    const sess = getActiveSession();
    if (!sess) {
      toast("info", "Step 1 required: Please pair & connect with a device first.");
      openPairModal();
      return;
    }
    $("recvPeerLabel").textContent = `${sess.peer_name} (${sess.peer_host})`;
    openModal("modalReceiveChoice");
  }

  // Remote Share Browser
  async function loadRemoteShares(host, port, peerName, silent = false) {
    if (!silent && !state.remote.shares.length) {
      $("remoteBrowserBox").innerHTML = `<div class="muted-inline">Loading shares from ${esc(host)}:${port}…</div>`;
    }
    try {
      const res = await api("/api/remote/shares", { host, port });
      Object.assign(state.remote, { host, port, peerName: peerName || host, shares: res.shares || [] });
      // If currently open share was stopped remotely, reset cleanly!
      if (state.remote.shareId && !state.remote.shares.some((s) => s.id === state.remote.shareId)) {
        state.remote.shareId = "";
        state.remote.entries = [];
        toast("info", "A remote shared disk was stopped and removed.");
      }
      renderRemoteBrowser();
      renderRemoteSharedDisks();
    } catch (e) {
      if (!silent) {
        $("remoteBrowserBox").innerHTML = `<div class="muted-inline" style="color:#B31B1B;">${esc(e.message)}</div>`;
        if ($("remoteSharedDisksBox")) $("remoteSharedDisksBox").innerHTML = `<div class="simple-empty" style="color:#B31B1B;">${esc(e.message)}</div>`;
      }
    }
  }
  async function openRemoteFolder(shareId, shareName, path = "") {
    try {
      const res = await api("/api/remote/browse", { host: state.remote.host, port: state.remote.port, share_id: shareId, path });
      Object.assign(state.remote, { shareId, shareName, path: res.path || "", entries: res.entries || [], access: res.access || "read", allowUpload: Boolean(res.allow_upload), allowDelete: Boolean(res.allow_delete) });
      renderRemoteBrowser();
    } catch (e) { toast("error", e.message); }
  }
  function renderRemoteBrowser() {
    const r = state.remote;
    const box = $("remoteBrowserBox");
    if (!r.shareId) {
      box.innerHTML = r.shares.length ? r.shares.map((s) => {
        const accLbl = s.access === "full" ? "Full" : s.access === "read_write" ? "R/W" : "Read";
        return `<div class="pair-row" style="margin-bottom:4px;"><span>${s.kind === "drive" ? "💾" : "📁"} <strong>${esc(s.name)}</strong> <span class="tag ${s.access === "full" ? "warn" : s.access === "read_write" ? "ok" : ""}">${accLbl}</span></span><div class="inline-row"><button class="win-btn" data-rs-open="${esc(s.id)}" data-rs-name="${esc(s.name)}">Open</button><button class="win-btn primary" data-rs-copy="${esc(s.id)}" data-rs-name="${esc(s.name)}">Choose Dest &amp; Copy</button></div></div>`;
      }).join("") : `<div class="muted-inline">${esc(r.peerName)} has no shared folders or drives yet.</div>`;
      box.querySelectorAll("button[data-rs-open]").forEach((b) => b.addEventListener("click", () => openRemoteFolder(b.dataset.rsOpen, b.dataset.rsName, "")));
      box.querySelectorAll("button[data-rs-copy]").forEach((b) => b.addEventListener("click", () => pullWithDestPicker(b.dataset.rsCopy, b.dataset.rsName, "")));
      return;
    }
    const accTag = r.allowDelete ? `<span class="tag warn">Full Access</span>` : r.allowUpload ? `<span class="tag ok">Read + Write</span>` : `<span class="tag">Read-Only</span>`;
    box.innerHTML = `<div class="inline-row" style="margin-bottom:6px;">
        <button class="win-btn" id="btnRBack">← Shares</button>
        <strong>${esc(r.shareName)} / ${esc(r.path)}</strong> ${accTag}
        <div class="inline-row" style="margin-left:auto;">
          ${r.allowUpload ? `<button class="win-btn" id="btnRMkdir">+ Folder</button><button class="win-btn" id="btnRUpload">+ Upload</button>` : ""}
          <button class="win-btn primary" id="btnRCopyAll">Copy Folder…</button>
        </div>
      </div>` +
      ((r.entries || []).map((e) => `<div class="offer-row">
        <span>${e.is_dir ? "📁" : "📄"} <button class="link-btn" data-re-path="${esc(e.path)}" data-re-dir="${e.is_dir ? "1" : "0"}" data-re-name="${esc(e.name)}">${esc(e.name)}</button></span>
        <span class="inline-row">
          <button class="win-btn" data-re-copy="${esc(e.path)}" data-re-name="${esc(e.name)}">Copy…</button>
          ${r.allowDelete ? `<button class="win-btn danger" data-re-del="${esc(e.path)}" data-re-name="${esc(e.name)}">Delete</button>` : ""}
        </span>
      </div>`).join("") || `<div class="muted-inline">Empty folder</div>`);
    $("btnRBack").addEventListener("click", () => { r.shareId = ""; renderRemoteBrowser(); });
    $("btnRCopyAll").addEventListener("click", () => pullWithDestPicker(r.shareId, r.shareName, r.path));
    if ($("btnRMkdir")) $("btnRMkdir").addEventListener("click", async () => {
      const name = prompt("New folder name:");
      if (!name) return;
      try { await api("/api/remote/mkdir", { host: r.host, port: r.port, share_id: r.shareId, path: r.path, name }); openRemoteFolder(r.shareId, r.shareName, r.path); }
      catch (e) { toast("error", e.message); }
    });
    if ($("btnRUpload")) $("btnRUpload").addEventListener("click", async () => {
      try { await api("/api/remote/upload", { host: r.host, port: r.port, share_id: r.shareId, path: r.path }); openRemoteFolder(r.shareId, r.shareName, r.path); }
      catch (e) { toast("error", e.message); }
    });
    box.querySelectorAll("button[data-re-path]").forEach((b) => b.addEventListener("click", () => b.dataset.reDir === "1" ? openRemoteFolder(r.shareId, r.shareName, b.dataset.rePath) : pullWithDestPicker(r.shareId, b.dataset.reName, b.dataset.rePath)));
    box.querySelectorAll("button[data-re-copy]").forEach((b) => b.addEventListener("click", () => pullWithDestPicker(r.shareId, b.dataset.reName, b.dataset.reCopy)));
    box.querySelectorAll("button[data-re-del]").forEach((b) => b.addEventListener("click", async () => {
      if (!confirm(`Delete "${b.dataset.reName}" on ${r.peerName}?`)) return;
      try { await api("/api/remote/delete", { host: r.host, port: r.port, share_id: r.shareId, path: b.dataset.reDel }); openRemoteFolder(r.shareId, r.shareName, r.path); }
      catch (e) { toast("error", e.message); }
    }));
  }
  async function pullWithDestPicker(shareId, shareName, path) {
    const picked = await api("/api/pick/folder", { title: `Step 3: Choose Destination Folder for "${shareName}"` });
    if (!picked.path) return;
    await api("/api/remote/copy", { host: state.remote.host, port: state.remote.port, peer_name: state.remote.peerName, share_id: shareId, share_name: shareName, path, dest_dir: picked.path });
    setRightTab("tasks");
  }

  // Handshake & Offer Modals
  function showNextHandshake() {
    if (!state.pendingHandshakes.length) { state.currentHs = null; return; }
    const hs = state.pendingHandshakes[0];
    state.currentHs = hs;
    $("hsInDesc").innerHTML = `<strong>${esc(hs.initiator_name)}</strong> (${esc(hs.initiator_host)}) wants to acquire a secure pairing &amp; connection.`;
    $("hsInCode").textContent = hs.sas_code;
    $("hsInEnc").textContent = hs.encrypted ? "AES-256-GCM Encrypted Session" : "HMAC-SHA256 Authenticated Session";
    openModal("modalHsIn");
  }

  function renderTreeHtml(tree) {
    const entries = Object.entries(tree || {});
    if (!entries.length) return "";
    return entries.map(([name, node]) => {
      if (node && node._dir) {
        return `<details><summary>📁 ${esc(name)} <span class="muted-inline">(${node.count} files · ${fmtSize(node.bytes)})</span></summary>${renderTreeHtml(node.children)}</details>`;
      }
      return `<div class="og-leaf">📄 ${esc(name)} <span class="muted-inline">(${fmtSize((node && node.size) || 0)})</span></div>`;
    }).join("");
  }

  async function refreshOfferFreeSpaces() {
    const o = state.currentOffer;
    if (!o) return;
    const groups = o.groups || [];
    const defaultDir = $("offerDestDir").value.trim();
    const targets = {};
    for (const g of groups) {
      const dest = state.offerDestMap[g.root] || defaultDir;
      targets[g.root] = dest;
    }
    const uniquePaths = Array.from(new Set(Object.values(targets).filter(Boolean)));
    if (!uniquePaths.length) return;
    try {
      const res = await api("/api/fs/free_space", { paths: uniquePaths });
      const byDriveNeeded = new Map();
      const byDriveFree = new Map();
      for (const g of groups) {
        const dest = targets[g.root];
        const sp = res.spaces[dest];
        if (!sp) continue;
        const drv = sp.drive || dest;
        byDriveNeeded.set(drv, (byDriveNeeded.get(drv) || 0) + Number(g.total_bytes || 0));
        byDriveFree.set(drv, Number(sp.free || 0));
      }
      let anyFull = false;
      const lines = Array.from(byDriveNeeded.entries()).map(([drv, need]) => {
        const free = byDriveFree.get(drv) || 0;
        const ok = free >= need;
        if (!ok) anyFull = true;
        return ok
          ? `<div class="sp-ok">✓ ${esc(drv)} OK — Need ${fmtSize(need)} / Free ${fmtSize(free)} (${fmtSize(free - need)} left after)</div>`
          : `<div class="sp-err">✗ ${esc(drv)} DISK FULL! — Need ${fmtSize(need)} / Free ${fmtSize(free)} (short by ${fmtSize(need - free)})</div>`;
      });
      $("offerSpaceSummary").innerHTML = lines.join("") || `<span class="muted-inline">Choose destination folders to check free space.</span>`;
      $("btnOfferAccept").disabled = anyFull;
    } catch {
      $("offerSpaceSummary").innerHTML = `<span class="muted-inline">Unable to check free space.</span>`;
    }
  }

  function getSelectedReceiveDir() {
    for (const t of Array.from(state.activeTransfers.values()).reverse()) {
      if (t.direction === "incoming" && t.dest_dir) return t.dest_dir;
    }
    if (state.lastReceiveDest) return state.lastReceiveDest;
    for (const t of state.resumableTransfers.values()) {
      if (t.direction === "incoming" && t.dest_dir) return t.dest_dir;
    }
    const hist = (state.data && state.data.transfers && state.data.transfers.history) || [];
    const lastIn = hist.find((h) => h.direction === "incoming" && h.dest_dir);
    if (lastIn && lastIn.dest_dir) return lastIn.dest_dir;
    return (state.data && state.data.config && state.data.config.receive_dir) || "";
  }

  function applyOfferDestination(destPath) {
    const val = String(destPath || "").trim();
    const o = state.currentOffer;
    if (!o) return;
    $("offerDestDir").value = val;
    const groups = o.groups && o.groups.length
      ? o.groups
      : [{ root: "Incoming", is_dir: true, file_count: o.file_count, total_bytes: o.total_bytes, tree: {} }];
    state.offerDestMap = {};
    for (const g of groups) state.offerDestMap[g.root] = val;
    refreshOfferFreeSpaces();
  }

  function showNextOffer() {
    if (!state.pendingOffers.length) { state.currentOffer = null; return; }
    const o = state.pendingOffers[0];
    state.currentOffer = o;
    const defaultDir = getSelectedReceiveDir() || (state.data && state.data.config.receive_dir) || "";
    $("offerDesc").textContent = `${o.sender_name} (${o.sender_host}) wants to send ${o.file_count} item(s) — ${fmtSize(o.total_bytes)}`;
    $("offerMsg").classList.toggle("hidden", !o.message);
    $("offerMsg").textContent = o.message || "";
    $("offerDestDir").value = defaultDir;

    const groups = o.groups && o.groups.length
      ? o.groups
      : [{ root: "Incoming", is_dir: true, file_count: o.file_count, total_bytes: o.total_bytes, tree: {} }];
    state.offerDestMap = {};
    for (const g of groups) state.offerDestMap[g.root] = defaultDir;

    const drives = ((state.data && state.data.drives) || []).filter((d) => d.ready);
    $("offerQuickDrives").innerHTML = drives.map((d) => `<button type="button" class="qd-btn" data-qd-all="${esc(d.path)}CopyFi">${esc(d.letter)}: (${fmtSize(d.free)} free)</button>`).join("");
    $("offerQuickDrives").querySelectorAll("button[data-qd-all]").forEach((b) => b.addEventListener("click", () => {
      applyOfferDestination(b.dataset.qdAll);
    }));

    const gb = $("offerGroupsBox");
    gb.innerHTML = groups.map((g) => {
      const treeHtml = renderTreeHtml(g.tree);
      return `<div class="og-card">
        <div class="og-top">
          <span><strong>${g.is_dir ? "📁" : "📄"} ${esc(g.root)}</strong> <span class="tag blue">${g.file_count} file(s) · ${fmtSize(g.total_bytes)}</span></span>
        </div>
        ${treeHtml ? `<div class="og-tree">${treeHtml}</div>` : ""}
      </div>`;
    }).join("");

    $("offerDestDir").oninput = () => {
      const val = $("offerDestDir").value.trim();
      for (const g of groups) state.offerDestMap[g.root] = val;
      refreshOfferFreeSpaces();
    };
    $("btnOfferAccept").disabled = false;
    refreshOfferFreeSpaces();
    openModal("modalOffer");
  }

  function openSettingsModal() {
    const c = state.data.config;
    $("setDeviceName").value = c.device_name || "";
    $("setReceiveDir").value = c.receive_dir || "";
    $("setSharePort").value = c.share_port || 38526;
    $("setConflictPolicy").value = c.conflict_policy || "resume";
    $("setParallel").value = c.parallel_transfers || 4;
    $("setRunInBg").checked = c.run_in_background !== false;
    $("setDesktopNotify").checked = c.desktop_notifications !== false;
    $("setRequireDestConfirm").checked = c.require_dest_confirm !== false;
    $("setEncrypt").checked = c.encrypt_transfers !== false;
    $("setRequireHandshake").checked = c.require_handshake !== false;
    $("setVerifyChecksum").checked = Boolean(c.verify_checksum);
    $("setBtEnabled").checked = Boolean(c.bluetooth_enabled);
    $("setRequirePin").checked = Boolean(c.require_pin);
    $("setPinCode").value = c.pin_code || "";
    $("setQrDynamic").checked = Boolean(c.qr_dynamic_enabled);
    $("setQrEmbedPin").checked = Boolean(c.qr_embed_pin);
    $("setQrRotateSec").value = Number(c.qr_rotate_seconds || 30);
    if ($("setWebApproval")) $("setWebApproval").checked = Boolean(c.require_web_approval);
    if ($("setMdnsEnabled")) $("setMdnsEnabled").checked = c.mdns_enabled !== false;
    if ($("setHttpsEnabled")) $("setHttpsEnabled").checked = Boolean(c.https_enabled);
    if ($("mdnsUrlText")) $("mdnsUrlText").textContent = (state.data.network && state.data.network.mdns_url) || "—";
    $("setBindInterface").innerHTML = `<option value="auto">Auto (Best Wi-Fi/LAN)</option>` + (state.data.network.interfaces || []).map((i) => `<option value="${esc(i.ip)}">${esc(i.name)} — ${esc(i.ip)}</option>`).join("");
    $("setBindInterface").value = c.bind_interface || "auto";

    const bd = c.backup_defaults || {};
    $("setBkComp").value = bd.compression || "medium";
    $("setBkCopyMode").value = bd.copy_mode || "intelligent";
    $("setBkSplitMb").value = Number(bd.split_size_mb || 0);
    $("setBkPrefix").value = bd.filename_prefix || "{HOST}-{DATE}-{IMAGEID}";
    $("setBkKeepN").value = Number(bd.retention_full_keep ?? 4);
    $("setBkPurgeGb").value = Number(bd.retention_auto_purge_gb ?? 5);
    $("setBkRateMbps").value = Number(bd.rate_limit_mbps || 500);
    $("setBkComments").value = bd.comments || "";
    $("setBkRateEn").checked = Boolean(bd.rate_limit_enabled);
    $("setBkAutoVerify").checked = bd.auto_verify !== false;
    $("setBkVerifyFs").checked = Boolean(bd.verify_fs);
    $("setBkPowerEn").checked = Boolean(bd.power_action_enabled);
    $("setBkPowerAct").value = bd.power_action || "shutdown";

    const cd = c.clone_defaults || {};
    document.querySelectorAll('input[name="defCloneMode"]').forEach((r) => { r.checked = r.value === (cd.copy_mode || "intelligent"); });
    $("setClVerifyFs").checked = Boolean(cd.verify_fs);
    $("setClRapidDelta").checked = Boolean(cd.rapid_delta);
    $("setClSsdTrim").checked = cd.ssd_trim !== false;
    $("setClPowerEn").checked = Boolean(cd.power_action_enabled);
    $("setClPowerAct").value = cd.power_action || "shutdown";

    const em = c.email_settings || {};
    $("setEmEnabled").checked = Boolean(em.enabled);
    $("setEmHost").value = em.smtp_host || "";
    $("setEmPort").value = Number(em.smtp_port || 587);
    $("setEmSec").value = em.security || "starttls";
    $("setEmUser").value = em.username || "";
    $("setEmPass").value = "";
    $("setEmPwHint").textContent = em.has_password ? "(Saved via DPAPI)" : "";
    $("setEmFrom").value = em.from_addr || "";
    $("setEmTo").value = em.to_addr || "";
    $("setEmOnOk").checked = em.send_on_success !== false;
    $("setEmOnFail").checked = em.send_on_failure !== false;
    $("emTestResult").textContent = "";

    openModal("modalSettings");
  }

  async function openRescueModal() {
    openModal("modalRescue");
    $("rescueCapsBox").innerHTML = `<span class="muted-inline">Checking Windows RE &amp; USB flash drives…</span>`;
    try {
      const caps = await api("/api/system/capabilities", {});
      const usbs = caps.usb_targets || [];
      $("rescueUsbSelect").innerHTML = usbs.length
        ? usbs.map((d) => `<option value="${d.disk_number}">Disk ${d.display_number} — ${esc(d.name)} (${fmtSize(d.size)})</option>`).join("")
        : `<option value="-1">No USB flash drive detected (plug in a USB drive &amp; reopen)</option>`;
      $("rescueCapsBox").innerHTML = [
        `<div class="${caps.oscdimg_available ? "sp-ok" : "muted-inline"}">${caps.oscdimg_available ? "✓" : "ℹ"} Windows ADK (<code>oscdimg.exe</code>): ${caps.oscdimg_available ? esc(caps.oscdimg_path) : "Not installed — USB mode works directly without ADK."}</div>`,
        `<div class="${usbs.length ? "sp-ok" : "muted-inline"}">${usbs.length ? "✓" : "ℹ"} USB Recovery Targets: ${usbs.length} detected</div>`,
        `<div class="muted-inline">Windows RE image (<code>winre.wim</code>) is checked under Administrator privileges during build.</div>`,
      ].join("");
    } catch (e) {
      $("rescueCapsBox").innerHTML = `<div class="sp-err">${esc(e.message)}</div>`;
    }
  }

  async function openSysToolsModal() {
    openModal("modalSysTools");
    const disks = (state.data && state.data.disks) || [];
    const nonOs = disks.filter((d) => !isOsDiskObj(d));
    const opts = nonOs.length
      ? nonOs.map((d) => `<option value="${d.disk_number}">Disk ${d.display_number} — ${esc(d.name)} (${fmtSize(d.size)})</option>`).join("")
      : `<option value="-1">No non-OS disks available</option>`;
    $("ffuSrcDisk").innerHTML = opts;
    $("ffuApplyDisk").innerHTML = opts;
    $("ffuDestDir").value = $("ffuDestDir").value || (state.data && state.data.config.receive_dir) || "";
    try {
      const caps = await api("/api/system/capabilities", {});
      $("sysCapsSummary").innerHTML = `<strong>${caps.is_admin ? "Running as Administrator" : "Standard User (UAC will prompt on FFU/USB tasks)"}</strong> · DISM: ${caps.dism_available ? "Available" : "Unavailable"} · ADK oscdimg: ${caps.oscdimg_available ? "Available" : "Not installed"}`;
      const opt = caps.optical_drives || [];
      $("opticalStatus").textContent = opt.length ? `Detected burner: ${opt.map((x) => `${x.Name} (${x.Drive})`).join(", ")}` : "No CD/DVD/Blu-ray burner detected on this PC.";
      $("btnBurnStart").disabled = !opt.length;
      const sqls = caps.sql_services || [];
      const exchs = caps.exchange_services || [];
      $("serverStatus").textContent = `SQL Server: ${sqls.length ? sqls.map((x) => x.Name).join(", ") : "Not installed"} · sqlcmd: ${caps.sqlcmd_path ? "Found" : "Not installed"} · Exchange: ${exchs.length ? exchs.map((x) => x.Name).join(", ") : "Not installed"}`;
      $("btnSqlBackup").disabled = !caps.sqlcmd_path;
    } catch (e) {
      $("sysCapsSummary").innerHTML = `<div class="sp-err">${esc(e.message)}</div>`;
    }
  }

  let qrTimerHandle = null;
  let qrCountdown = 0;
  let qrTtl = 30;
  let qrDynamic = false;
  let qrLatestUrl = "";

  function updateQrTimerUi() {
    const txt = $("qrTimerText");
    const bar = $("qrTimerBar");
    if (!qrDynamic) {
      if (txt) txt.textContent = "Static QR";
      if (bar) bar.style.width = "100%";
      return;
    }
    if (txt) txt.textContent = `Refreshes in ${Math.max(0, qrCountdown)}s`;
    if (bar) bar.style.width = `${Math.max(0, Math.min(100, (qrCountdown / Math.max(1, qrTtl)) * 100))}%`;
  }

  async function loadQr(forceRotate = false) {
    try {
      const qs = forceRotate ? "?refresh=1&t=" + Date.now() : "?t=" + Date.now();
      const res = await fetch(`/api/qr/meta${qs}`);
      if (!res.ok) throw new Error("QR HTTP " + res.status);
      const data = await res.json();
      if ($("qrFrame")) $("qrFrame").innerHTML = data.svg || "QR unavailable";
      qrLatestUrl = data.url || "";
      if ($("qrUrlText")) $("qrUrlText").textContent = qrLatestUrl || (state.data && state.data.network.web_url) || "—";
      qrDynamic = Boolean(data.dynamic);
      qrTtl = Number(data.ttl || 30);
      qrCountdown = Number(data.expires_in || qrTtl);
      updateQrTimerUi();
      if (qrTimerHandle) clearInterval(qrTimerHandle);
      if (qrDynamic) {
        qrTimerHandle = setInterval(() => {
          qrCountdown -= 1;
          if (qrCountdown <= 0) {
            clearInterval(qrTimerHandle);
            qrTimerHandle = null;
            loadQr(true);
            return;
          }
          updateQrTimerUi();
        }, 1000);
      }
    } catch {
      if ($("qrFrame")) $("qrFrame").textContent = "QR unavailable";
    }
  }

  function focusLocalQr() {
    setRightTab("disks");
    const card = $("localQrWidget");
    if (!card) return;
    card.classList.remove("hidden");
    card.classList.add("qr-pulse");
    setTimeout(() => card.classList.remove("qr-pulse"), 1400);
  }

  async function runCommand(cmd) {
    closeMenus();
    if (cmd === "pair") openPairModal();
    else if (cmd === "share") startShareFlow();
    else if (cmd === "receive") startReceiveFlow();
    else if (cmd === "refresh-all") { await api("/api/disks/refresh", {}); await api("/api/scan/lan", {}); await loadState(); toast("info", "Refreshed disks and network"); }
    else if (cmd === "add-files") { const r = await api("/api/pick/files", {}); for (const p of r.paths || []) if (!state.queuedItems.find((x) => x.path === p)) state.queuedItems.push({ kind: "File", path: p }); updateSelectionCounters(); renderQueue(); if (r.paths && r.paths.length) toast("info", `Added ${r.paths.length} file(s) to queue`); }
    else if (cmd === "add-folder") { openMultiFolderPicker((state.selectedPart && state.selectedPart.path) || ""); }
    else if (cmd === "copy-local") { await runLocalCopy(getAllSelectedPaths()); }
    else if (cmd === "open-selected") { if (state.selectedPart && state.selectedPart.path) api("/api/open", { path: state.selectedPart.path }); else toast("info", "Select a mounted drive/partition first."); }
    else if (cmd === "open-recv") { const dir = getSelectedReceiveDir(); if (dir) api("/api/open", { path: dir }); else toast("info", "No destination folder selected yet."); }
    else if (cmd === "open-data") api("/api/open", { path: state.data.system.data_dir });
    else if (cmd === "tab-disks") setRightTab("disks");
    else if (cmd === "tab-shared") setRightTab("shared");
    else if (cmd === "tab-images") setRightTab("images");
    else if (cmd === "tab-schedules") setRightTab("schedules");
    else if (cmd === "tab-queue") setRightTab("queue");
    else if (cmd === "tab-network") setRightTab("network");
    else if (cmd === "tab-explorer") focusLocalQr();
    else if (cmd === "tab-tasks") setRightTab("tasks");
    else if (cmd === "clone-dialog") openCloneModal();
    else if (cmd === "image-disk") openImageModal();
    else if (cmd === "restore-image") openRestoreModal();
    else if (cmd === "scan-images") {
      try {
        const r = await api("/api/images/scan", {});
        if (!r.cancelled) {
          toast("success", `Found ${r.found} new backup image(s)`);
          setRightTab("images");
        }
      } catch (e) { toast("error", e.message); }
    }
    else if (cmd === "scan-lan") { await api("/api/scan/lan", {}); toast("info", "Scanning Wi-Fi / LAN…"); }
    else if (cmd === "scan-bt") { await api("/api/scan/bluetooth", { inquiry: true }); toast("info", "Scanning Bluetooth…"); }
    else if (cmd === "bt-send") api("/api/bluetooth/wizard/send", {});
    else if (cmd === "bt-recv") api("/api/bluetooth/wizard/receive", {});
    else if (cmd === "connect-ip") { $("connectIpInput").value = ""; openModal("modalIp"); setTimeout(() => $("connectIpInput").focus(), 40); }
    else if (cmd === "firewall") { const r = await api("/api/firewall/allow", {}); toast(r.ok ? "success" : "error", r.message || r.error); }
    else if (cmd === "rescue-media") openRescueModal();
    else if (cmd === "sys-tools") openSysToolsModal();
    else if (cmd === "restart-admin") {
      try {
        const r = await api("/api/system/restart_admin", {});
        toast(r.ok ? "info" : "error", r.message || r.error);
      } catch (e) { toast("error", e.message); }
    }
    else if (cmd === "defaults") openSettingsModal();
    else if (cmd === "about") openModal("modalAbout");
    else if (cmd === "share-all-drives") { const r = await api("/api/shares/all_drives", { access: "read" }); toast("success", `Shared ${r.count} drive(s) via WebDAV (Read-Only)`); }
    else if (cmd === "resume-all") { const r = await api("/api/transfer/resume_all", {}); toast("info", `Resumed ${r.started} transfer(s)`); setRightTab("tasks"); }
    else if (cmd === "exit-app") { await api("/api/app/exit", {}); }
  }

  // SSE Realtime
  function connectEvents() {
    const es = new EventSource("/api/events");
    es.addEventListener("hello", (e) => {
      try {
        const d = JSON.parse(e.data || "{}");
        if (window.__COPYFI_UI_VER__ && d.ui_version && d.ui_version !== window.__COPYFI_UI_VER__) {
          location.reload();
        }
      } catch (_) {}
    });
    es.addEventListener("peers", (e) => { if (!state.data) return; state.data.peers = JSON.parse(e.data).peers || []; renderDevices(); renderHeader(); });
    es.addEventListener("web_approval_request", (e) => {
      if (!state.data) return;
      const req = JSON.parse(e.data);
      const list = state.data.pending_web_approvals || [];
      if (!list.find((x) => x.client_id === req.client_id)) list.push(req);
      state.data.pending_web_approvals = list;
      renderWebApprovalBar();
      toast("info", `${req.name || req.ip} is waiting for approval to connect.`);
    });
    es.addEventListener("web_approvals", (e) => {
      if (!state.data) return;
      const d = JSON.parse(e.data);
      state.data.pending_web_approvals = d.pending_web_approvals || [];
      state.data.known_web_clients = d.known_web_clients || [];
      renderWebApprovalBar();
    });
    es.addEventListener("lan_devices", (e) => {
      if (!state.data) return;
      const d = JSON.parse(e.data);
      state.data.lan_devices = d.lan_devices || [];
      state.data.web_clients = d.web_clients || [];
      if (state.data.network) {
        if ("scanning" in d) state.data.network.scanning = Boolean(d.scanning);
        if ("last_scan_subnet" in d) state.data.network.last_scan_subnet = d.last_scan_subnet || "";
        if ("last_scan_ts" in d) state.data.network.last_scan_ts = d.last_scan_ts || 0;
      }
      renderHeader();
      renderDevices();
    });
    es.addEventListener("sessions", (e) => { if (!state.data) return; const d = JSON.parse(e.data); state.data.paired_sessions = d.paired_sessions || []; if ("active_session_id" in d) state.data.active_session_id = d.active_session_id; renderHeader(); renderDevices(); });
    es.addEventListener("active_session", (e) => { if (!state.data) return; state.data.active_session_id = JSON.parse(e.data).active_session_id; renderHeader(); renderDevices(); });
    es.addEventListener("bluetooth", (e) => { if (!state.data) return; state.data.bluetooth = JSON.parse(e.data); renderHeader(); renderDevices(); });
    es.addEventListener("shares", (e) => { if (!state.data) return; state.data.shares = JSON.parse(e.data).shares || []; renderDisks(); renderSharedDisksTab(); renderExplorerTab(); });
    es.addEventListener("handshake_request", (e) => { const hs = JSON.parse(e.data); if (!state.pendingHandshakes.find((x) => x.session_id === hs.session_id)) state.pendingHandshakes.push(hs); checkModalQueue(); });
    es.addEventListener("peer_shares_changed", (e) => {
      const p = JSON.parse(e.data);
      if (state.remote.host && (state.remote.host === p.host || Number(state.remote.port) === Number(p.share_port))) {
        loadRemoteShares(state.remote.host, state.remote.port, state.remote.peerName, true);
      }
    });
    es.addEventListener("handshake_closed", (e) => {
      const d = JSON.parse(e.data);
      state.pendingHandshakes = state.pendingHandshakes.filter((x) => x.session_id !== d.session_id);
      if (state.currentHs && state.currentHs.session_id === d.session_id) { closeModals(); state.currentHs = null; checkModalQueue(); }
      if (d.accepted) autoLoadActivePeerShares(true);
    });
    es.addEventListener("handshake_outbound_sas", (e) => { const d = JSON.parse(e.data); $("hsOutDesc").textContent = `Ask ${d.peer_name} to confirm this code & click Accept:`; $("hsOutCode").textContent = d.sas_code; openModal("modalHsOut"); });
    es.addEventListener("handshake_outbound_done", (e) => {
      const d = JSON.parse(e.data);
      closeModals();
      if (d.ok && d.roles && d.roles.includes("browse")) {
        loadState().then(() => {
          const s = getActiveSession();
          if (s) {
            loadRemoteShares(s.peer_host, s.peer_port, s.peer_name, true);
            openRemoteInExplorerOnly(s.peer_host, s.peer_port, "");
          }
        });
      }
    });
    es.addEventListener("transfer_offer", (e) => { const o = JSON.parse(e.data); if (!state.pendingOffers.find((x) => x.transfer_id === o.transfer_id)) state.pendingOffers.push(o); checkModalQueue(); });
    es.addEventListener("offer_closed", (e) => { const { transfer_id } = JSON.parse(e.data); state.pendingOffers = state.pendingOffers.filter((x) => x.transfer_id !== transfer_id); if (state.currentOffer && state.currentOffer.transfer_id === transfer_id) { closeModals(); state.currentOffer = null; checkModalQueue(); } });
    es.addEventListener("transfer_update", (e) => { const t = JSON.parse(e.data); if (t.direction === "incoming" && t.dest_dir) state.lastReceiveDest = t.dest_dir; state.resumableTransfers.delete(t.transfer_id); state.activeTransfers.set(t.transfer_id, t); renderTasks(); renderHeader(); });
    es.addEventListener("transfer_paused", (e) => { const t = JSON.parse(e.data); if (t.direction === "incoming" && t.dest_dir) state.lastReceiveDest = t.dest_dir; state.activeTransfers.delete(t.transfer_id); state.resumableTransfers.set(t.transfer_id, t); renderTasks(); renderHeader(); });
    es.addEventListener("transfer_done", (e) => { const t = JSON.parse(e.data); if (t.direction === "incoming" && t.dest_dir) state.lastReceiveDest = t.dest_dir; state.activeTransfers.delete(t.transfer_id); state.resumableTransfers.delete(t.transfer_id); if (state.data) state.data.transfers.history.unshift(t); renderTasks(); renderHeader(); });
    es.addEventListener("clipboard", (e) => { if (!state.data) return; state.data.clipboard.unshift(JSON.parse(e.data)); renderExplorerTab(); });
    es.addEventListener("log", (e) => { state.logs.unshift(JSON.parse(e.data)); state.logs = state.logs.slice(0, 300); renderLogs(); });
    es.addEventListener("logs_cleared", () => { state.logs = []; renderLogs(); });
    es.addEventListener("history_cleared", () => { if (state.data) state.data.transfers.history = []; renderTasks(); });
    es.addEventListener("toast", (e) => { const t = JSON.parse(e.data); toast(t.level, t.message); });
    es.addEventListener("images_updated", (e) => {
      if (!state.data) return;
      const d = JSON.parse(e.data);
      state.data.images = d.images || [];
      state.data.definitions = d.definitions || [];
      state.data.schedules = d.schedules || [];
      renderImagesTab();
      renderSchedulesTab();
    });
    es.addEventListener("state_hint", () => loadState());
  }

  // Bind UI
  document.querySelectorAll(".menu-btn").forEach((b) => b.addEventListener("click", (e) => {
    e.stopPropagation();
    const target = $(`menu-${b.dataset.menu}`);
    const wasOpen = !target.classList.contains("hidden");
    closeMenus();
    if (!wasOpen) target.classList.remove("hidden");
  }));
  document.addEventListener("click", () => { closeMenus(); hideDiskContextMenu(); });
  document.querySelectorAll("#diskCtxMenu button[data-ctx]").forEach((b) => b.addEventListener("click", async () => {
    const act = b.dataset.ctx;
    const targets = [...state.ctxTargetPaths];
    const primary = state.ctxPrimaryPath || targets[0] || "";
    hideDiskContextMenu();
    if (act === "open-explorer" && primary) api("/api/open", { path: primary });
    else if (act === "clone-disk") openCloneModal(state.ctxDiskNumber);
    else if (act === "image-disk") openImageModal(primary);
    else if (act === "browse-folders") openMultiFolderPicker(primary);
    else if (act === "copy-local") await runLocalCopy(targets);
    else if (act === "add-queue") { for (const p of targets) state.checkedPaths.add(p); updateSelectionCounters(); renderDisks(); renderQueue(); toast("info", `Added ${targets.length} drive(s) to queue`); }
    else if (act === "share-paired") { for (const p of targets) state.checkedPaths.add(p); updateSelectionCounters(); renderDisks(); startShareFlow(); }
    else if (act === "net-share-read" || act === "net-share-rw" || act === "net-share-full") {
      const acc = act === "net-share-full" ? "full" : act === "net-share-rw" ? "read_write" : "read";
      for (const p of targets) await api("/api/shares/add", { path: p, access: acc });
      toast("success", `Shared ${targets.length} drive(s) (${acc === "full" ? "Full Access" : acc === "read_write" ? "Read + Write" : "Read-Only"})`);
      setRightTab("shared");
    }
  }));

  // Disk Clone Wizard events
  $("cloneSrcSelect").addEventListener("change", () => {
    state.clone.srcDisk = Number($("cloneSrcSelect").value);
    const src = getDiskByNum(state.clone.srcDisk);
    state.clone.selectedPartIds = src ? (src.partitions || []).map((p) => p.id) : [];
    state.clone.manualSizes = {};
    renderCloneSelectors();
    refreshClonePlan();
  });
  $("cloneDstSelect").addEventListener("change", () => {
    state.clone.dstDisk = Number($("cloneDstSelect").value);
    state.clone.manualSizes = {};
    refreshClonePlan();
  });
  $("cloneDragAllDisk").addEventListener("dragstart", (e) => {
    state.clone.dragPayload = { kind: "src-disk" };
    e.dataTransfer.setData("text/plain", "all");
    e.dataTransfer.effectAllowed = "copy";
  });
  $("btnCloneCopyAll").addEventListener("click", () => {
    const src = getDiskByNum(state.clone.srcDisk);
    if (!src) return;
    state.clone.selectedPartIds = (src.partitions || []).map((p) => p.id);
    state.clone.manualSizes = {};
    refreshClonePlan();
  });
  $("btnCloneClearDst").addEventListener("click", () => {
    state.clone.selectedPartIds = [];
    state.clone.manualSizes = {};
    refreshClonePlan();
  });
  const dstStripEl = $("cloneDstStrip");
  dstStripEl.addEventListener("dragover", (e) => { e.preventDefault(); dstStripEl.classList.add("drag-over"); });
  dstStripEl.addEventListener("dragleave", () => dstStripEl.classList.remove("drag-over"));
  dstStripEl.addEventListener("drop", (e) => {
    e.preventDefault();
    dstStripEl.classList.remove("drag-over");
    handleCloneDrop(-1);
  });
  document.querySelectorAll("[data-clone-mode]").forEach((b) => b.addEventListener("click", () => {
    state.clone.mode = b.dataset.cloneMode;
    refreshClonePlan();
  }));
  $("btnCloneUnallocate").addEventListener("click", () => openCloneConfirmPopup("unallocate"));
  $("btnClonePickSrc").addEventListener("click", () => openDiskPicker("src"));
  $("btnClonePickDst").addEventListener("click", () => openDiskPicker("dst"));
  $("btnDiskPickerCancel").addEventListener("click", () => openModal("modalClone"));
  $("btnCloneAdvOpts").addEventListener("click", openCloneOptionsModal);
  $("btnClOptCancel").addEventListener("click", () => openModal("modalClone"));
  $("btnClOptOk").addEventListener("click", () => {
    const modeEl = document.querySelector('input[name="clCopyMode"]:checked');
    state.clone.options = {
      copy_mode: modeEl ? modeEl.value : "intelligent",
      verify_fs: $("clOptVerifyFs").checked,
      rapid_delta: $("clOptRapidDelta").checked,
      ssd_trim: $("clOptSsdTrim").checked,
      power_action_enabled: $("clOptPowerEn").checked,
      power_action: $("clOptPowerAct").value,
    };
    updateCloneOptsBadge();
    openModal("modalClone");
  });
  document.querySelectorAll("[data-clopt]").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("[data-clopt]").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll("#modalCloneOptions .opt-pane").forEach((p) => p.classList.toggle("active", p.id === `clopt-${b.dataset.clopt}`));
  }));

  // Disk Image & Advanced Options events
  $("btnImgAddFolder").addEventListener("click", async () => {
    const r = await api("/api/pick/folder", { title: "Add Folder to Backup Image" });
    if (r.path) {
      if (!state.image.extraFolders.includes(r.path)) state.image.extraFolders.push(r.path);
      state.image.selectedPaths.add(r.path);
      renderImgSourcePicker();
    }
  });
  $("btnImgBrowseDest").addEventListener("click", async () => {
    const r = await api("/api/pick/folder", { title: "Choose Destination Folder for Image" });
    if (r.path) $("imgDestDir").value = r.path;
  });
  $("btnImgAdvOpts").addEventListener("click", openImageOptionsModal);
  $("btnImgOptCancel").addEventListener("click", () => openModal("modalImage"));
  $("btnImgOptOk").addEventListener("click", () => {
    const cm = document.querySelector('input[name="imgCopyMode"]:checked');
    state.image.options = {
      ...state.image.options,
      compression: $("imgOptComp").value,
      copy_mode: cm ? cm.value : "intelligent",
      split_size_mb: Math.max(0, parseInt($("imgOptSplitMb").value, 10) || 0),
      password: $("imgOptPassword").value,
      auto_verify: $("imgOptAutoVerify").checked,
      rate_limit_enabled: $("imgOptRateEn").checked,
      rate_limit_mbps: Math.max(1, parseInt($("imgOptRateMbps").value, 10) || 500),
      verify_fs: $("imgOptVerifyFs").checked,
      filename_prefix: $("imgOptPrefix").value.trim() || "{HOST}-{DATE}-{IMAGEID}",
      comments: $("imgOptComments").value,
      power_action_enabled: $("imgOptPowerEn").checked,
      power_action: $("imgOptPowerAct").value,
    };
    $("imgFileName").value = state.image.options.filename_prefix;
    updateImgSummary();
    openModal("modalImage");
  });
  document.querySelectorAll("[data-imgopt]").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("[data-imgopt]").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll("#modalImageOptions .opt-pane").forEach((p) => p.classList.toggle("active", p.id === `imgopt-${b.dataset.imgopt}`));
  }));
  document.querySelectorAll("[data-split-preset]").forEach((b) => b.addEventListener("click", () => {
    $("imgOptSplitMb").value = b.dataset.splitPreset;
  }));
  $("btnImgSaveDef").addEventListener("click", async () => {
    const sources = Array.from(state.image.selectedPaths);
    const dest = $("imgDestDir").value.trim();
    const defName = $("imgDefName").value.trim() || `Backup ${new Date().toLocaleDateString()}`;
    const opts = { ...state.image.options, filename_prefix: $("imgFileName").value.trim() || state.image.options.filename_prefix };
    try {
      await api("/api/definitions/save", { name: defName, sources, dest_dir: dest, options: opts });
      toast("success", `Saved backup definition: ${defName}`);
      setRightTab("schedules");
    } catch (e) { toast("error", e.message); }
  });
  $("btnImgStart").addEventListener("click", async () => {
    const sources = Array.from(state.image.selectedPaths);
    const dest = $("imgDestDir").value.trim();
    const opts = { ...state.image.options, filename_prefix: $("imgFileName").value.trim() || state.image.options.filename_prefix };
    try {
      await api("/api/images/create", { sources, dest_dir: dest, options: opts, name: $("imgDefName").value.trim() });
      closeModals();
      setRightTab("tasks");
      toast("info", "Creating disk image — check Task Status.");
    } catch (e) { toast("error", e.message); }
  });

  // Restore Modal events
  $("btnRstBrowseImg").addEventListener("click", async () => {
    const r = await api("/api/pick/image", {});
    if (r.path) { $("rstImagePath").value = r.path; await inspectRestoreImage(); }
  });
  $("btnRstInspect").addEventListener("click", inspectRestoreImage);
  $("btnRstBrowseDest").addEventListener("click", async () => {
    const r = await api("/api/pick/folder", { title: "Choose Destination Folder to Restore Into" });
    if (r.path) $("rstDestDir").value = r.path;
  });
  $("btnRstStart").addEventListener("click", async () => {
    try {
      await api("/api/images/restore", {
        path: $("rstImagePath").value.trim(),
        dest_dir: $("rstDestDir").value.trim(),
        password: $("rstPassword").value,
      });
      closeModals();
      setRightTab("tasks");
      toast("info", "Restore started — check Task Status.");
    } catch (e) { toast("error", e.message); }
  });

  // Schedule & Script events
  $("btnAddSchedule").addEventListener("click", openScheduleModal);
  $("schFreq").addEventListener("change", () => {
    const f = $("schFreq").value;
    $("schTimeWrap").classList.toggle("hidden", f === "hourly");
    $("schDayWrap").classList.toggle("hidden", f !== "weekly");
    $("schHoursWrap").classList.toggle("hidden", f !== "hourly");
  });
  $("btnSchSave").addEventListener("click", async () => {
    try {
      await api("/api/schedules/save", {
        definition_id: $("schDefSelect").value,
        frequency: $("schFreq").value,
        time_hhmm: $("schTime").value || "02:00",
        weekday: parseInt($("schWeekday").value, 10) || 0,
        every_hours: parseInt($("schHours").value, 10) || 24,
        enabled: true,
      });
      closeModals();
      toast("success", "Scheduled backup saved");
    } catch (e) { toast("error", e.message); }
  });
  $("btnScriptCopy").addEventListener("click", () => copyText($("scriptPreview").value));
  $("btnScriptSaveFile").addEventListener("click", async () => {
    const r = await api("/api/pick/folder", { title: "Choose Folder to Save .ps1 Backup Script" });
    if (!r.path) return;
    const res = await api("/api/scripts/export", { definition_id: state.scriptDefId, dest_dir: r.path });
    if (res.path) toast("success", `Saved ${res.path}`);
  });

  // Tabbed Defaults & Log filters
  document.querySelectorAll("[data-deftab]").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("[data-deftab]").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".def-panel").forEach((p) => p.classList.toggle("active", p.id === `defpanel-${b.dataset.deftab}`));
  }));
  if ($("logLevelFilter")) $("logLevelFilter").addEventListener("change", renderLogs);
  if ($("logSearchInput")) $("logSearchInput").addEventListener("input", renderLogs);
  $("btnClOpenEmail").addEventListener("click", () => {
    openSettingsModal();
    document.querySelectorAll("[data-deftab]").forEach((x) => x.classList.toggle("active", x.dataset.deftab === "email"));
    document.querySelectorAll(".def-panel").forEach((p) => p.classList.toggle("active", p.id === "defpanel-email"));
  });
  $("btnEmTest").addEventListener("click", async () => {
    $("emTestResult").textContent = "Sending test email…";
    try {
      const r = await api("/api/email/test", {
        email_settings: {
          enabled: true,
          smtp_host: $("setEmHost").value.trim(),
          smtp_port: parseInt($("setEmPort").value, 10) || 587,
          security: $("setEmSec").value,
          username: $("setEmUser").value.trim(),
          password: $("setEmPass").value,
          from_addr: $("setEmFrom").value.trim(),
          to_addr: $("setEmTo").value.trim(),
        },
      });
      $("emTestResult").textContent = r.message || "Sent!";
      toast("success", r.message || "Test email sent");
    } catch (e) {
      $("emTestResult").textContent = e.message;
      toast("error", e.message);
    }
  });
  $("btnRescueBrowseIso").addEventListener("click", async () => {
    const r = await api("/api/pick/folder", { title: "Output Folder for Rescue ISO" });
    if (r.path) $("rescueIsoDir").value = r.path;
  });
  $("btnRescueBuild").addEventListener("click", async () => {
    const modeEl = document.querySelector('input[name="rescueMode"]:checked');
    const mode = modeEl ? modeEl.value : "usb";
    const usbNum = parseInt($("rescueUsbSelect").value, 10);
    if (mode === "usb" && (Number.isNaN(usbNum) || usbNum < 0)) { toast("error", "Plug in a USB flash drive first."); return; }
    if (mode === "usb" && !confirm("This will ERASE ALL DATA on the selected USB flash drive to make it bootable.\n\nDo you want to continue?")) return;
    try {
      await api("/api/rescue/build", { mode, usb_disk_number: usbNum, dest_iso_dir: $("rescueIsoDir").value.trim() });
      closeModals();
      setRightTab("tasks");
      toast("info", "Rescue media build started — check Task Status.");
    } catch (e) { toast("error", e.message); }
  });
  $("btnFfuBrowseDest").addEventListener("click", async () => {
    const r = await api("/api/pick/folder", { title: "Choose Destination Folder for .ffu Image" });
    if (r.path) $("ffuDestDir").value = r.path;
  });
  $("btnFfuCapture").addEventListener("click", async () => {
    try {
      const snum = parseInt($("ffuSrcDisk").value, 10);
      await api("/api/ffu/capture", { source_disk_number: snum, dest_dir: $("ffuDestDir").value.trim(), name: `Disk${snum + 1}` });
      closeModals(); setRightTab("tasks"); toast("info", "DISM FFU capture started.");
    } catch (e) { toast("error", e.message); }
  });
  $("btnFfuPickFile").addEventListener("click", async () => {
    const r = await api("/api/pick/image", {});
    if (r.path) $("ffuApplyPath").value = r.path;
  });
  $("btnFfuApply").addEventListener("click", async () => {
    const dnum = parseInt($("ffuApplyDisk").value, 10);
    if (Number.isNaN(dnum) || dnum < 0) return;
    if (!confirm("WARNING: Applying an FFU image will ERASE THE ENTIRE destination disk!\n\nDo you want to continue?")) return;
    try {
      await api("/api/ffu/apply", { ffu_path: $("ffuApplyPath").value.trim(), dest_disk_number: dnum, confirm_erase: true });
      closeModals(); setRightTab("tasks"); toast("info", "DISM FFU apply started.");
    } catch (e) { toast("error", e.message); }
  });
  $("btnBurnBrowse").addEventListener("click", async () => {
    const r = await api("/api/pick/image", {});
    if (r.path) $("burnSrcPath").value = r.path;
  });
  $("btnBurnStart").addEventListener("click", async () => {
    try {
      await api("/api/optical/burn", { source_path: $("burnSrcPath").value.trim() });
      closeModals(); setRightTab("tasks"); toast("info", "Optical disc burn started.");
    } catch (e) { toast("error", e.message); }
  });
  $("btnSqlBackup").addEventListener("click", async () => {
    try {
      const r = await api("/api/sql/backup", { server: $("sqlServerInput").value.trim(), database: $("sqlDbInput").value.trim(), dest_bak_path: $("sqlBakInput").value.trim() });
      toast("success", r.message || "SQL backup complete");
    } catch (e) { toast("error", e.message); }
  });

  $("btnCloneStart").addEventListener("click", () => {
    if (!state.clone.plan || !state.clone.plan.ok) return;
    openCloneConfirmPopup("clone");
  });
  $("btnCloneConfirmNo").addEventListener("click", () => openModal("modalClone"));
  $("btnCloneConfirmYes").addEventListener("click", async () => {
    const act = state.clone.confirmAction;
    if (act === "unallocate") {
      try {
        await api("/api/clone/unallocate", { dest_disk_number: state.clone.dstDisk, confirm_erase: true });
        toast("info", "Unallocating destination disk — check Task Status.");
        closeModals();
        setRightTab("tasks");
      } catch (e) {
        openModal("modalClone");
        toast("error", e.message);
      }
      return;
    }
    try {
      await api("/api/clone/start", {
        source_disk_number: state.clone.srcDisk,
        dest_disk_number: state.clone.dstDisk,
        selected_part_ids: state.clone.selectedPartIds,
        mode: state.clone.mode,
        manual_sizes: state.clone.mode === "manual" ? state.clone.manualSizes : null,
        confirm_erase: true,
        options: state.clone.options,
      });
      toast("info", "Disk clone started — check Task Status for live progress.");
      closeModals();
      setRightTab("tasks");
    } catch (e) {
      openModal("modalClone");
      toast("error", e.message);
    }
  });

  // Multi-Folder Modal events
  $("mfBtnRoot").addEventListener("click", () => mfNavigate(""));
  $("mfBtnUp").addEventListener("click", () => mfNavigate(state.mf.parent));
  $("mfBtnOpenExplorer").addEventListener("click", () => state.mf.path && api("/api/open", { path: state.mf.path }));
  $("mfChkSelectAll").addEventListener("change", () => {
    const check = $("mfChkSelectAll").checked;
    $("mfEntriesList").querySelectorAll("input.mf-chk").forEach((c) => {
      c.checked = check;
      if (check) state.mf.selected.set(c.dataset.mfPath, c.dataset.mfKind);
      else state.mf.selected.delete(c.dataset.mfPath);
    });
    syncMfSelectAll();
  });
  $("mfBtnAddQueue").addEventListener("click", () => {
    const items = Array.from(state.mf.selected.entries());
    for (const [p, k] of items) {
      if (!state.queuedItems.find((x) => x.path === p)) state.queuedItems.push({ kind: k, path: p });
    }
    closeModals(); updateSelectionCounters(); renderQueue();
    if (items.length) toast("success", `Added ${items.length} item(s) to queue`);
  });

  $("btnSharedRefresh").addEventListener("click", () => {
    renderSharedDisksTab();
    const s = getActiveSession();
    if (s) loadRemoteShares(s.peer_host, s.peer_port, s.peer_name, false);
    toast("info", "Refreshed shared disks");
  });
  $("btnEnableWebClient").addEventListener("click", async () => {
    $("wcStatusMsg").textContent = "Requesting administrator approval to start Windows WebClient…";
    const r = await api("/api/webclient/enable", {});
    if (!r.ok) { $("wcStatusMsg").textContent = r.error; return; }
    $("wcStatusMsg").textContent = "Starting WebClient… opening Windows File Explorer shortly.";
    setTimeout(async () => {
      const req = state.pendingWebClientReq;
      if (!req) return;
      const retry = await api("/api/open/webdav", req);
      if (retry.ok) { closeModals(); toast("success", `Opened ${retry.path} in Windows Explorer`); }
      else $("wcStatusMsg").textContent = retry.error || "WebClient still starting — click again in a moment.";
    }, 2500);
  });

  // Live 2.5s sync when Shared Disks tab is open so stopped shares vanish instantly!
  setInterval(() => {
    if ($("rtab-shared") && $("rtab-shared").classList.contains("active") && state.remote.host) {
      loadRemoteShares(state.remote.host, state.remote.port, state.remote.peerName, true);
    }
  }, 2500);

  // Shared Disks tab events
  $("btnSharedPickFolders").addEventListener("click", () => openMultiFolderPicker(""));
  $("btnSharedAllRead").addEventListener("click", async () => { const r = await api("/api/shares/all_drives", { access: "read" }); toast("success", `Shared ${r.count} drive(s) (Read-Only)`); });
  $("btnSdLoadPeer").addEventListener("click", () => {
    const raw = $("sdPeerSelect").value;
    if (!raw) return;
    const [host, p] = raw.split(":");
    const peer = (state.data.peers || []).find((x) => x.host === host);
    loadRemoteShares(host, parseInt(p, 10) || 38526, peer ? peer.device_name : host);
  });
  document.querySelectorAll("[data-cmd]").forEach((b) => b.addEventListener("click", () => runCommand(b.dataset.cmd)));
  document.querySelectorAll(".ptab").forEach((b) => b.addEventListener("click", () => setLeftTab(b.dataset.ltab)));
  document.querySelectorAll(".rtab").forEach((b) => b.addEventListener("click", () => setRightTab(b.dataset.rtab)));
  document.querySelectorAll("[data-close-modal]").forEach((b) => b.addEventListener("click", closeModals));
  document.querySelectorAll("[data-copy-el]").forEach((b) => b.addEventListener("click", () => copyText($(b.dataset.copyEl).textContent)));

  $("btnDiskRefresh").addEventListener("click", async () => { await api("/api/disks/refresh", {}); await loadState(); toast("info", "Disks refreshed"); });
  $("btnClearQueue").addEventListener("click", () => { state.checkedPaths.clear(); state.queuedItems = []; state.queueExcluded.clear(); updateSelectionCounters(); renderDisks(); renderQueue(); });
  if ($("btnWebApprove")) $("btnWebApprove").addEventListener("click", async () => {
    const cid = $("webApprovalBar").dataset.clientId || "";
    if (!cid) return;
    await api("/api/webclient/approval/decide", { client_id: cid, approved: true, trust: true });
    toast("success", "Phone approved and remembered.");
  });
  if ($("btnWebDecline")) $("btnWebDecline").addEventListener("click", async () => {
    const cid = $("webApprovalBar").dataset.clientId || "";
    if (!cid) return;
    await api("/api/webclient/approval/decide", { client_id: cid, approved: false, trust: false });
    toast("info", "Phone connection declined.");
  });
  if ($("btnInlineClipSend")) $("btnInlineClipSend").addEventListener("click", async () => {
    const inp = $("inlineClipSend");
    const text = (inp && inp.value.trim()) || "";
    if (!text) return;
    try {
      await api("/api/webclient/send_clipboard", { target_ip: "*", text });
      inp.value = "";
    } catch (e) { toast("error", e.message); }
  });
  if ($("inlineClipSend")) $("inlineClipSend").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("btnInlineClipSend").click();
  });
  if ($("btnNetDiag")) $("btnNetDiag").addEventListener("click", async () => {
    const box = $("netDiagBox");
    box.classList.remove("hidden");
    box.innerHTML = `<span class="muted-inline">Checking Windows Wi-Fi profile &amp; firewall rules…</span>`;
    try {
      const r = await api("/api/system/net_diag", {});
      const profs = (r.profiles || []).map((p) => `${esc(p.name)} (${esc(p.category)})`).join(", ") || "Unknown";
      box.innerHTML = [
        `<div><strong>Profiles:</strong> ${profs}</div>`,
        `<div class="${r.firewall_lan_ok ? "sp-ok" : "sp-err"}">${r.firewall_lan_ok ? "✓" : "✗"} Firewall TCP ${r.share_port}: ${r.firewall_lan_ok ? "Allowed" : "Missing rule"}</div>`,
        `<div class="${r.firewall_disc_ok ? "sp-ok" : "sp-err"}">${r.firewall_disc_ok ? "✓" : "✗"} Firewall UDP ${r.discovery_port}: ${r.firewall_disc_ok ? "Allowed" : "Missing rule"}</div>`,
        ...(r.warnings || []).map((w) => `<div class="muted-inline">• ${esc(w)}</div>`),
        (!r.firewall_lan_ok || !r.firewall_disc_ok) ? `<div style="margin-top:4px;"><button type="button" class="win-btn primary" id="btnDiagFixFw">Allow in Windows Firewall…</button></div>` : "",
      ].join("");
      if ($("btnDiagFixFw")) $("btnDiagFixFw").addEventListener("click", async () => {
        const fr = await api("/api/firewall/allow", {});
        toast(fr.ok ? "success" : "error", fr.message || fr.error);
      });
    } catch (e) {
      box.innerHTML = `<div class="sp-err">${esc(e.message)}</div>`;
    }
  });
  $("btnClearLogs").addEventListener("click", () => api("/api/logs/clear", {}));
  $("btnClearHistory").addEventListener("click", () => api("/api/history/clear", {}));
  $("btnStripDisconnect").addEventListener("click", () => { const s = getActiveSession(); if (s) api("/api/sessions/unpair", { session_id: s.session_id }); });
  $("qrFrame").addEventListener("click", () => loadQr(true));
  $("btnAddShareFolder").addEventListener("click", async () => { const r = await api("/api/pick/folder", { title: "Share Folder via WebDAV" }); if (r.path) await api("/api/shares/add", { path: r.path, access: $("allDrivesAccessSel").value || "read" }); });
  $("btnShareAllAccess").addEventListener("click", async () => {
    const acc = $("allDrivesAccessSel").value || "read";
    const r = await api("/api/shares/all_drives", { access: acc });
    toast("success", `Shared ${r.count} drive(s) with ${acc === "full" ? "Full Access" : acc === "read_write" ? "Read + Write" : "Read-Only"}`);
  });
  $("btnBrowseRemote").addEventListener("click", () => {
    const raw = $("remotePeerSelect").value;
    if (!raw) return;
    const [host, p] = raw.split(":");
    const peer = (state.data.peers || []).find((x) => x.host === host);
    loadRemoteShares(host, parseInt(p, 10) || 38526, peer ? peer.device_name : host);
  });
  $("btnRecvBrowseNow").addEventListener("click", () => {
    closeModals();
    const s = getActiveSession();
    setRightTab("shared");
    if (s) loadRemoteShares(s.peer_host, s.peer_port, s.peer_name);
  });
  $("btnPairConnectIp").addEventListener("click", async () => {
    const host = $("pairManualIp").value.trim();
    if (!host) return;
    try { const r = await api("/api/peer/connect", { host }); startHandshakeWithPeer(r.peer.device_id); } catch (e) { toast("error", e.message); }
  });
  $("btnConnectIpOk").addEventListener("click", async () => {
    const host = $("connectIpInput").value.trim();
    if (!host) return;
    try { const r = await api("/api/peer/connect", { host }); closeModals(); toast("success", `Found ${r.peer.device_name}`); } catch (e) { toast("error", e.message); }
  });
  $("btnHsDecline").addEventListener("click", async () => { if (!state.currentHs) return; const sid = state.currentHs.session_id; closeModals(); await api("/api/handshake/decide", { session_id: sid, accepted: false }); state.currentHs = null; checkModalQueue(); });
  $("btnHsAccept").addEventListener("click", async () => {
    if (!state.currentHs) return;
    const sid = state.currentHs.session_id;
    const roles = [];
    if ($("hsRoleReceive").checked) roles.push("receive");
    if ($("hsRoleBrowse").checked) roles.push("browse");
    if ($("hsRoleSend").checked) roles.push("send");
    closeModals();
    await api("/api/handshake/decide", { session_id: sid, accepted: true, granted_roles: roles });
    state.currentHs = null;
    checkModalQueue();
  });
  $("btnOfferBrowse").addEventListener("click", async () => { const r = await api("/api/pick/folder", { title: "Step 3: Choose Destination Folder" }); if (r.path) applyOfferDestination(r.path); });
  $("btnOfferDecline").addEventListener("click", async () => { if (!state.currentOffer) return; const tid = state.currentOffer.transfer_id; closeModals(); await api("/api/transfer/decide", { transfer_id: tid, accepted: false }); state.currentOffer = null; checkModalQueue(); });
  $("btnOfferAccept").addEventListener("click", async () => {
    if (!state.currentOffer) return;
    const dest = $("offerDestDir").value.trim();
    if (!dest) { toast("error", "Please choose a destination folder first."); return; }
    state.lastReceiveDest = dest;
    const tid = state.currentOffer.transfer_id;
    closeModals();
    await api("/api/transfer/decide", { transfer_id: tid, accepted: true, dest_dir: dest, dest_map: {} });
    state.currentOffer = null;
    setRightTab("tasks");
    checkModalQueue();
  });
  $("btnBrowseRecvDir").addEventListener("click", async () => { const r = await api("/api/pick/folder", { title: "Default Receive Folder" }); if (r.path) $("setReceiveDir").value = r.path; });
  $("btnGenPin").addEventListener("click", () => { $("setPinCode").value = String(Math.floor(100000 + Math.random() * 900000)); });
  $("btnSaveSettings").addEventListener("click", async () => {
    try {
      const defClMode = document.querySelector('input[name="defCloneMode"]:checked');
      await api("/api/settings/update", {
        device_name: $("setDeviceName").value.trim(),
        receive_dir: $("setReceiveDir").value.trim(),
        bind_interface: $("setBindInterface").value,
        share_port: parseInt($("setSharePort").value, 10) || 38526,
        conflict_policy: $("setConflictPolicy").value,
        parallel_transfers: parseInt($("setParallel").value, 10) || 4,
        run_in_background: $("setRunInBg").checked,
        desktop_notifications: $("setDesktopNotify").checked,
        require_dest_confirm: $("setRequireDestConfirm").checked,
        encrypt_transfers: $("setEncrypt").checked,
        require_handshake: $("setRequireHandshake").checked,
        verify_checksum: $("setVerifyChecksum").checked,
        bluetooth_enabled: $("setBtEnabled").checked,
        require_pin: $("setRequirePin").checked,
        pin_code: $("setPinCode").value.trim(),
        qr_dynamic_enabled: $("setQrDynamic").checked,
        qr_embed_pin: $("setQrEmbedPin").checked,
        qr_rotate_seconds: Math.max(10, Math.min(120, parseInt($("setQrRotateSec").value, 10) || 30)),
        require_web_approval: $("setWebApproval") ? $("setWebApproval").checked : false,
        mdns_enabled: $("setMdnsEnabled") ? $("setMdnsEnabled").checked : true,
        https_enabled: $("setHttpsEnabled") ? $("setHttpsEnabled").checked : false,
        clone_defaults: {
          copy_mode: defClMode ? defClMode.value : "intelligent",
          verify_fs: $("setClVerifyFs").checked,
          rapid_delta: $("setClRapidDelta").checked,
          ssd_trim: $("setClSsdTrim").checked,
          power_action_enabled: $("setClPowerEn").checked,
          power_action: $("setClPowerAct").value,
        },
        backup_defaults: {
          compression: $("setBkComp").value,
          copy_mode: $("setBkCopyMode").value,
          split_size_mb: Math.max(0, parseInt($("setBkSplitMb").value, 10) || 0),
          filename_prefix: $("setBkPrefix").value.trim() || "{HOST}-{DATE}-{IMAGEID}",
          retention_full_keep: Math.max(0, parseInt($("setBkKeepN").value, 10) || 0),
          retention_auto_purge_gb: Math.max(0, parseInt($("setBkPurgeGb").value, 10) || 0),
          rate_limit_enabled: $("setBkRateEn").checked,
          rate_limit_mbps: Math.max(1, parseInt($("setBkRateMbps").value, 10) || 500),
          comments: $("setBkComments").value,
          auto_verify: $("setBkAutoVerify").checked,
          verify_fs: $("setBkVerifyFs").checked,
          power_action_enabled: $("setBkPowerEn").checked,
          power_action: $("setBkPowerAct").value,
        },
        email_settings: {
          enabled: $("setEmEnabled").checked,
          smtp_host: $("setEmHost").value.trim(),
          smtp_port: parseInt($("setEmPort").value, 10) || 587,
          security: $("setEmSec").value,
          username: $("setEmUser").value.trim(),
          password: $("setEmPass").value,
          from_addr: $("setEmFrom").value.trim(),
          to_addr: $("setEmTo").value.trim(),
          send_on_success: $("setEmOnOk").checked,
          send_on_failure: $("setEmOnFail").checked,
        },
      });
      closeModals();
      await loadState();
      loadQr(false);
      toast("success", "Defaults saved");
    } catch (e) { toast("error", e.message); }
  });

  loadState().then(() => { connectEvents(); loadQr(); }).catch((e) => toast("error", e.message));
})();
