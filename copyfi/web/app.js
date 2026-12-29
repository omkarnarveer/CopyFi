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
    pendingWebClientReq: null,
    remote: { host: "", port: 38526, peerName: "", shareId: "", shareName: "", path: "", shares: [], entries: [] },
    logs: [],
    ctxTargetPaths: [],
    ctxPrimaryPath: "",
    mf: { path: "", parent: "", selected: new Map() },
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
    if (tab === "explorer") loadQr();
    if (tab === "shared") autoLoadActivePeerShares(true);
    if (tab === "queue") renderQueue();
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
    $("sbEnc").textContent = (config.encrypt_transfers && system.enc_supported) ? "Encryption: AES-256-GCM" : "Auth: HMAC-SHA256";
    const btNames = { ready: "Ready", disabled: "Off", "no-adapter": "No Adapter", "radio-off": "Radio Off", standby: "Wizard Mode", unsupported: "Unsupported" };
    $("sbBt").textContent = `Bluetooth: ${btNames[bluetooth.status] || bluetooth.status}`;
    $("btStateNote").textContent = bluetooth.error ? `(${bluetooth.error})` : `(${btNames[bluetooth.status] || "OK"})`;
    $("sbData").textContent = `Data: ${system.data_dir}`;

    $("qrUrlText").textContent = network.web_url;
    $("davWinUrl").textContent = network.webdav_url;
    $("davMacUrl").textContent = network.webdav_url;
    $("davLinuxUrl").textContent = network.webdav_linux;

    const activeSess = getActiveSession();
    if (activeSess) {
      $("connDot").className = "conn-dot on";
      $("connTitle").textContent = `Connected: ${activeSess.peer_name} (${activeSess.peer_host})`;
      $("connSub").textContent = `Code ${activeSess.sas_code} · ${activeSess.encrypted ? "AES-256-GCM" : "HMAC"} · ${(activeSess.roles || []).join(", ")}`;
      $("btnStripPair").classList.add("hidden");
      $("connPairedActs").classList.remove("hidden");
    } else {
      $("connDot").className = "conn-dot off";
      $("connTitle").textContent = "Step 1: Not Paired";
      $("connSub").textContent = "Acquire pairing & connection before sharing or receiving";
      $("btnStripPair").classList.remove("hidden");
      $("connPairedActs").classList.add("hidden");
    }

    const resCount = state.resumableTransfers.size;
    $("recoveryBar").classList.toggle("hidden", resCount === 0);
    $("recoveryText").textContent = `${resCount} paused / interrupted transfer(s) found — resume from exact byte offset.`;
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
            <button class="disk-action-link" data-share-disk="${d.disk_number}">Send this disk…</button>
            <button class="disk-action-link" data-copy-disk="${d.disk_number}">Copy drive to destination…</button>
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
            <button class="disk-action-link" data-cmd-inline="add-files">Add Files…</button>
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

    box.querySelectorAll("button[data-share-disk]").forEach((b) => {
      b.addEventListener("click", () => {
        const dn = Number(b.dataset.shareDisk);
        const disk = disks.find((d) => d.disk_number === dn);
        if (!disk) return;
        for (const p of disk.partitions || []) if (p.shareable) state.checkedPaths.add(p.path);
        updateSelectionCounters();
        renderDisks();
        renderQueue();
        runCommand("share");
      });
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
    box.querySelectorAll("button[data-copy-disk]").forEach((b) => {
      b.addEventListener("click", async () => {
        const dn = Number(b.dataset.copyDisk);
        const disk = disks.find((d) => d.disk_number === dn);
        if (!disk) return;
        const paths = (disk.partitions || []).filter((p) => p.shareable).map((p) => p.path);
        if (paths.length) await runLocalCopy(paths);
      });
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
        showDiskContextMenu(e.clientX, e.clientY);
      });
    });

    updateSelectionCounters();
  }

  function updateSelectionCounters() {
    const total = getAllSelectedPaths().length;
    $("checkedCount").textContent = String(total);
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
    const sessions = state.data.paired_sessions || [];
    const bt = (state.data.bluetooth && state.data.bluetooth.devices) || [];
    const activeId = (getActiveSession() || {}).session_id || "";
    $("miniPeerCount").textContent = String(peers.length + bt.length);

    const findSess = (p) => sessions.find((s) => s.peer_id === p.device_id || (s.peer_host === p.host && Number(s.peer_port) === Number(p.share_port)));

    // Network tab LAN table
    $("lanPeersTbody").innerHTML = peers.length ? peers.map((p) => {
      const s = findSess(p);
      return `<tr>
        <td><strong>${esc(p.device_name)}</strong></td>
        <td><code>${esc(p.host)}:${esc(p.share_port)}</code></td>
        <td>${s ? `<span class="tag ok">Paired (${esc(s.sas_code)})</span>` : `<span class="tag warn">Not paired</span>`}</td>
        <td>
          ${s
            ? `<button class="win-btn ${s.session_id === activeId ? "primary" : ""}" data-use-sess="${esc(s.session_id)}">${s.session_id === activeId ? "Active" : "Select"}</button> <button class="win-btn danger" data-unpair="${esc(s.session_id)}">Unpair</button>`
            : `<button class="win-btn primary" data-pair-peer="${esc(p.device_id)}">Pair &amp; Connect</button>`}
        </td>
      </tr>`;
    }).join("") : `<tr><td colspan="4" class="muted-inline" style="text-align:center;padding:14px;">No CopyFi devices discovered yet. Open CopyFi on the other PC, click <strong>Scan Network</strong>, or use <strong>Connect IP…</strong>.</td></tr>`;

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

    // Left Devices tab compact list
    $("leftDevicesList").innerHTML = [
      ...peers.map((p) => {
        const s = findSess(p);
        return `<div class="c-item">
          <div class="c-item-top"><span>${esc(p.device_name)}</span>${s ? `<span class="tag ok">Paired</span>` : `<span class="tag warn">Unpaired</span>`}</div>
          <div class="c-item-sub">${esc(p.host)}:${esc(p.share_port)}</div>
          ${s ? `<button class="win-btn" data-use-sess="${esc(s.session_id)}">Use</button> <button class="win-btn danger" data-unpair="${esc(s.session_id)}">Unpair</button>` : `<button class="win-btn primary" data-pair-peer="${esc(p.device_id)}">Pair</button>`}
        </div>`;
      }),
      ...bt.map((d) => `<div class="c-item"><div class="c-item-top"><span>${esc(d.name)}</span><span class="tag">BT</span></div><div class="c-item-sub">${esc(d.address)}</div></div>`),
    ].join("") || `<div class="muted-inline">No devices found yet.</div>`;

    document.querySelectorAll("button[data-pair-peer]").forEach((b) => b.addEventListener("click", () => startHandshakeWithPeer(b.dataset.pairPeer)));
    document.querySelectorAll("button[data-use-sess]").forEach((b) => b.addEventListener("click", async () => {
      await api("/api/session/select", { session_id: b.dataset.useSess });
      await loadState();
    }));
    document.querySelectorAll("button[data-unpair]").forEach((b) => b.addEventListener("click", () => api("/api/sessions/unpair", { session_id: b.dataset.unpair })));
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
      setRightTab("explorer");
      openRemoteFolder(b.dataset.rsdOpen, b.dataset.rsdName, "");
    }));
    box.querySelectorAll("button[data-rsd-copy]").forEach((b) => b.addEventListener("click", () => pullWithDestPicker(b.dataset.rsdCopy, b.dataset.rsdName, "")));
    box.querySelectorAll("button[data-rsd-url]").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.rsdUrl)));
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
    renderMfDrivesBar();
    await mfNavigate(startPath);
    renderMfSelected();
    openModal("modalMultiFolder");
  }
  function renderMfDrivesBar() {
    const drives = ((state.data && state.data.drives) || []).filter((d) => d.ready);
    $("mfDrivesBar").innerHTML = drives.map((d) => `<button class="qd-btn" data-mf-drv="${esc(d.path)}">${esc(d.name)}</button>`).join("");
    $("mfDrivesBar").querySelectorAll("button[data-mf-drv]").forEach((b) => b.addEventListener("click", () => mfNavigate(b.dataset.mfDrv)));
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
        renderMfSelected();
      }));
      $("mfEntriesList").querySelectorAll("button[data-mf-open]").forEach((b) => b.addEventListener("click", () => {
        if (b.dataset.mfDir === "1") mfNavigate(b.dataset.mfOpen);
      }));
    } catch (e) { toast("error", e.message); }
  }
  function renderMfSelected() {
    $("mfSelCount").textContent = String(state.mf.selected.size);
    const items = Array.from(state.mf.selected.entries());
    $("mfSelChips").innerHTML = items.map(([p, k]) => `<span class="mf-chip" title="${esc(p)}"><span>${k === "Folder" ? "📁" : k === "Drive" ? "💾" : "📄"} ${esc(p)}</span><button data-mf-un="${esc(p)}">×</button></span>`).join("") || `<span class="muted-inline">Check one or more folders/files above (even across different drives!).</span>`;
    $("mfSelChips").querySelectorAll("button[data-mf-un]").forEach((b) => b.addEventListener("click", () => {
      state.mf.selected.delete(b.dataset.mfUn);
      renderMfSelected();
      $("mfEntriesList").querySelectorAll("input.mf-chk").forEach((c) => { if (c.dataset.mfPath === b.dataset.mfUn) c.checked = false; });
    }));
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
      return `<div class="t-card active">
        <div class="t-top">
          <span><strong>${t.direction === "incoming" ? "Receiving from" : "Sending to"} ${esc(t.peer_name || t.peer_host)}</strong> <span class="tag blue">${pct}%</span> ${t.encrypted ? `<span class="tag ok">AES-256-GCM</span>` : ""}</span>
          <div class="inline-row"><button class="win-btn" data-pause="${esc(t.transfer_id)}">Pause</button><button class="win-btn danger" data-cancel="${esc(t.transfer_id)}">Cancel</button></div>
        </div>
        <div class="t-sub">${esc(t.current_file || t.status)}</div>
        <div class="pbar"><div class="pfill" style="width:${pct}%"></div></div>
        <div class="t-stats"><span>${fmtSize(t.bytes_done)} / ${fmtSize(t.total_bytes)} (${t.files_done || 0}/${t.file_count || 1})</span><span>${fmtSpeed(t.speed)} · ETA ${fmtEta(t.eta)}</span></div>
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
    $("logsList").innerHTML = state.logs.map((l) => `<div class="log-row ${esc(l.level)}">[${fmtTime(l.ts)}] ${esc(l.message)}</div>`).join("") || `<div class="muted-inline">No events logged yet.</div>`;
  }

  // Strict 4-Step Workflow Commands
  function openPairModal() {
    const peers = state.data.peers || [];
    $("pairDeviceList").innerHTML = peers.length ? peers.map((p) => `
      <div class="pair-row">
        <div><strong>${esc(p.device_name)}</strong> <span class="muted-inline">(${esc(p.host)}:${esc(p.share_port)})</span></div>
        <button class="win-btn primary" data-do-pair="${esc(p.device_id)}">Pair &amp; Connect</button>
      </div>`).join("") : `<div class="muted-inline" style="padding:10px;text-align:center;">No peers discovered yet. Enter IP above or click <strong>Scan</strong>.</div>`;
    $("pairDeviceList").querySelectorAll("button[data-do-pair]").forEach((b) => b.addEventListener("click", () => startHandshakeWithPeer(b.dataset.doPair)));
    openModal("modalPairSelect");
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

  async function startShareFlow() {
    const sess = getActiveSession();
    if (!sess) {
      toast("info", "Step 1 required: Please pair & connect with a device first.");
      openPairModal();
      return;
    }
    const paths = getAllSelectedPaths();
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

  function showNextOffer() {
    if (!state.pendingOffers.length) { state.currentOffer = null; return; }
    const o = state.pendingOffers[0];
    state.currentOffer = o;
    const defaultDir = (state.data && state.data.config.receive_dir) || "";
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
      $("offerDestDir").value = b.dataset.qdAll;
      for (const g of groups) state.offerDestMap[g.root] = b.dataset.qdAll;
      renderOfferGroups();
      refreshOfferFreeSpaces();
    }));

    function renderOfferGroups() {
      const gb = $("offerGroupsBox");
      gb.innerHTML = groups.map((g, idx) => {
        const treeHtml = renderTreeHtml(g.tree);
        return `<div class="og-card">
          <div class="og-top">
            <span><strong>${g.is_dir ? "📁" : "📄"} ${esc(g.root)}</strong> <span class="tag blue">${g.file_count} file(s) · ${fmtSize(g.total_bytes)}</span></span>
          </div>
          ${treeHtml ? `<div class="og-tree">${treeHtml}</div>` : ""}
          <div class="inline-row">
            <span class="muted-inline">Save to:</span>
            <input type="text" class="win-input og-dest-inp" data-og-root="${esc(g.root)}" value="${esc(state.offerDestMap[g.root] || defaultDir)}" style="flex:1;" />
            <button type="button" class="win-btn" data-og-browse="${esc(g.root)}">Browse…</button>
            ${drives.slice(0, 4).map((d) => `<button type="button" class="qd-btn" data-og-drv="${esc(d.path)}CopyFi" data-og-root="${esc(g.root)}">${esc(d.letter)}:</button>`).join("")}
          </div>
        </div>`;
      }).join("");
      gb.querySelectorAll("input.og-dest-inp").forEach((inp) => inp.addEventListener("input", () => {
        state.offerDestMap[inp.dataset.ogRoot] = inp.value.trim();
        refreshOfferFreeSpaces();
      }));
      gb.querySelectorAll("button[data-og-browse]").forEach((b) => b.addEventListener("click", async () => {
        const r = await api("/api/pick/folder", { title: `Destination for "${b.dataset.ogBrowse}"` });
        if (r.path) { state.offerDestMap[b.dataset.ogBrowse] = r.path; renderOfferGroups(); refreshOfferFreeSpaces(); }
      }));
      gb.querySelectorAll("button[data-og-drv]").forEach((b) => b.addEventListener("click", () => {
        state.offerDestMap[b.dataset.ogRoot] = b.dataset.ogDrv;
        renderOfferGroups();
        refreshOfferFreeSpaces();
      }));
    }

    renderOfferGroups();
    $("btnOfferApplyAll").onclick = () => {
      const v = $("offerDestDir").value.trim();
      for (const g of groups) state.offerDestMap[g.root] = v;
      renderOfferGroups();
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
    $("setBindInterface").innerHTML = `<option value="auto">Auto (Best Wi-Fi/LAN)</option>` + (state.data.network.interfaces || []).map((i) => `<option value="${esc(i.ip)}">${esc(i.name)} — ${esc(i.ip)}</option>`).join("");
    $("setBindInterface").value = c.bind_interface || "auto";
    openModal("modalSettings");
  }

  async function loadQr() {
    const inc = $("chkQrIncludePin").checked ? "1" : "0";
    try { $("qrFrame").innerHTML = await (await fetch(`/api/qr?pin=${inc}&t=${Date.now()}`)).text(); } catch { $("qrFrame").textContent = "QR unavailable"; }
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
    else if (cmd === "open-recv") api("/api/open", { path: state.data.config.receive_dir });
    else if (cmd === "open-data") api("/api/open", { path: state.data.system.data_dir });
    else if (cmd === "tab-disks") setRightTab("disks");
    else if (cmd === "tab-shared") setRightTab("shared");
    else if (cmd === "tab-queue") setRightTab("queue");
    else if (cmd === "tab-network") setRightTab("network");
    else if (cmd === "tab-explorer") setRightTab("explorer");
    else if (cmd === "tab-tasks") setRightTab("tasks");
    else if (cmd === "scan-lan") { await api("/api/scan/lan", {}); toast("info", "Scanning Wi-Fi / LAN…"); }
    else if (cmd === "scan-bt") { await api("/api/scan/bluetooth", { inquiry: true }); toast("info", "Scanning Bluetooth…"); }
    else if (cmd === "bt-send") api("/api/bluetooth/wizard/send", {});
    else if (cmd === "bt-recv") api("/api/bluetooth/wizard/receive", {});
    else if (cmd === "connect-ip") { $("connectIpInput").value = ""; openModal("modalIp"); setTimeout(() => $("connectIpInput").focus(), 40); }
    else if (cmd === "firewall") { const r = await api("/api/firewall/allow", {}); toast(r.ok ? "success" : "error", r.message || r.error); }
    else if (cmd === "defaults") openSettingsModal();
    else if (cmd === "about") openModal("modalAbout");
    else if (cmd === "share-all-drives") { const r = await api("/api/shares/all_drives", { access: "read" }); toast("success", `Shared ${r.count} drive(s) via WebDAV (Read-Only)`); }
    else if (cmd === "resume-all") { const r = await api("/api/transfer/resume_all", {}); toast("info", `Resumed ${r.started} transfer(s)`); setRightTab("tasks"); }
    else if (cmd === "exit-app") { await api("/api/app/exit", {}); }
  }

  // SSE Realtime
  function connectEvents() {
    const es = new EventSource("/api/events");
    es.addEventListener("peers", (e) => { if (!state.data) return; state.data.peers = JSON.parse(e.data).peers || []; renderDevices(); });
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
    es.addEventListener("transfer_update", (e) => { const t = JSON.parse(e.data); state.resumableTransfers.delete(t.transfer_id); state.activeTransfers.set(t.transfer_id, t); renderTasks(); renderHeader(); });
    es.addEventListener("transfer_paused", (e) => { const t = JSON.parse(e.data); state.activeTransfers.delete(t.transfer_id); state.resumableTransfers.set(t.transfer_id, t); renderTasks(); renderHeader(); });
    es.addEventListener("transfer_done", (e) => { const t = JSON.parse(e.data); state.activeTransfers.delete(t.transfer_id); state.resumableTransfers.delete(t.transfer_id); if (state.data) state.data.transfers.history.unshift(t); renderTasks(); renderHeader(); });
    es.addEventListener("clipboard", (e) => { if (!state.data) return; state.data.clipboard.unshift(JSON.parse(e.data)); renderExplorerTab(); });
    es.addEventListener("log", (e) => { state.logs.unshift(JSON.parse(e.data)); state.logs = state.logs.slice(0, 300); renderLogs(); });
    es.addEventListener("logs_cleared", () => { state.logs = []; renderLogs(); });
    es.addEventListener("history_cleared", () => { if (state.data) state.data.transfers.history = []; renderTasks(); });
    es.addEventListener("toast", (e) => { const t = JSON.parse(e.data); toast(t.level, t.message); });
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

  // Multi-Folder Modal events
  $("mfBtnRoot").addEventListener("click", () => mfNavigate(""));
  $("mfBtnUp").addEventListener("click", () => mfNavigate(state.mf.parent));
  $("mfBtnOpenExplorer").addEventListener("click", () => state.mf.path && api("/api/open", { path: state.mf.path }));
  $("mfBtnClearSel").addEventListener("click", () => { state.mf.selected.clear(); renderMfSelected(); $("mfEntriesList").querySelectorAll("input.mf-chk").forEach((c) => { c.checked = false; }); });
  $("mfBtnAddQueue").addEventListener("click", () => {
    const items = Array.from(state.mf.selected.entries());
    for (const [p, k] of items) {
      if (!state.queuedItems.find((x) => x.path === p)) state.queuedItems.push({ kind: k, path: p });
    }
    closeModals(); updateSelectionCounters(); renderQueue();
    if (items.length) toast("success", `Added ${items.length} item(s) to queue`);
  });
  $("mfBtnShareNet").addEventListener("click", async () => {
    const acc = $("mfShareAccess").value || "read";
    const items = Array.from(state.mf.selected.keys());
    for (const p of items) { try { await api("/api/shares/add", { path: p, access: acc }); } catch (e) { toast("error", e.message); } }
    closeModals();
    if (items.length) { toast("success", `Shared ${items.length} item(s) on network`); setRightTab("shared"); }
  });
  $("mfBtnCopyLocal").addEventListener("click", async () => {
    const items = Array.from(state.mf.selected.keys());
    closeModals();
    await runLocalCopy(items);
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
  $("btnClearLogs").addEventListener("click", () => api("/api/logs/clear", {}));
  $("btnClearHistory").addEventListener("click", () => api("/api/history/clear", {}));
  $("btnStripDisconnect").addEventListener("click", () => { const s = getActiveSession(); if (s) api("/api/sessions/unpair", { session_id: s.session_id }); });
  $("chkQrIncludePin").addEventListener("change", loadQr);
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
    setRightTab("explorer");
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
  $("btnOfferBrowse").addEventListener("click", async () => { const r = await api("/api/pick/folder", { title: "Step 3: Choose Destination Folder" }); if (r.path) $("offerDestDir").value = r.path; });
  $("btnOfferDecline").addEventListener("click", async () => { if (!state.currentOffer) return; const tid = state.currentOffer.transfer_id; closeModals(); await api("/api/transfer/decide", { transfer_id: tid, accepted: false }); state.currentOffer = null; checkModalQueue(); });
  $("btnOfferAccept").addEventListener("click", async () => {
    if (!state.currentOffer) return;
    const dest = $("offerDestDir").value.trim();
    if (!dest && !Object.values(state.offerDestMap || {}).some(Boolean)) { toast("error", "Please choose destination folder(s) first."); return; }
    const tid = state.currentOffer.transfer_id;
    const dmap = { ...state.offerDestMap };
    closeModals();
    await api("/api/transfer/decide", { transfer_id: tid, accepted: true, dest_dir: dest, dest_map: dmap });
    state.currentOffer = null;
    setRightTab("tasks");
    checkModalQueue();
  });
  $("btnBrowseRecvDir").addEventListener("click", async () => { const r = await api("/api/pick/folder", { title: "Default Receive Folder" }); if (r.path) $("setReceiveDir").value = r.path; });
  $("btnGenPin").addEventListener("click", () => { $("setPinCode").value = String(Math.floor(100000 + Math.random() * 900000)); });
  $("btnSaveSettings").addEventListener("click", async () => {
    try {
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
      });
      closeModals();
      await loadState();
      toast("success", "Defaults saved");
    } catch (e) { toast("error", e.message); }
  });

  loadState().then(() => { connectEvents(); loadQr(); }).catch((e) => toast("error", e.message));
})();
