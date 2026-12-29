(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  let pin = new URLSearchParams(location.search).get("pin") || localStorage.getItem("copyfi_pin") || "";
  let curShare = null;
  let curPath = "";

  function fmtBytes(n) {
    let v = Math.max(0, Number(n || 0));
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(1)} ${u[i]}`;
  }

  function hdrs(extra = {}) {
    const h = { ...extra };
    if (pin) h["X-CopyFi-PIN"] = pin;
    return h;
  }

  async function init() {
    $("senderName").value = localStorage.getItem("copyfi_sender_name") || "Web Device";
    $("senderName").addEventListener("change", () => localStorage.setItem("copyfi_sender_name", $("senderName").value.trim()));
    try {
      const res = await fetch("/api/info", { headers: hdrs() });
      const info = await res.json();
      $("hostName").textContent = `${info.device_name} · ${info.host}:${info.share_port}`;
      if (info.require_pin && !info.pin_ok) {
        $("pinCard").classList.remove("hidden");
        $("mainPanels").classList.add("hidden");
      } else {
        $("pinCard").classList.add("hidden");
        $("mainPanels").classList.remove("hidden");
        await loadShares();
      }
    } catch (err) {
      $("hostName").textContent = "Offline / unreachable";
    }
  }

  async function unlockPin() {
    const val = $("pinInput").value.trim();
    if (!val) return;
    const res = await fetch("/api/pin/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: val }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      $("pinErr").textContent = data.error || "Incorrect PIN";
      $("pinErr").classList.remove("hidden");
      return;
    }
    pin = val;
    localStorage.setItem("copyfi_pin", val);
    $("pinErr").classList.add("hidden");
    $("pinCard").classList.add("hidden");
    $("mainPanels").classList.remove("hidden");
    await loadShares();
  }

  async function uploadFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const msg = $("uploadMsg");
    msg.classList.add("hidden");
    msg.classList.remove("err");
    $("uploadBox").classList.remove("hidden");
    $("uploadLabel").textContent = "Waiting for PC to accept…";
    $("uploadPct").textContent = "0%";
    $("uploadFill").style.width = "0%";
    $("uploadStats").textContent = `${files.length} file(s)`;

    const meta = files.map((f) => ({
      name: f.name,
      rel_path: f.webkitRelativePath || f.name,
      size: f.size,
    }));
    const totalBytes = meta.reduce((acc, f) => acc + f.size, 0);

    let tid = "";
    try {
      const offerRes = await fetch("/api/transfer/offer", {
        method: "POST",
        headers: hdrs({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          sender_name: $("senderName").value.trim() || "Web Device",
          via_web: true,
          files: meta,
          total_bytes: totalBytes,
        }),
      });
      const offerData = await offerRes.json();
      if (!offerRes.ok) throw new Error(offerData.error || "Offer failed");
      if (!offerData.accepted) throw new Error(offerData.reason || "Transfer declined on PC");
      tid = offerData.transfer_id;

      let sentBefore = 0;
      const t0 = Date.now();
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const rel = meta[i].rel_path;
        await new Promise((resolve, reject) => {
          const xhr = new XMLHttpRequest();
          const qs = new URLSearchParams({ relpath: rel, size: String(f.size) });
          xhr.open("POST", `/api/transfer/upload/${encodeURIComponent(tid)}?${qs}`);
          xhr.setRequestHeader("Content-Type", "application/octet-stream");
          if (pin) xhr.setRequestHeader("X-CopyFi-PIN", pin);
          xhr.upload.onprogress = (ev) => {
            const loaded = sentBefore + (ev.loaded || 0);
            const pct = totalBytes > 0 ? Math.min(100, Math.round((loaded / totalBytes) * 100)) : 100;
            const elapsed = Math.max(0.1, (Date.now() - t0) / 1000);
            const spd = loaded / elapsed;
            $("uploadLabel").textContent = `Sending ${i + 1}/${files.length}: ${f.name}`;
            $("uploadPct").textContent = `${pct}%`;
            $("uploadFill").style.width = `${pct}%`;
            $("uploadStats").textContent = `${fmtBytes(loaded)} / ${fmtBytes(totalBytes)} · ${fmtBytes(spd)}/s`;
          };
          xhr.onload = () => {
            if (xhr.status >= 200 && xhr.status < 300) resolve();
            else reject(new Error(`Upload failed (${xhr.status})`));
          };
          xhr.onerror = () => reject(new Error("Network error during upload"));
          xhr.send(f);
        });
        sentBefore += f.size;
      }

      await fetch(`/api/transfer/complete/${encodeURIComponent(tid)}`, {
        method: "POST",
        headers: hdrs({ "Content-Type": "application/json" }),
        body: "{}",
      });
      $("uploadFill").style.width = "100%";
      $("uploadPct").textContent = "100%";
      $("uploadLabel").textContent = "Done!";
      msg.textContent = `Sent ${files.length} file(s) (${fmtBytes(totalBytes)}) successfully!`;
      msg.classList.remove("hidden");
    } catch (err) {
      msg.textContent = err.message;
      msg.classList.add("err");
      msg.classList.remove("hidden");
      $("uploadLabel").textContent = "Stopped";
    }
  }

  async function sendClipboard() {
    const text = $("clipText").value.trim();
    const msg = $("clipMsg");
    if (!text) return;
    msg.classList.add("hidden");
    msg.classList.remove("err");
    try {
      const res = await fetch("/api/clipboard/receive", {
        method: "POST",
        headers: hdrs({ "Content-Type": "application/json" }),
        body: JSON.stringify({ text, sender_name: $("senderName").value.trim() || "Web Device", via_web: true }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to send");
      $("clipText").value = "";
      msg.textContent = "Sent to PC clipboard inbox!";
      msg.classList.remove("hidden");
    } catch (err) {
      msg.textContent = err.message;
      msg.classList.add("err");
      msg.classList.remove("hidden");
    }
  }

  function pinQs() {
    return pin ? `&pin=${encodeURIComponent(pin)}` : "";
  }

  async function loadShares() {
    curShare = null;
    curPath = "";
    const area = $("sharesArea");
    const res = await fetch("/api/shares", { headers: hdrs() });
    if (res.status === 401) { init(); return; }
    const data = await res.json();
    const shares = data.shares || [];
    if (!shares.length) {
      area.innerHTML = `<p class="muted">No files, folders, or drives are currently shared on the PC.</p>`;
      return;
    }
    area.innerHTML = shares.map((s) => `
      <div class="entry">
        <button class="entry-name" data-sid="${esc(s.id)}" data-sname="${esc(s.name)}" data-skind="${esc(s.kind)}">
          <span>${s.kind === "drive" ? "💾" : s.kind === "file" ? "📄" : "📁"}</span>
          <span>${esc(s.name)}</span>
        </button>
        <div class="entry-acts">
          ${s.kind === "file"
            ? `<a class="btn tiny primary" href="/api/shares/${encodeURIComponent(s.id)}/file?path=${pinQs()}">Download</a>`
            : `<a class="btn tiny soft" href="/api/shares/${encodeURIComponent(s.id)}/zip?path=${pinQs()}">ZIP</a>`}
        </div>
      </div>`).join("");
    area.querySelectorAll("button[data-sid]").forEach((b) => {
      b.addEventListener("click", () => {
        if (b.dataset.skind === "file") {
          location.href = `/api/shares/${encodeURIComponent(b.dataset.sid)}/file?path=${pinQs()}`;
        } else {
          openFolder(b.dataset.sid, b.dataset.sname, "");
        }
      });
    });
  }

  async function openFolder(shareId, shareName, path) {
    curShare = { id: shareId, name: shareName };
    curPath = path;
    const area = $("sharesArea");
    const qs = new URLSearchParams({ path });
    const res = await fetch(`/api/shares/${encodeURIComponent(shareId)}/list?${qs}`, { headers: hdrs() });
    const data = await res.json();
    if (!res.ok) {
      area.innerHTML = `<p class="err-msg">${esc(data.error || "Unable to open folder")}</p><button class="btn tiny ghost" id="btnBackShares">Back</button>`;
      $("btnBackShares").addEventListener("click", loadShares);
      return;
    }

    const parts = path ? path.split("/").filter(Boolean) : [];
    const crumbs = [`<button class="btn tiny ghost" data-c="ROOT">All</button>`, `<button class="btn tiny ghost" data-c="">${esc(shareName)}</button>`];
    parts.forEach((seg, i) => {
      crumbs.push(`<button class="btn tiny ghost" data-c="${esc(parts.slice(0, i + 1).join("/"))}">${esc(seg)}</button>`);
    });

    const uploadHtml = data.allow_upload
      ? `<label class="btn tiny primary" style="margin-bottom:10px;">Upload Here<input type="file" id="shareUploadInput" multiple hidden /></label>`
      : "";

    const rows = (data.entries || []).map((e) => {
      const encPath = encodeURIComponent(e.path);
      return `
        <div class="entry">
          <button class="entry-name" data-epath="${esc(e.path)}" data-isdir="${e.is_dir ? "1" : "0"}">
            <span>${e.is_dir ? "📁" : "📄"}</span>
            <span>${esc(e.name)}</span>
          </button>
          <span class="entry-meta">${e.is_dir ? "" : fmtBytes(e.size)}</span>
          <div class="entry-acts">
            ${e.is_dir
              ? `<a class="btn tiny soft" href="/api/shares/${encodeURIComponent(shareId)}/zip?path=${encPath}${pinQs()}">ZIP</a>`
              : `<a class="btn tiny primary" href="/api/shares/${encodeURIComponent(shareId)}/file?path=${encPath}${pinQs()}">Get</a>`}
          </div>
        </div>`;
    }).join("") || `<p class="muted">This folder is empty.</p>`;

    area.innerHTML = `<div class="crumbs">${crumbs.join("")}</div>${uploadHtml}${rows}`;
    area.querySelectorAll("button[data-c]").forEach((b) => {
      b.addEventListener("click", () => {
        if (b.dataset.c === "ROOT") loadShares();
        else openFolder(shareId, shareName, b.dataset.c);
      });
    });
    area.querySelectorAll("button[data-epath]").forEach((b) => {
      b.addEventListener("click", () => {
        if (b.dataset.isdir === "1") openFolder(shareId, shareName, b.dataset.epath);
        else location.href = `/api/shares/${encodeURIComponent(shareId)}/file?path=${encodeURIComponent(b.dataset.epath)}${pinQs()}`;
      });
    });
    const up = $("shareUploadInput");
    if (up) {
      up.addEventListener("change", async () => {
        for (const f of Array.from(up.files || [])) {
          const uq = new URLSearchParams({ path, name: f.name });
          await fetch(`/api/shares/${encodeURIComponent(shareId)}/upload?${uq}`, {
            method: "POST",
            headers: hdrs({ "Content-Type": "application/octet-stream" }),
            body: f,
          });
        }
        openFolder(shareId, shareName, path);
      });
    }
  }

  // Events
  $("btnPinUnlock").addEventListener("click", unlockPin);
  $("pinInput").addEventListener("keydown", (e) => e.key === "Enter" && unlockPin());
  $("fileInput").addEventListener("change", (e) => uploadFiles(e.target.files));
  $("folderInput").addEventListener("change", (e) => uploadFiles(e.target.files));
  $("btnSendClip").addEventListener("click", sendClipboard);
  $("btnRefreshShares").addEventListener("click", () => curShare ? openFolder(curShare.id, curShare.name, curPath) : loadShares());

  const dz = $("dropZone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("drag");
    uploadFiles(e.dataTransfer.files);
  });

  init();
})();
