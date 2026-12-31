(() => {
  "use strict";

  const CHUNK_SIZE = 2 * 1024 * 1024;
  const PARALLEL_CHUNKS = 3;
  const MAX_CHUNK_RETRIES = 8;
  const CHUNK_TIMEOUT_MS = 45000;
  const THUMB_MAX_BYTES = 15 * 1024 * 1024;

  class UiFormatter {
    static el(id) {
      return document.getElementById(id);
    }

    static esc(value) {
      return String(value ?? "").replace(/[&<>"']/g, (c) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      }[c]));
    }

    static bytes(n) {
      let v = Math.max(0, Number(n || 0));
      const units = ["B", "KB", "MB", "GB", "TB"];
      let i = 0;
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(1)} ${units[i]}`;
    }

    static time(ts) {
      if (!ts) return "";
      return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    }

    static detectDeviceName() {
      const ua = navigator.userAgent || "";
      if (/iPad/i.test(ua)) return "iPad";
      if (/iPhone/i.test(ua)) return "iPhone";
      if (/Android/i.test(ua)) return "Android Phone";
      if (/Macintosh/i.test(ua)) return "Mac Browser";
      if (/Windows/i.test(ua)) return "Windows Browser";
      return "Web Device";
    }

    static previewKind(name) {
      const ext = (String(name || "").split(".").pop() || "").toLowerCase();
      if (["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg"].includes(ext)) return "image";
      if (["mp4", "mov", "webm", "m4v"].includes(ext)) return "video";
      if (["mp3", "wav", "m4a", "ogg", "aac", "flac"].includes(ext)) return "audio";
      if (ext === "pdf") return "pdf";
      if (["txt", "md", "json", "csv", "log", "xml", "html", "ini", "py", "js", "css"].includes(ext)) return "text";
      return "";
    }

    static firstSafeUrl(text) {
      const m = String(text || "").match(/https?:\/\/[^\s<>"']+/i);
      return m ? m[0] : "";
    }

    static sleep(ms) {
      return new Promise((resolve) => setTimeout(resolve, ms));
    }

    static async copyText(text) {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
          return true;
        }
      } catch (_) {}
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        const ok = document.execCommand("copy");
        ta.remove();
        return ok;
      } catch (_) {
        return false;
      }
    }
  }

  class CopyFiApiClient {
    constructor(getClientName) {
      this._getClientName = getClientName;
      this.clientId = this._loadOrCreateClientId();
      // Never persist PIN in localStorage; keep only in memory + HttpOnly SameSite=Strict cookie
      this._pin = new URLSearchParams(location.search).get("pin") || "";
    }

    _loadOrCreateClientId() {
      let cid = localStorage.getItem("copyfi_web_cid");
      if (!cid) {
        const rand = () => Math.random().toString(16).slice(2, 10);
        cid = `wd-${rand()}${rand()}`;
        localStorage.setItem("copyfi_web_cid", cid);
      }
      return cid;
    }

    setPin(pin) {
      this._pin = String(pin || "");
    }

    getPin() {
      return this._pin;
    }

    headers(extra = {}) {
      const h = { ...extra };
      if (this._pin) h["X-CopyFi-PIN"] = this._pin;
      const cn = this._getClientName();
      if (cn) h["X-CopyFi-Client"] = encodeURIComponent(cn);
      h["X-CopyFi-Client-Id"] = this.clientId;
      return h;
    }

    authQuery(prefixAmp = true) {
      const parts = [];
      if (this._pin) parts.push(`pin=${encodeURIComponent(this._pin)}`);
      if (this.clientId) parts.push(`cid=${encodeURIComponent(this.clientId)}`);
      if (!parts.length) return "";
      return (prefixAmp ? "&" : "?") + parts.join("&");
    }

    async fetchInfo() {
      const res = await fetch("/api/web/info", { headers: this.headers(), cache: "no-store" });
      return res.json();
    }

    async verifyPin(pin) {
      const res = await fetch("/api/pin/verify", {
        method: "POST",
        headers: this.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ pin, sender_name: this._getClientName() }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) this.setPin(pin);
      return { ok: res.ok && data.ok, error: data.error || "Incorrect PIN" };
    }

    async requestApproval() {
      await fetch(`/api/web/approval/request${this.authQuery(false)}`, {
        method: "POST",
        headers: this.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ sender_name: this._getClientName(), client_id: this.clientId }),
      }).catch(() => {});
    }

    openEventStream() {
      return new EventSource(`/api/web/events${this.authQuery(false)}`);
    }
  }

  class UiVersionWatcher {
    constructor(isBusy) {
      this._isBusy = isBusy;
      const meta = document.querySelector('meta[name="copyfi-ui-ver"]');
      this._loaded = (meta && meta.getAttribute("content")) || "";
      this._pending = false;
    }

    check(serverVer) {
      if (!this._loaded || !serverVer || serverVer === this._loaded) return;
      if (this._isBusy()) {
        this._pending = true;
        return;
      }
      const qs = new URLSearchParams(location.search);
      qs.delete("pair");
      qs.set("_r", String(Date.now()));
      location.replace(`${location.pathname}?${qs.toString()}`);
    }

    flushIfPending() {
      if (this._pending && !this._isBusy()) {
        this._pending = false;
        this.check("__force__");
      }
    }
  }

  class PreviewModal {
    constructor(api) {
      this._api = api;
      this._modal = UiFormatter.el("previewModal");
      this._title = UiFormatter.el("previewTitle");
      this._body = UiFormatter.el("previewBody");
      this._downloadBtn = UiFormatter.el("btnPreviewDownload");
      this._shareBtn = UiFormatter.el("btnPreviewShare");
      UiFormatter.el("btnPreviewClose").addEventListener("click", () => this.close());
      this._modal.addEventListener("click", (e) => { if (e.target === this._modal) this.close(); });
    }

    open(name, kind, inlineUrl, downloadUrl) {
      this._title.textContent = name || "Preview";
      this._downloadBtn.href = downloadUrl || inlineUrl;
      this._downloadBtn.setAttribute("download", name || "file");
      this._shareBtn.classList.add("hidden");

      if (kind === "image") {
        this._body.innerHTML = `<img src="${UiFormatter.esc(inlineUrl)}" alt="${UiFormatter.esc(name)}" />`;
      } else if (kind === "video") {
        this._body.innerHTML = `<video src="${UiFormatter.esc(inlineUrl)}" controls playsinline></video>`;
      } else if (kind === "audio") {
        this._body.innerHTML = `<audio src="${UiFormatter.esc(inlineUrl)}" controls></audio>`;
      } else if (kind === "pdf") {
        this._body.innerHTML = `<iframe src="${UiFormatter.esc(inlineUrl)}" title="${UiFormatter.esc(name)}"></iframe>`;
      } else if (kind === "text") {
        this._body.innerHTML = `<pre>Loading…</pre>`;
        fetch(inlineUrl, { headers: this._api.headers() })
          .then((r) => r.text())
          .then((txt) => { this._body.innerHTML = `<pre>${UiFormatter.esc(txt.slice(0, 100000))}</pre>`; })
          .catch(() => { this._body.innerHTML = `<p class="muted">Unable to preview file. Tap Download instead.</p>`; });
      } else {
        this._body.innerHTML = `<p class="muted">No inline preview available. Tap Download to save.</p>`;
      }

      if (navigator.share && navigator.canShare && ["image", "video", "audio", "pdf", "text"].includes(kind)) {
        this._shareBtn.classList.remove("hidden");
        this._shareBtn.onclick = async () => {
          try {
            const resp = await fetch(downloadUrl || inlineUrl, { headers: this._api.headers() });
            const blob = await resp.blob();
            const file = new File([blob], name || "file", { type: blob.type || "application/octet-stream" });
            if (navigator.canShare({ files: [file] })) {
              await navigator.share({ files: [file], title: name });
            }
          } catch (_) {}
        };
      }
      this._modal.classList.remove("hidden");
    }

    close() {
      this._modal.classList.add("hidden");
      this._body.innerHTML = "";
    }
  }

  class UploadController {
    constructor(api, setPill, onSent, onIdle) {
      this._api = api;
      this._setPill = setPill;
      this._onSent = onSent;
      this._onIdle = onIdle;
      this.active = null;
    }

    isActive() {
      return Boolean(this.active);
    }

    _uniquifyMeta(files) {
      const seen = new Set();
      return files.map((f) => {
        const rawRel = (f._relPath || f.webkitRelativePath || f.name || "file").replace(/\\/g, "/");
        let rel = rawRel;
        if (seen.has(rel.toLowerCase())) {
          const slash = rawRel.lastIndexOf("/");
          const dir = slash >= 0 ? rawRel.slice(0, slash + 1) : "";
          const base = slash >= 0 ? rawRel.slice(slash + 1) : rawRel;
          const dot = base.lastIndexOf(".");
          const stem = dot > 0 ? base.slice(0, dot) : base;
          const ext = dot > 0 ? base.slice(dot) : "";
          let idx = 1;
          while (seen.has(`${dir}${stem} (${idx})${ext}`.toLowerCase())) idx++;
          rel = `${dir}${stem} (${idx})${ext}`;
        }
        seen.add(rel.toLowerCase());
        return { name: rel.includes("/") ? rel.slice(rel.lastIndexOf("/") + 1) : rel, rel_path: rel, size: Number(f.size || 0) };
      });
    }

    async readDroppedEntries(dataTransfer) {
      const items = dataTransfer && dataTransfer.items ? Array.from(dataTransfer.items) : [];
      if (!items.some((it) => typeof it.webkitGetAsEntry === "function")) {
        return Array.from(dataTransfer.files || []);
      }
      const out = [];
      const walk = async (entry, prefix) => {
        if (!entry) return;
        if (entry.isFile) {
          await new Promise((resolve) => {
            entry.file((file) => {
              if (prefix) file._relPath = `${prefix}${file.name}`;
              out.push(file);
              resolve();
            }, () => resolve());
          });
        } else if (entry.isDirectory) {
          const reader = entry.createReader();
          const nextPrefix = `${prefix}${entry.name}/`;
          while (true) {
            const batch = await new Promise((resolve) => reader.readEntries((e) => resolve(e || []), () => resolve([])));
            if (!batch.length) break;
            for (const child of batch) await walk(child, nextPrefix);
          }
        }
      };
      for (const it of items) {
        const ent = it.webkitGetAsEntry ? it.webkitGetAsEntry() : null;
        if (ent) await walk(ent, "");
      }
      return out.length ? out : Array.from(dataTransfer.files || []);
    }

    _setRetryNote(text) {
      const el = UiFormatter.el("uploadRetryNote");
      el.textContent = text || "";
      el.classList.toggle("hidden", !text);
    }

    _setActions(pause, resume, cancel) {
      UiFormatter.el("btnUploadPause").classList.toggle("hidden", !pause);
      UiFormatter.el("btnUploadResume").classList.toggle("hidden", !resume);
      UiFormatter.el("btnUploadCancel").classList.toggle("hidden", !cancel);
      UiFormatter.el("uploadActs").classList.toggle("hidden", !pause && !resume && !cancel);
    }

    async _fetchStatus(tid, rel, size, markDone = false) {
      const qs = new URLSearchParams({ relpath: rel, size: String(size) });
      if (markDone) qs.set("mark_done", "1");
      const res = await fetch(`/api/transfer/status/${encodeURIComponent(tid)}?${qs}`, {
        headers: this._api.headers(),
        cache: "no-store",
      });
      if (res.status === 401) throw Object.assign(new Error("PIN required — reload and unlock"), { fatal: true });
      if (res.status === 404) throw Object.assign(new Error("Transfer session not found on PC"), { fatal: true });
      if (!res.ok) throw new Error(`Status check failed (${res.status})`);
      return res.json();
    }

    _uploadChunkXhr(ctx, tid, rel, fileSize, offset, chunkBlob, isFinal, onProg, parallel) {
      return new Promise((resolve, reject) => {
        if (ctx.cancelled) return reject(Object.assign(new Error("Upload cancelled"), { cancelled: true }));
        if (ctx.paused) return reject(Object.assign(new Error("Upload paused"), { localPaused: true }));
        const xhr = new XMLHttpRequest();
        ctx.xhrs.add(xhr);
        const qs = new URLSearchParams({ relpath: rel, size: String(fileSize), offset: String(offset), final: isFinal ? "1" : "0" });
        if (parallel) qs.set("parallel", "1");
        xhr.open("POST", `/api/transfer/upload/${encodeURIComponent(tid)}?${qs}`);
        xhr.timeout = CHUNK_TIMEOUT_MS;
        xhr.setRequestHeader("Content-Type", "application/octet-stream");
        for (const [k, v] of Object.entries(this._api.headers())) xhr.setRequestHeader(k, v);
        xhr.upload.onprogress = (ev) => onProg && onProg(ev.loaded || 0);
        xhr.onload = () => {
          ctx.xhrs.delete(xhr);
          if (xhr.status >= 200 && xhr.status < 300) {
            try { return resolve(JSON.parse(xhr.responseText || "{}")); } catch (_) { return resolve({}); }
          }
          let msg = `Upload failed (${xhr.status})`;
          try { const obj = JSON.parse(xhr.responseText || "{}"); if (obj.error) msg = obj.error; } catch (_) {}
          const err = new Error(msg);
          if (xhr.status === 423) err.paused = true;
          if (xhr.status === 409) err.cancelledByServer = true;
          if (xhr.status === 401 || xhr.status === 404) err.fatal = true;
          reject(err);
        };
        xhr.onerror = () => { ctx.xhrs.delete(xhr); reject(Object.assign(new Error("Network error during upload"), { retryable: true })); };
        xhr.ontimeout = () => { ctx.xhrs.delete(xhr); reject(Object.assign(new Error("Upload chunk timed out"), { retryable: true })); };
        xhr.onabort = () => {
          ctx.xhrs.delete(xhr);
          if (ctx.paused) return reject(Object.assign(new Error("Upload paused"), { localPaused: true }));
          reject(Object.assign(new Error("Upload cancelled"), { cancelled: true }));
        };
        xhr.send(chunkBlob);
      });
    }

    async _acquireWakeLock() {
      try {
        if (navigator.wakeLock && typeof navigator.wakeLock.request === "function") {
          return await navigator.wakeLock.request("screen");
        }
      } catch (_) {}
      return null;
    }

    async start(fileList) {
      const files = Array.from(fileList || []);
      if (!files.length) return;
      if (this.active) this.cancel();
      const meta = this._uniquifyMeta(files);
      const totalBytes = meta.reduce((acc, f) => acc + f.size, 0);
      this.active = { tid: "", files, meta, totalBytes, startIndex: 0, cancelled: false, paused: false, xhrs: new Set(), wakeLock: null };
      ["fileInput", "mediaInput", "folderInput"].forEach((id) => { const el = UiFormatter.el(id); if (el) el.value = ""; });
      await this._runLoop(this.active);
    }

    pause() {
      if (!this.active || !this.active.tid) return;
      this.active.paused = true;
      for (const x of Array.from(this.active.xhrs)) { try { x.abort(); } catch (_) {} }
      fetch(`/api/transfer/pause/${encodeURIComponent(this.active.tid)}`, {
        method: "POST",
        headers: this._api.headers({ "Content-Type": "application/json" }),
        body: "{}",
      }).catch(() => {});
    }

    async resume() {
      if (!this.active || !this.active.tid) return;
      await this._runLoop(this.active);
    }

    cancel() {
      if (!this.active) return;
      const ctx = this.active;
      ctx.cancelled = true;
      ctx.paused = false;
      for (const x of Array.from(ctx.xhrs)) { try { x.abort(); } catch (_) {} }
      if (ctx.tid) {
        fetch(`/api/transfer/cancel/${encodeURIComponent(ctx.tid)}?delete=1`, {
          method: "POST",
          headers: this._api.headers({ "Content-Type": "application/json" }),
          body: "{}",
        }).catch(() => {});
      }
      this.active = null;
      UiFormatter.el("uploadLabel").textContent = "Cancelled";
      this._setRetryNote("");
      this._setActions(false, false, false);
      this._setPill("Live", "ok");
      this._onIdle();
    }

    async _runLoop(ctx) {
      const msgEl = UiFormatter.el("uploadMsg");
      msgEl.classList.add("hidden");
      msgEl.classList.remove("err");
      this._setRetryNote("");
      this._setActions(true, false, true);
      this._setPill("Uploading…", "");
      ctx.cancelled = false;
      ctx.paused = false;
      ctx.wakeLock = await this._acquireWakeLock();
      const t0 = Date.now();
      let sentThisRun = 0;

      try {
        if (!ctx.tid) {
          UiFormatter.el("uploadBox").classList.remove("hidden");
          UiFormatter.el("uploadLabel").textContent = "Waiting for PC to choose destination…";
          UiFormatter.el("uploadPct").textContent = "0%";
          UiFormatter.el("uploadFill").style.width = "0%";
          UiFormatter.el("uploadStats").textContent = `${ctx.files.length} file(s) · ${UiFormatter.bytes(ctx.totalBytes)}`;
          const offerRes = await fetch("/api/transfer/offer", {
            method: "POST",
            headers: this._api.headers({ "Content-Type": "application/json" }),
            body: JSON.stringify({ via_web: true, files: ctx.meta, total_bytes: ctx.totalBytes }),
          });
          const offerData = await offerRes.json().catch(() => ({}));
          if (!offerRes.ok) throw new Error(offerData.error || `Offer failed (${offerRes.status})`);
          if (!offerData.accepted) throw new Error(offerData.reason || "Transfer declined on PC");
          ctx.tid = offerData.transfer_id;
        } else {
          await fetch(`/api/transfer/resume/${encodeURIComponent(ctx.tid)}`, {
            method: "POST",
            headers: this._api.headers({ "Content-Type": "application/json" }),
            body: "{}",
          }).catch(() => {});
        }

        let sentBefore = 0;
        for (let k = 0; k < ctx.startIndex; k++) sentBefore += ctx.meta[k].size;

        for (let i = ctx.startIndex; i < ctx.files.length; i++) {
          ctx.startIndex = i;
          const f = ctx.files[i];
          const m = ctx.meta[i];
          let offset = 0;
          let alreadyDone = false;
          try {
            const st = await this._fetchStatus(ctx.tid, m.rel_path, m.size, true);
            if (st.cancelled) throw Object.assign(new Error("Transfer cancelled on PC"), { fatal: true });
            if (st.completed) alreadyDone = true;
            else if (typeof st.offset === "number" && st.offset > 0 && st.offset < m.size) offset = st.offset;
          } catch (stErr) {
            if (stErr.fatal || stErr.cancelled || stErr.localPaused) throw stErr;
          }

          if (alreadyDone) {
            sentBefore += m.size;
            continue;
          }

          if (m.size === 0) {
            await this._uploadChunkXhr(ctx, ctx.tid, m.rel_path, 0, 0, new Blob([]), true, null, false);
            continue;
          }

          const chunks = [];
          for (let pos = offset; pos < m.size; pos += CHUNK_SIZE) {
            chunks.push({ start: pos, end: Math.min(m.size, pos + CHUNK_SIZE) });
          }
          const useParallel = chunks.length > 1;
          let nextIdx = 0;
          let doneBytesFile = offset;
          const inFlight = new Map();
          let fatalErr = null;

          const report = () => {
            let sum = 0;
            for (const v of inFlight.values()) sum += v;
            const loaded = Math.min(ctx.totalBytes, sentBefore + doneBytesFile + sum);
            const elapsed = (Date.now() - t0) / 1000;
            const pct = ctx.totalBytes > 0 ? Math.min(100, Math.round((loaded / ctx.totalBytes) * 100)) : 100;
            UiFormatter.el("uploadLabel").textContent = `Sending ${i + 1}/${ctx.files.length}: ${m.name}`;
            UiFormatter.el("uploadPct").textContent = `${pct}%`;
            UiFormatter.el("uploadFill").style.width = `${pct}%`;
            UiFormatter.el("uploadStats").textContent = `${UiFormatter.bytes(loaded)} / ${UiFormatter.bytes(ctx.totalBytes)} · ${UiFormatter.bytes(Math.max(sentThisRun + sum, 0) / Math.max(0.1, elapsed))}/s · ${i}/${ctx.files.length} files`;
          };

          const worker = async () => {
            while (!fatalErr && !ctx.cancelled && !ctx.paused) {
              const idx = nextIdx++;
              if (idx >= chunks.length) return;
              const c = chunks[idx];
              const chunkLen = c.end - c.start;
              const blob = f.slice(c.start, c.end);
              let retries = 0;
              while (true) {
                try {
                  await this._uploadChunkXhr(ctx, ctx.tid, m.rel_path, m.size, c.start, blob, c.end >= m.size, (l) => {
                    inFlight.set(idx, Math.min(chunkLen, l));
                    report();
                  }, useParallel);
                  inFlight.delete(idx);
                  doneBytesFile += chunkLen;
                  sentThisRun += chunkLen;
                  this._setRetryNote("");
                  this._setPill("Uploading…", "");
                  report();
                  break;
                } catch (err) {
                  inFlight.delete(idx);
                  if (err.cancelled || ctx.cancelled || err.localPaused || ctx.paused || err.fatal || err.cancelledByServer) throw err;
                  if (err.paused) {
                    this._setPill("Paused", "warn");
                    this._setRetryNote("Paused on PC — waiting to resume…");
                    while (!ctx.cancelled && !ctx.paused) {
                      await UiFormatter.sleep(1500);
                      const pst = await this._fetchStatus(ctx.tid, m.rel_path, m.size, false).catch(() => ({ paused: true }));
                      if (pst.cancelled) throw new Error("Transfer cancelled on PC");
                      if (!pst.paused) break;
                    }
                    this._setRetryNote("");
                    this._setPill("Uploading…", "");
                    continue;
                  }
                  retries++;
                  if (retries > MAX_CHUNK_RETRIES) throw new Error(`${err.message} (tap Resume to continue)`);
                  this._setPill("Reconnecting…", "warn");
                  this._setRetryNote(`Connection hiccup on ${m.name} — retrying (${retries}/${MAX_CHUNK_RETRIES})…`);
                  await UiFormatter.sleep(Math.min(8000, 400 * Math.pow(1.65, retries - 1)));
                }
              }
            }
          };

          const workers = [];
          const count = useParallel ? Math.min(PARALLEL_CHUNKS, chunks.length) : 1;
          for (let w = 0; w < count; w++) {
            workers.push(worker().catch((e) => {
              if (!fatalErr) fatalErr = e;
              for (const x of Array.from(ctx.xhrs)) { try { x.abort(); } catch (_) {} }
            }));
          }
          await Promise.all(workers);
          if (fatalErr) throw fatalErr;
          sentBefore += m.size;
        }

        for (let a = 0; a < 3; a++) {
          try {
            const doneRes = await fetch(`/api/transfer/complete/${encodeURIComponent(ctx.tid)}`, {
              method: "POST",
              headers: this._api.headers({ "Content-Type": "application/json" }),
              body: "{}",
            });
            if (doneRes.ok) break;
          } catch (_) {
            await UiFormatter.sleep(500 * (a + 1));
          }
        }

        UiFormatter.el("uploadFill").style.width = "100%";
        UiFormatter.el("uploadPct").textContent = "100%";
        UiFormatter.el("uploadLabel").textContent = "Done!";
        UiFormatter.el("uploadStats").textContent = `${UiFormatter.bytes(ctx.totalBytes)} / ${UiFormatter.bytes(ctx.totalBytes)} · ${ctx.files.length}/${ctx.files.length} files`;
        this._setRetryNote("");
        this._setActions(false, false, false);
        this._setPill("Live", "ok");
        msgEl.textContent = `Sent ${ctx.files.length} file(s) (${UiFormatter.bytes(ctx.totalBytes)}) successfully!`;
        msgEl.classList.remove("hidden");
        const firstRoot = ctx.meta[0].rel_path.includes("/") ? ctx.meta[0].rel_path.split("/")[0] : ctx.meta[0].name;
        this._onSent(ctx.files.length === 1 ? firstRoot : `${firstRoot} (+${ctx.files.length - 1})`, UiFormatter.bytes(ctx.totalBytes));
        this.active = null;
      } catch (err) {
        if (err.localPaused || ctx.paused) {
          UiFormatter.el("uploadLabel").textContent = "Paused";
          this._setRetryNote("Upload paused. Tap Resume to continue.");
          this._setActions(false, Boolean(ctx.tid), true);
          this._setPill("Paused", "warn");
        } else if (err.cancelled) {
          this._setActions(false, false, false);
          this._setPill("Live", "ok");
          this.active = null;
        } else {
          msgEl.textContent = err.message;
          msgEl.classList.add("err");
          msgEl.classList.remove("hidden");
          UiFormatter.el("uploadLabel").textContent = "Stopped";
          this._setRetryNote("Tap Resume to continue.");
          this._setPill("Interrupted", "err");
          this._setActions(false, Boolean(ctx.tid), true);
        }
      } finally {
        try { if (ctx.wakeLock && ctx.wakeLock.release) await ctx.wakeLock.release(); } catch (_) {}
        ctx.wakeLock = null;
        this._onIdle();
      }
    }
  }

  class InboxController {
    constructor(api, preview, onBadge, onIncomingAlert, onAuthReset) {
      this._api = api;
      this._preview = preview;
      this._onBadge = onBadge;
      this._onAlert = onIncomingAlert;
      this._onAuthReset = onAuthReset;
      this.items = [];
      this._expanded = new Set();
      this._seen = new Set();
    }

    async load(isInitial = false) {
      try {
        const res = await fetch(`/api/web/inbox${this._api.authQuery(false)}`, { headers: this._api.headers(), cache: "no-store" });
        if (res.status === 401 || res.status === 403) { this._onAuthReset(); return; }
        const data = await res.json();
        const items = data.items || [];
        if (isInitial) {
          items.forEach((it) => this._seen.add(it.id));
          const pending = items.find((it) => it.status !== "completed" && it.status !== "dismissed");
          if (pending) this._onAlert(pending);
        } else {
          for (const it of items) {
            if (!this._seen.has(it.id)) {
              this._seen.add(it.id);
              this._onAlert(it);
            }
          }
        }
        this.items = items;
        this._onBadge(items.filter((it) => it.status !== "completed" && it.status !== "dismissed").length);
        this.render();
      } catch (_) {}
    }

    async decide(itemId, action) {
      try {
        const res = await fetch(`/api/web/inbox/${encodeURIComponent(itemId)}/decide${this._api.authQuery(false)}`, {
          method: "POST",
          headers: this._api.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({ action }),
        });
        if (res.ok) await this.load(false);
      } catch (_) {}
    }

    render() {
      const area = UiFormatter.el("inboxArea");
      if (!area) return;
      if (!this.items.length) {
        area.innerHTML = `<div class="empty-tip">Nothing incoming right now. Select files or folders on your PC and click <strong>Share</strong> to send them straight here.</div>`;
        return;
      }
      const aq = this._api.authQuery(true);
      area.innerHTML = this.items.map((it) => {
        if (it.kind === "text") {
          const url = UiFormatter.firstSafeUrl(it.text);
          return `<div class="inbox-card is-new">
            <div class="inbox-top">
              <div><div class="inbox-title">💬 Text from ${UiFormatter.esc(it.sender_name || "PC")}</div><div class="inbox-meta">${UiFormatter.time(it.created_at)}</div></div>
              <span class="inbox-tag">Text / Link</span>
            </div>
            <div class="inbox-text-box">${UiFormatter.esc(it.text)}</div>
            <div class="inbox-acts">
              <button type="button" class="btn tiny primary" data-icopy="${UiFormatter.esc(it.id)}">Copy Text</button>
              ${url ? `<a class="btn tiny soft" href="${UiFormatter.esc(url)}" target="_blank" rel="noopener noreferrer">Open Link</a>` : ""}
              <button type="button" class="btn tiny ghost" data-idecide="${UiFormatter.esc(it.id)}" data-iact="dismiss">Dismiss</button>
            </div>
          </div>`;
        }
        const isSingle = it.file_count === 1 && (it.files || []).length === 1;
        const single = isSingle ? it.files[0] : null;
        const expanded = this._expanded.has(it.id);
        const statusCls = it.status === "completed" ? "ok" : it.status === "downloading" ? "warn" : "";
        const statusLbl = it.status === "completed" ? "Received" : it.status === "downloading" ? "Downloading…" : it.status === "accepted" ? "Accepted" : "Incoming";
        const singleUrl = single ? `/api/web/inbox/${encodeURIComponent(it.id)}/file?rel=${encodeURIComponent(single.rel_path)}${aq}` : "";
        const pk = single ? UiFormatter.previewKind(single.name) : "";
        const zipAllUrl = `/api/web/inbox/${encodeURIComponent(it.id)}/zip?_=1${aq}`;
        const groups = it.groups || [];
        const groupsHtml = !isSingle && groups.length ? `<div class="inbox-groups">${groups.slice(0, 8).map((g) => {
          const gUrl = g.is_dir
            ? `/api/web/inbox/${encodeURIComponent(it.id)}/zip?path=${encodeURIComponent(g.root)}${aq}`
            : `/api/web/inbox/${encodeURIComponent(it.id)}/file?rel=${encodeURIComponent(g.root)}${aq}`;
          return `<div class="grp-row"><span class="grp-name">${g.is_dir ? "📁" : "📄"} ${UiFormatter.esc(g.root)} <span class="inbox-meta">(${g.file_count} · ${UiFormatter.bytes(g.total_bytes)})</span></span><a class="btn tiny soft" href="${gUrl}" download>${g.is_dir ? "ZIP" : "Save"}</a></div>`;
        }).join("")}</div>` : "";
        const filesHtml = (!isSingle && expanded) ? `<div class="inbox-files">${(it.files || []).map((f) => {
          const fUrl = `/api/web/inbox/${encodeURIComponent(it.id)}/file?rel=${encodeURIComponent(f.rel_path)}${aq}`;
          const fpk = UiFormatter.previewKind(f.name);
          const thumb = (fpk === "image" && Number(f.size || 0) <= THUMB_MAX_BYTES)
            ? `<img class="thumb-img" src="${UiFormatter.esc(fUrl)}&inline=1" alt="" loading="lazy" decoding="async" />` : "";
          return `<div class="ifile-row">${thumb}<div class="ifile-info"><div class="ifile-name">${f.downloaded ? "✅ " : ""}${UiFormatter.esc(f.rel_path)}</div><div class="ifile-sub">${UiFormatter.bytes(f.size)}</div></div><div class="entry-acts">${fpk ? `<button type="button" class="btn tiny ghost" data-iprev="${UiFormatter.esc(fUrl)}&inline=1" data-iprev-dl="${UiFormatter.esc(fUrl)}" data-iprev-name="${UiFormatter.esc(f.name)}" data-iprev-kind="${fpk}">View</button>` : ""}<a class="btn tiny primary" href="${fUrl}" download>Save</a></div></div>`;
        }).join("")}</div>` : "";

        return `<div class="inbox-card ${it.status === "completed" ? "is-done" : "is-new"}">
          <div class="inbox-top">
            <div><div class="inbox-title">${isSingle ? "📄" : "📦"} ${UiFormatter.esc(it.sender_name || "PC")} · ${it.file_count} item${it.file_count === 1 ? "" : "s"}</div><div class="inbox-meta">${UiFormatter.bytes(it.total_bytes)} · ${UiFormatter.time(it.created_at)}</div></div>
            <span class="inbox-tag ${statusCls}">${statusLbl}</span>
          </div>
          ${it.message ? `<div class="inbox-msg">${UiFormatter.esc(it.message)}</div>` : ""}
          ${groupsHtml}
          <div class="inbox-acts">
            ${isSingle
              ? `<a class="btn tiny primary" href="${singleUrl}" download data-iaccept="${UiFormatter.esc(it.id)}">Download</a>${pk ? `<button type="button" class="btn tiny soft" data-iprev="${UiFormatter.esc(singleUrl)}&inline=1" data-iprev-dl="${UiFormatter.esc(singleUrl)}" data-iprev-name="${UiFormatter.esc(single.name)}" data-iprev-kind="${pk}">Preview</button>` : ""}`
              : `<a class="btn tiny primary" href="${zipAllUrl}" download data-iaccept="${UiFormatter.esc(it.id)}">Download All (ZIP)</a><button type="button" class="btn tiny soft" data-itoggle="${UiFormatter.esc(it.id)}">${expanded ? "Hide Files" : "Browse Files"}</button>`}
            ${it.status !== "completed"
              ? `<button type="button" class="btn tiny ok" data-idecide="${UiFormatter.esc(it.id)}" data-iact="complete">Mark Done</button><button type="button" class="btn tiny danger" data-idecide="${UiFormatter.esc(it.id)}" data-iact="decline">Decline</button>`
              : `<button type="button" class="btn tiny ghost" data-idecide="${UiFormatter.esc(it.id)}" data-iact="dismiss">Dismiss</button>`}
          </div>
          ${filesHtml}
        </div>`;
      }).join("");

      area.querySelectorAll("button[data-icopy]").forEach((b) => b.addEventListener("click", async () => {
        const it = this.items.find((x) => x.id === b.dataset.icopy);
        if (!it) return;
        const ok = await UiFormatter.copyText(it.text || "");
        b.textContent = ok ? "Copied!" : "Select text";
        setTimeout(() => { b.textContent = "Copy Text"; }, 1800);
      }));
      area.querySelectorAll("button[data-idecide]").forEach((b) => b.addEventListener("click", () => this.decide(b.dataset.idecide, b.dataset.iact)));
      area.querySelectorAll("a[data-iaccept]").forEach((a) => a.addEventListener("click", () => {
        this.decide(a.dataset.iaccept, "accept");
        setTimeout(() => this.load(false), 1800);
      }));
      area.querySelectorAll("button[data-itoggle]").forEach((b) => b.addEventListener("click", () => {
        const id = b.dataset.itoggle;
        if (this._expanded.has(id)) this._expanded.delete(id);
        else this._expanded.add(id);
        this.render();
      }));
      area.querySelectorAll("button[data-iprev]").forEach((b) => b.addEventListener("click", () => {
        this._preview.open(b.dataset.iprevName, b.dataset.iprevKind, b.dataset.iprev, b.dataset.iprevDl);
      }));
    }
  }

  class SharesController {
    constructor(api, preview, onAuthReset) {
      this._api = api;
      this._preview = preview;
      this._onAuthReset = onAuthReset;
      this.curShare = null;
      this.curPath = "";
    }

    async refreshCurrent() {
      if (this.curShare) await this.openFolder(this.curShare.id, this.curShare.name, this.curPath);
      else await this.loadRoot();
    }

    async loadRoot() {
      this.curShare = null;
      this.curPath = "";
      const area = UiFormatter.el("sharesArea");
      try {
        const res = await fetch(`/api/shares${this._api.authQuery(false)}`, { headers: this._api.headers(), cache: "no-store" });
        if (res.status === 401 || res.status === 403) { this._onAuthReset(); return; }
        const data = await res.json();
        const shares = data.shares || [];
        if (!shares.length) {
          area.innerHTML = `<div class="empty-tip">No folders or drives are shared on the PC yet.<br><br><strong>Tip:</strong> Select items on the PC and click <strong>Share</strong> to push them directly into <strong>Incoming from PC</strong> above.</div>`;
          return;
        }
        const aq = this._api.authQuery(true);
        area.innerHTML = shares.map((s) => {
          const fUrl = `/api/shares/${encodeURIComponent(s.id)}/file?path=${aq}`;
          const zUrl = `/api/shares/${encodeURIComponent(s.id)}/zip?path=${aq}`;
          const pk = s.kind === "file" ? UiFormatter.previewKind(s.name) : "";
          const acc = s.access === "full" ? "Full" : s.access === "read_write" ? "R/W" : "Read";
          return `<div class="entry">
            <button type="button" class="entry-name" data-sid="${UiFormatter.esc(s.id)}" data-sname="${UiFormatter.esc(s.name)}" data-skind="${UiFormatter.esc(s.kind)}">
              <span>${s.kind === "drive" ? "💾" : s.kind === "file" ? "📄" : "📁"}</span>
              <span>${UiFormatter.esc(s.name)} <span class="entry-meta">(${acc})</span></span>
            </button>
            <div class="entry-acts">
              ${pk ? `<button type="button" class="btn tiny ghost" data-sprev="${UiFormatter.esc(fUrl)}&inline=1" data-sprev-dl="${UiFormatter.esc(fUrl)}" data-sprev-name="${UiFormatter.esc(s.name)}" data-sprev-kind="${pk}">View</button>` : ""}
              ${s.kind === "file" ? `<a class="btn tiny primary" href="${fUrl}" download>Save</a>` : `<a class="btn tiny soft" href="${zUrl}" download>ZIP</a>`}
            </div>
          </div>`;
        }).join("");
        area.querySelectorAll("button[data-sid]").forEach((b) => b.addEventListener("click", () => {
          if (b.dataset.skind === "file") location.href = `/api/shares/${encodeURIComponent(b.dataset.sid)}/file?path=${aq}`;
          else this.openFolder(b.dataset.sid, b.dataset.sname, "");
        }));
        area.querySelectorAll("button[data-sprev]").forEach((b) => b.addEventListener("click", () => {
          this._preview.open(b.dataset.sprevName, b.dataset.sprevKind, b.dataset.sprev, b.dataset.sprevDl);
        }));
      } catch (_) {}
    }

    async openFolder(shareId, shareName, path) {
      this.curShare = { id: shareId, name: shareName };
      this.curPath = path;
      const area = UiFormatter.el("sharesArea");
      const qs = new URLSearchParams({ path });
      const res = await fetch(`/api/shares/${encodeURIComponent(shareId)}/list?${qs}`, { headers: this._api.headers(), cache: "no-store" });
      if (res.status === 401 || res.status === 403) { this._onAuthReset(); return; }
      const data = await res.json();
      if (!res.ok) {
        area.innerHTML = `<p class="err-msg">${UiFormatter.esc(data.error || "Unable to open folder")}</p><button type="button" class="btn tiny ghost" id="btnBackShares">Back</button>`;
        UiFormatter.el("btnBackShares").addEventListener("click", () => this.loadRoot());
        return;
      }
      const aq = this._api.authQuery(true);
      const parts = path ? path.split("/").filter(Boolean) : [];
      const crumbs = [`<button type="button" class="btn tiny ghost" data-c="ROOT">All</button>`, `<button type="button" class="btn tiny ghost" data-c="">${UiFormatter.esc(shareName)}</button>`];
      parts.forEach((seg, i) => crumbs.push(`<button type="button" class="btn tiny ghost" data-c="${UiFormatter.esc(parts.slice(0, i + 1).join("/"))}">${UiFormatter.esc(seg)}</button>`));

      const btns = [];
      if (data.allow_upload) {
        btns.push(`<label class="btn tiny primary">Upload Files<input type="file" id="shareUploadInput" multiple hidden /></label>`);
        btns.push(`<label class="btn tiny soft">Upload Folder<input type="file" id="shareFolderInput" webkitdirectory directory multiple hidden /></label>`);
        btns.push(`<button type="button" class="btn tiny ghost" id="btnShareMkdir">+ Folder</button>`);
      }
      if (!data.is_single_file) {
        btns.push(`<a class="btn tiny soft" href="/api/shares/${encodeURIComponent(shareId)}/zip?path=${encodeURIComponent(path)}${aq}" download>Download Folder (ZIP)</a>`);
      }

      const rows = (data.entries || []).map((e) => {
        const encPath = encodeURIComponent(e.path);
        const fUrl = `/api/shares/${encodeURIComponent(shareId)}/file?path=${encPath}${aq}`;
        const zUrl = `/api/shares/${encodeURIComponent(shareId)}/zip?path=${encPath}${aq}`;
        const pk = !e.is_dir ? UiFormatter.previewKind(e.name) : "";
        const iconHtml = (pk === "image" && Number(e.size || 0) <= THUMB_MAX_BYTES)
          ? `<img class="thumb-img" src="${UiFormatter.esc(fUrl)}&inline=1" alt="" loading="lazy" decoding="async" />`
          : `<span>${e.is_dir ? "📁" : "📄"}</span>`;
        return `<div class="entry">
          <button type="button" class="entry-name" data-epath="${UiFormatter.esc(e.path)}" data-isdir="${e.is_dir ? "1" : "0"}">${iconHtml}<span>${UiFormatter.esc(e.name)}</span></button>
          <span class="entry-meta">${e.is_dir ? "" : UiFormatter.bytes(e.size)}</span>
          <div class="entry-acts">
            ${pk ? `<button type="button" class="btn tiny ghost" data-eprev="${UiFormatter.esc(fUrl)}&inline=1" data-eprev-dl="${UiFormatter.esc(fUrl)}" data-eprev-name="${UiFormatter.esc(e.name)}" data-eprev-kind="${pk}">View</button>` : ""}
            ${e.is_dir ? `<a class="btn tiny soft" href="${zUrl}" download>ZIP</a>` : `<a class="btn tiny primary" href="${fUrl}" download>Save</a>`}
            ${data.allow_delete ? `<button type="button" class="btn tiny danger" data-edel="${UiFormatter.esc(e.path)}" data-ename="${UiFormatter.esc(e.name)}">×</button>` : ""}
          </div>
        </div>`;
      }).join("") || `<p class="muted" style="margin:8px 0 0;">This folder is empty.</p>`;

      area.innerHTML = `<div class="crumbs">${crumbs.join("")}</div><div class="share-toolbar">${btns.join("")}</div>${rows}`;
      area.querySelectorAll("button[data-c]").forEach((b) => b.addEventListener("click", () => {
        if (b.dataset.c === "ROOT") this.loadRoot();
        else this.openFolder(shareId, shareName, b.dataset.c);
      }));
      area.querySelectorAll("button[data-epath]").forEach((b) => b.addEventListener("click", () => {
        if (b.dataset.isdir === "1") this.openFolder(shareId, shareName, b.dataset.epath);
        else location.href = `/api/shares/${encodeURIComponent(shareId)}/file?path=${encodeURIComponent(b.dataset.epath)}${aq}`;
      }));
      area.querySelectorAll("button[data-eprev]").forEach((b) => b.addEventListener("click", () => {
        this._preview.open(b.dataset.eprevName, b.dataset.eprevKind, b.dataset.eprev, b.dataset.eprevDl);
      }));
      area.querySelectorAll("button[data-edel]").forEach((b) => b.addEventListener("click", async () => {
        if (!confirm(`Delete "${b.dataset.ename}" on the PC?`)) return;
        const r = await fetch(`/api/shares/${encodeURIComponent(shareId)}/delete`, {
          method: "POST",
          headers: this._api.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({ path: b.dataset.edel }),
        });
        if (r.ok) this.openFolder(shareId, shareName, path);
      }));
      const up = UiFormatter.el("shareUploadInput");
      if (up) up.addEventListener("change", () => this._uploadToShare(shareId, shareName, path, up.files));
      const fup = UiFormatter.el("shareFolderInput");
      if (fup) fup.addEventListener("change", () => this._uploadToShare(shareId, shareName, path, fup.files));
      const mk = UiFormatter.el("btnShareMkdir");
      if (mk) mk.addEventListener("click", async () => {
        const name = prompt("New folder name:");
        if (!name || !name.trim()) return;
        const r = await fetch(`/api/shares/${encodeURIComponent(shareId)}/mkdir`, {
          method: "POST",
          headers: this._api.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({ path, name: name.trim() }),
        });
        if (r.ok) this.openFolder(shareId, shareName, path);
      });
    }

    async _uploadToShare(shareId, shareName, targetFolderPath, fileList) {
      const files = Array.from(fileList || []);
      if (!files.length) return;
      const box = UiFormatter.el("shareUploadBox");
      box.classList.remove("hidden");
      const total = files.reduce((a, f) => a + Number(f.size || 0), 0);
      let sentBefore = 0;
      const t0 = Date.now();
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const rel = (f._relPath || f.webkitRelativePath || f.name || "file").replace(/\\/g, "/");
        const uq = new URLSearchParams({ path: targetFolderPath || "", relpath: rel, name: f.name });
        UiFormatter.el("shareUploadLabel").textContent = `Uploading ${i + 1}/${files.length}: ${rel}`;
        for (let attempt = 0; attempt < 3; attempt++) {
          const ok = await new Promise((resolve) => {
            const xhr = new XMLHttpRequest();
            xhr.open("POST", `/api/shares/${encodeURIComponent(shareId)}/upload?${uq}`);
            xhr.setRequestHeader("Content-Type", "application/octet-stream");
            for (const [k, v] of Object.entries(this._api.headers())) xhr.setRequestHeader(k, v);
            xhr.upload.onprogress = (ev) => {
              const loaded = sentBefore + (ev.loaded || 0);
              const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 100;
              UiFormatter.el("shareUploadPct").textContent = `${pct}%`;
              UiFormatter.el("shareUploadFill").style.width = `${pct}%`;
              UiFormatter.el("shareUploadStats").textContent = `${UiFormatter.bytes(loaded)} / ${UiFormatter.bytes(total)} · ${UiFormatter.bytes(loaded / Math.max(0.1, (Date.now() - t0) / 1000))}/s`;
            };
            xhr.onload = () => resolve(xhr.status >= 200 && xhr.status < 300);
            xhr.onerror = () => resolve(false);
            xhr.send(f);
          });
          if (ok) break;
        }
        sentBefore += Number(f.size || 0);
      }
      UiFormatter.el("shareUploadLabel").textContent = `Uploaded ${files.length} item(s)!`;
      setTimeout(() => box.classList.add("hidden"), 2500);
      this.openFolder(shareId, shareName, targetFolderPath);
    }
  }

  class WebDropApp {
    constructor() {
      this._mode = "share";
      this._recentSent = [];
      this._disconnected = false;
      this._es = null;
      this._sseTimer = null;

      this._api = new CopyFiApiClient(() => this._clientName());
      this._version = new UiVersionWatcher(() => this._upload.isActive());
      this._preview = new PreviewModal(this._api);
      this._upload = new UploadController(
        this._api,
        (t, c) => this._setPill(t, c),
        (l, d) => this._pushSent(l, d),
        () => this._version.flushIfPending(),
      );
      this._inbox = new InboxController(
        this._api,
        this._preview,
        (count) => this._updateBadge(count),
        (item) => this._showIncomingBanner(item),
        () => this.init(),
      );
      this._shares = new SharesController(this._api, this._preview, () => this.init());
    }

    _clientName() {
      const inp = UiFormatter.el("senderName");
      return (inp && inp.value.trim()) || localStorage.getItem("copyfi_sender_name") || UiFormatter.detectDeviceName();
    }

    _setPill(text, color) {
      const el = UiFormatter.el("connPill");
      el.textContent = text;
      const styles = {
        ok: ["rgba(22, 163, 74, 0.14)", "var(--ok)"],
        warn: ["rgba(217, 119, 6, 0.15)", "var(--warn)"],
        err: ["rgba(220, 38, 38, 0.14)", "var(--err)"],
      };
      const pair = styles[color] || ["", ""];
      el.style.background = pair[0];
      el.style.color = pair[1];
    }

    _setMode(mode) {
      this._mode = mode === "receive" ? "receive" : "share";
      const isShare = this._mode === "share";
      UiFormatter.el("tabBtnShare").classList.toggle("active", isShare);
      UiFormatter.el("tabBtnReceive").classList.toggle("active", !isShare);
      UiFormatter.el("tabBtnShare").setAttribute("aria-selected", String(isShare));
      UiFormatter.el("tabBtnReceive").setAttribute("aria-selected", String(!isShare));
      UiFormatter.el("panelShare").classList.toggle("hidden", !isShare);
      UiFormatter.el("panelReceive").classList.toggle("hidden", isShare);
      if (!isShare) {
        UiFormatter.el("incomingBanner").classList.add("hidden");
        this._inbox.load(false);
        this._shares.refreshCurrent();
      }
    }

    _updateBadge(count) {
      const badge = UiFormatter.el("receiveBadge");
      badge.textContent = String(count);
      badge.classList.toggle("hidden", count <= 0);
    }

    _showIncomingBanner(item) {
      if (this._mode === "receive") return;
      const txt = item.kind === "text"
        ? `${item.sender_name || "PC"} sent a text / link`
        : `${item.sender_name || "PC"} sent ${item.file_count || 1} file(s) (${UiFormatter.bytes(item.total_bytes)})`;
      UiFormatter.el("incomingBannerText").textContent = txt;
      UiFormatter.el("incomingBanner").classList.remove("hidden");
    }

    _pushSent(label, detail) {
      this._recentSent.unshift({ label, detail, ts: Date.now() / 1000 });
      this._recentSent = this._recentSent.slice(0, 12);
      UiFormatter.el("recentSentCard").classList.toggle("hidden", !this._recentSent.length);
      UiFormatter.el("recentSentList").innerHTML = this._recentSent.map((r) => `
        <div class="mini-item"><span><strong>${UiFormatter.esc(r.label)}</strong> · ${UiFormatter.esc(r.detail)}</span><span class="entry-meta">${UiFormatter.time(r.ts)}</span></div>
      `).join("");
    }

    _handleDisconnected() {
      this._disconnected = true;
      if (this._es) { try { this._es.close(); } catch (_) {} this._es = null; }
      this._setPill("Disconnected", "err");
      UiFormatter.el("mainPanels").classList.add("hidden");
      UiFormatter.el("pinCard").classList.add("hidden");
      UiFormatter.el("approvalCard").classList.add("hidden");
      UiFormatter.el("disconnectedCard").classList.remove("hidden");
    }

    _connectEvents() {
      if (this._es) { try { this._es.close(); } catch (_) {} this._es = null; }
      if (this._disconnected) return;
      try {
        const es = this._api.openEventStream();
        this._es = es;
        es.addEventListener("hello", (ev) => {
          this._sseDelay = 500;
          if (!this._upload.isActive()) this._setPill("Live", "ok");
          try { this._version.check(JSON.parse(ev.data || "{}").ui_version); } catch (_) {}
          this._inbox.load(false);
          this._shares.refreshCurrent();
        });
        es.addEventListener("inbox_item", (ev) => {
          try {
            const data = JSON.parse(ev.data || "{}");
            if (data.item) this._showIncomingBanner(data.item);
            try { if (navigator.vibrate) navigator.vibrate(120); } catch (_) {}
          } catch (_) {}
          this._inbox.load(false);
        });
        es.addEventListener("inbox_updated", () => this._inbox.load(false));
        es.addEventListener("shares_updated", () => this._shares.refreshCurrent());
        es.addEventListener("disconnected", () => this._handleDisconnected());
        es.addEventListener("web_approval_result", (ev) => {
          try {
            const data = JSON.parse(ev.data || "{}");
            if (data.approved) {
              UiFormatter.el("approvalCard").classList.add("hidden");
              UiFormatter.el("mainPanels").classList.remove("hidden");
              Promise.all([this._inbox.load(true), this._shares.loadRoot()]);
            } else {
              UiFormatter.el("approvalMsg").textContent = "Connection was declined on the PC.";
              this._setPill("Declined", "err");
            }
          } catch (_) {}
        });
        es.onerror = () => {
          if (!this._upload.isActive() && !this._disconnected) this._setPill("Reconnecting…", "warn");
          try { es.close(); } catch (_) {}
          if (this._es === es) this._es = null;
          if (!this._sseTimer && !this._disconnected) {
            const delay = Math.min(3000, this._sseDelay || 500);
            this._sseDelay = Math.min(3000, delay * 2);
            this._sseTimer = setTimeout(() => {
              this._sseTimer = null;
              if (!document.hidden && !this._disconnected && !UiFormatter.el("mainPanels").classList.contains("hidden")) {
                this._connectEvents();
              }
            }, delay);
          }
        };
      } catch (_) {}
    }

    async _sendClipboard() {
      const inp = UiFormatter.el("clipText");
      const text = inp.value.trim();
      const msg = UiFormatter.el("clipMsg");
      if (!text) return;
      msg.classList.add("hidden");
      msg.classList.remove("err");
      try {
        const res = await fetch("/api/clipboard/receive", {
          method: "POST",
          headers: this._api.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({ text, sender_name: this._clientName(), via_web: true }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to send");
        inp.value = "";
        msg.textContent = "Sent to PC clipboard inbox!";
        msg.classList.remove("hidden");
        this._pushSent("Text / Link", text.length > 42 ? `${text.slice(0, 42)}…` : text);
      } catch (err) {
        msg.textContent = err.message;
        msg.classList.add("err");
        msg.classList.remove("hidden");
      }
    }

    async init() {
      const senderInp = UiFormatter.el("senderName");
      if (!senderInp.value) senderInp.value = localStorage.getItem("copyfi_sender_name") || UiFormatter.detectDeviceName();
      const isIos = /iPhone|iPad|iPod/i.test(navigator.userAgent || "");
      if (!("webkitdirectory" in UiFormatter.el("folderInput"))) {
        UiFormatter.el("folderHint").textContent = "Folder picker not supported here — select multiple files or a ZIP archive.";
      } else if (isIos) {
        UiFormatter.el("folderHint").textContent = "iPhone/iPad: choose Photos & Videos directly, or pick a folder from Files (iOS 16+).";
      }
      if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
        UiFormatter.el("btnPasteClip").classList.remove("hidden");
      }

      try {
        const info = await this._api.fetchInfo();
        this._version.check(info.ui_version);
        // Privacy: show host display name and generic local network label only (zero IP, port, or hostname leaks)
        UiFormatter.el("hostName").textContent = `${info.https_active ? "🔒 " : ""}${info.device_name || "CopyFi Host"} · Local Wi-Fi/LAN`;
        if (info.disconnected) { this._handleDisconnected(); return; }
        this._disconnected = false;
        UiFormatter.el("disconnectedCard").classList.add("hidden");
        if (info.require_pin && !info.pin_ok) {
          this._setPill("PIN Needed", "warn");
          UiFormatter.el("pinCard").classList.remove("hidden");
          UiFormatter.el("approvalCard").classList.add("hidden");
          UiFormatter.el("mainPanels").classList.add("hidden");
        } else if (info.require_web_approval && !info.approved) {
          this._setPill("Approval Needed", "warn");
          UiFormatter.el("pinCard").classList.add("hidden");
          UiFormatter.el("mainPanels").classList.add("hidden");
          UiFormatter.el("approvalCard").classList.remove("hidden");
          await this._api.requestApproval();
          this._connectEvents();
        } else {
          this._setPill("Connected", "ok");
          UiFormatter.el("pinCard").classList.add("hidden");
          UiFormatter.el("approvalCard").classList.add("hidden");
          UiFormatter.el("mainPanels").classList.remove("hidden");
          await Promise.all([this._inbox.load(true), this._shares.loadRoot()]);
          this._connectEvents();
        }
      } catch (_) {
        this._setPill("Offline", "err");
        UiFormatter.el("hostName").textContent = "Offline / unreachable";
      }
    }

    _syncLive() {
      if (document.hidden || UiFormatter.el("mainPanels").classList.contains("hidden") || this._disconnected) return;
      this._api.fetchInfo().then((info) => {
        if (info.disconnected) { this._handleDisconnected(); return; }
        this._version.check(info.ui_version);
      }).catch(() => {});
      this._inbox.load(false);
      if (!this._es || this._es.readyState !== EventSource.OPEN) {
        this._shares.refreshCurrent();
        this._connectEvents();
      }
    }

    bindEvents() {
      UiFormatter.el("senderName").addEventListener("change", () => {
        const val = UiFormatter.el("senderName").value.trim() || UiFormatter.detectDeviceName();
        UiFormatter.el("senderName").value = val;
        localStorage.setItem("copyfi_sender_name", val);
        this._api.fetchInfo().catch(() => {});
      });
      UiFormatter.el("tabBtnShare").addEventListener("click", () => this._setMode("share"));
      UiFormatter.el("tabBtnReceive").addEventListener("click", () => this._setMode("receive"));
      UiFormatter.el("incomingBanner").addEventListener("click", () => this._setMode("receive"));
      UiFormatter.el("btnReconnect").addEventListener("click", () => location.reload());
      UiFormatter.el("btnCheckApproval").addEventListener("click", () => this.init());
      const unlock = async () => {
        const val = UiFormatter.el("pinInput").value.trim();
        if (!val) return;
        const r = await this._api.verifyPin(val);
        if (!r.ok) {
          UiFormatter.el("pinErr").textContent = r.error;
          UiFormatter.el("pinErr").classList.remove("hidden");
          return;
        }
        UiFormatter.el("pinErr").classList.add("hidden");
        UiFormatter.el("pinInput").value = "";
        await this.init();
      };
      UiFormatter.el("btnPinUnlock").addEventListener("click", unlock);
      UiFormatter.el("pinInput").addEventListener("keydown", (e) => e.key === "Enter" && unlock());
      UiFormatter.el("fileInput").addEventListener("change", (e) => this._upload.start(e.target.files));
      UiFormatter.el("mediaInput").addEventListener("change", (e) => this._upload.start(e.target.files));
      UiFormatter.el("folderInput").addEventListener("change", (e) => this._upload.start(e.target.files));
      UiFormatter.el("btnUploadPause").addEventListener("click", () => this._upload.pause());
      UiFormatter.el("btnUploadResume").addEventListener("click", () => this._upload.resume());
      UiFormatter.el("btnUploadCancel").addEventListener("click", () => this._upload.cancel());
      UiFormatter.el("btnSendClip").addEventListener("click", () => this._sendClipboard());
      UiFormatter.el("btnPasteClip").addEventListener("click", async () => {
        try { const txt = await navigator.clipboard.readText(); if (txt) UiFormatter.el("clipText").value = txt; } catch (_) {}
      });
      UiFormatter.el("btnClearSent").addEventListener("click", () => {
        this._recentSent = [];
        UiFormatter.el("recentSentCard").classList.add("hidden");
      });
      UiFormatter.el("btnRefreshInbox").addEventListener("click", () => this._inbox.load(false));
      UiFormatter.el("btnRefreshShares").addEventListener("click", () => this._shares.refreshCurrent());

      const dz = UiFormatter.el("dropZone");
      dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag"); });
      dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
      dz.addEventListener("drop", async (e) => {
        e.preventDefault();
        dz.classList.remove("drag");
        this._upload.start(await this._upload.readDroppedEntries(e.dataTransfer));
      });

      document.addEventListener("visibilitychange", () => { if (!document.hidden) this._syncLive(); });
      window.addEventListener("online", () => {
        if (!this._disconnected) {
          this._setPill("Syncing…", "warn");
          this._syncLive();
        }
      });
      window.addEventListener("offline", () => {
        if (!this._disconnected) this._setPill("Offline", "err");
      });
      setInterval(() => this._syncLive(), 5000);
    }
  }

  const app = new WebDropApp();
  app.bindEvents();
  app.init();
})();
