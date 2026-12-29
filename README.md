# CopyFi v1.0.0 — Wi-Fi, LAN & Bluetooth Disk & File Transfer

Simple, clean Windows desktop utility (Macrium-style **Local Disks** layout) for copying and sharing **all types of files, folders, drives, and partitions** over **Wi-Fi, LAN, Bluetooth, or Cross-OS WebDAV** — available as both a **Windows Setup Installer** and a **Portable EXE**.

## Key Features
- **Runs in Background (System Tray) + Popup Notifications:** Closing the window minimizes CopyFi cleanly to the Windows notification area so transfers and shared drives remain active. Native Windows popup notifications alert you when transfers finish, fail, or when pairing/transfer requests arrive. Use **File → Exit CopyFi** (or tray right-click → **Exit CopyFi**) to quit.
- **Strict 4-Step Workflow:**
  1. **Pair & Connect First:** DH-2048 secure handshake with matching **6-digit verification code** and role opt-in (**Allow Receive**, **Allow Browse Shares**, **Allow Send**).
  2. **Two Primary Features:** Choose **Share** or **Receive**.
  3. **Receiver Chooses Destination Path:** Every incoming transfer waits until the receiver selects the exact destination drive/folder (with free-space check) and clicks **Start Receiving →**.
  4. **Encrypted Resumable Transfer:** Native Windows CNG **AES-256-GCM** encryption, `fsync` checkpoints (`CopyFi_data/jobs.json`), **Pause / Resume**, and automatic **power-loss recovery**.
- **Drive Share Access Control (3 Levels):**
  - **Read-Only** — Browse, open, stream, and download/copy.
  - **Read + Write** — Browse, download, upload, create folders, and rename/move.
  - **Full Access** — Read + Write **plus Delete**.
  - Enforced across both CopyFi's remote share browser AND **Cross-OS WebDAV**!
- **Local Disks & Windows Explorer:** Single-click a partition to inspect details (`File System`, `Free/Used/Total`, `Start/End Sector`). Double-click any mounted partition (or click **Open in Explorer…**) to open **Windows File Explorer**.
- **Cross-OS File Explorer (WebDAV) & Web Drop:**
  - **Windows Explorer / macOS Finder (`Cmd+K`):** `http://<PC-IP>:38526/dav/`
  - **Linux Files (Nautilus / Dolphin):** `dav://<PC-IP>:38526/dav/`
  - **Phones / Tablets / Any Browser:** `http://<PC-IP>:38526/` (or scan QR code)
