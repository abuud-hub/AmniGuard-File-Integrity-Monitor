# AmniGuard — Forensic-Aware File Integrity Monitor

> **Final-Year Project — B.Sc. (Hons) Computer Science (Cybersecurity)**
> Author: **Abdullahi Mohamed Abdi**
> TP Number: **TP073532**
> Intake: **APD3F2509CS(CYB)**
> Supervisor: **Dr. Julia Binti Juremi**
> Institution: **Asia Pacific University (APU), 2026**

---

## What is AmniGuard?

AmniGuard is a desktop forensic tool that watches selected folders in
real time, detects every file change, attributes it to the process that
caused it, and writes the result to a tamper-evident audit ledger. It is
built for analysts, auditors, and incident responders who need a
defensible record of what changed, when, and by whom.

The full architecture is documented in the source — see the docstring at
the top of [`Amni_Guard.py`](Amni_Guard.py).

---

## Key features

* **Real-time monitoring** — watchdog observer with a 350 ms quiet-window
  coalescer, sub-second end-to-end latency.
* **Smart severity classification** — context-aware (CRITICAL / HIGH /
  MEDIUM / LOW). Code-file deletion of baselined files → CRITICAL;
  ≥ 70 % content removal → CRITICAL; metadata-only edits capped at LOW.
* **Process attribution with confidence** — distinguishes real tools
  (`exiftool`, `ffmpeg`, `notepad`, …) from shell wrappers
  (`powershell.exe`, `cmd.exe`). When a shell hosts a real tool, the
  real tool wins attribution.
* **Line-level diffs** for text changes; **field-level metadata diffs**
  for images / PDFs (via the optional `exiftool`).
* **HMAC-SHA256 audit chain** — every event row includes the prior row's
  hash; silent tampering is detectable on every report run.
* **In-app toast notifications** with severity-mapped beeps — no
  external system tray.
* **Forensic reports** — TXT (raw), PDF (auditor view), JSON (machine).
* **Timestomp detection** — auto-flags mtime-older-than-ctime anomalies.
* **Clean dark UI** — six tabs (Dashboard, Event Log, Timeline, Audit
  Chain, Guide, Settings) with KPI cards and matplotlib charts.

---

## Technologies used

| Layer            | Stack                                                              |
|------------------|--------------------------------------------------------------------|
| Language         | Python 3.10+                                                       |
| GUI              | Tkinter (ttk + custom dark theme)                                  |
| Filesystem       | [`watchdog`](https://pypi.org/project/watchdog/) observer          |
| Hashing          | `hashlib` (SHA-256), `hmac` (HMAC-SHA256 chain)                    |
| Storage          | SQLite (WAL journal mode)                                          |
| Process info     | [`psutil`](https://pypi.org/project/psutil/) + `win32security`     |
| Image / EXIF     | [`Pillow`](https://pypi.org/project/Pillow/), `exiftool` (optional)|
| Charts           | [`matplotlib`](https://pypi.org/project/matplotlib/)               |
| Reports (PDF)    | [`reportlab`](https://pypi.org/project/reportlab/)                 |
| Sound            | `winsound` (stdlib, Windows)                                       |
| Packaging        | [`PyInstaller`](https://pypi.org/project/pyinstaller/)             |

---

## Project structure

```
Amni Guard/
├── Amni_Guard.py              ← main application (single-file)
├── _make_logo.py              ← brand-asset generator (one-off)
├── _validate.py               ← in-process automated test harness
├── _realtest.py               ← real-environment validation (PowerShell, exiftool)
├── _smoke_attrib.py           ← attribution payload smoke check
├── assets/
│   ├── amniguard_logo.png     ← square login logo (512×512)
│   ├── amniguard_logo_wide.png← header banner (640×180)
│   └── amniguard_icon.ico     ← multi-resolution Windows icon
├── dist/
│   └── AmniGuard.exe          ← packaged Windows executable (after build)
├── build_exe.bat              ← one-click PyInstaller build script
├── requirements.txt
├── README.md                  ← this file
└── USAGE.md                   ← step-by-step user guide
```

---

## Installation from source

```bash
# 1. Clone or copy the project
cd "C:\Users\<you>\Desktop\Amni Guard"

# 2. (Recommended) create a virtual environment
python -m venv .venv
.venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) install exiftool for full PNG/JPG/PDF metadata diffs
#    https://exiftool.org/  →  drop exiftool.exe somewhere on PATH

# 5. Run
python Amni_Guard.py
```

Default sign-in: **`admin` / `admin123`**.

---

## Running the .exe

If you only want to run AmniGuard (no Python required):

```
dist\AmniGuard.exe
```

Windows SmartScreen may warn the first time (the binary is unsigned for
academic use) — choose **More info → Run anyway**.

The executable creates `amniguard.db` in its working directory on first
launch.

---

## Building the .exe yourself

```cmd
build_exe.bat
```

This wraps PyInstaller in `--windowed --onefile` mode, sets the icon,
bundles `assets/`, and writes `dist\AmniGuard.exe`. The script aborts
with a clear error if PyInstaller is missing — install it via
`pip install -r requirements.txt`.

---

## Disclaimer

> AmniGuard is a **Final-Year Project prototype** built to demonstrate
> forensic-aware file integrity monitoring concepts. It is not certified
> for production deployment, has not undergone third-party security
> audit, and should not be used as the sole control protecting
> regulated data. Use it for educational, research, lab, and demo
> purposes only. The audit chain, attribution engine, and severity
> classifier are intentionally documented in source so any auditor can
> verify exactly what the tool does — and what it doesn't.
