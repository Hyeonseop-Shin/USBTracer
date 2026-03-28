# USBTracer
![USBTracer_demo](https://github.com/user-attachments/assets/b906c4a7-0ac2-404c-912c-1c72195f70d9)

USBTracer is a lightweight forensic CLI tool designed to trace file activities  
(**Created / Modified / Deleted**) on removable USB storage devices.

Unlike user-level file listing tools, USBTracer focuses on **filesystem-level artifacts**,  
including raw FAT32 directory entries, to identify deleted files that are no longer visible
to the operating system.

---

## Features

- Scan removable USB devices on Windows
- Collect scan metadata (user, hostname, IP, timestamps)
- Trace file creation and modification events
- Detect deleted files via:
  - FAT32 raw directory entry parsing (`0xE5` marked entries)
  - Windows Recycle Bin (`$I` file parsing, conditional)
- Build a chronological file activity timeline
- CLI-based, evidence-oriented output

---

## Supported File Systems

| File System | Status |
|------------|--------|
| FAT32      | ✅ Supported (raw directory entry parsing) |
| NTFS       | ✅ Supported (MFT record parsing, single-record entries) |
| exFAT      | ✅ Supported (directory entry set parsing) |

> ⚠️ Deleted file detection on FAT32 is performed at the **filesystem level**,  
> not through OS-level APIs.

---

## Requirements

- Python 3.10+
- Windows OS
- Administrator privileges (required for raw volume access)

Install dependencies:

```bash
pip install -r requirements.txt
