import os
import time
import socket
import getpass
import string
import ctypes
import struct
from datetime import datetime
from tabulate import tabulate


# -----------------------------
# Banner
# -----------------------------
def print_banner():
    banner = r"""
██╗   ██╗███████╗██████╗ 
██║   ██║██╔════╝██╔══██╗
██║   ██║███████╗██████╔╝
██║   ██║╚════██║██╔══██╗
╚██████╔╝███████║██████╔╝
 ╚═════╝ ╚══════╝╚═════╝ 

████████╗██████╗  █████╗  ██████╗███████╗██████╗ 
╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗
   ██║   ██████╔╝███████║██║     █████╗  ██████╔╝
   ██║   ██╔══██╗██╔══██║██║     ██╔══╝  ██╔══██╗
   ██║   ██║  ██║██║  ██║╚██████╗███████╗██║  ██║
   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝  ╚═╝
"""
    info_box = r"""
╔══════════════════════════════════════════════════════╗
║  USBTracer :: USB Forensic Activity CLI              ║
║                                                      ║
║  • File creation / modification / deletion tracing   ║
║  • Recycle Bin($I) parsing for deletion artifacts    ║
║  • Timeline reconstruction                            ║
║                                                      ║
║  Author : exyKim                                     ║
╚══════════════════════════════════════════════════════╝
"""
    print(banner)
    print(info_box)


# -----------------------------
# Drive detection (Windows)
# -----------------------------
def get_removable_drives():
    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()

    for letter in string.ascii_uppercase:
        if bitmask & 1:
            drive = f"{letter}:\\"
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive)
            if drive_type == 2:  # DRIVE_REMOVABLE
                drives.append(drive)
        bitmask >>= 1
    return drives


def get_volume_info(drive_root: str):
    """
    Return dict:
      label, fs_name, serial_hex, total_bytes, free_bytes
    """
    kernel32 = ctypes.windll.kernel32

    volume_name_buf = ctypes.create_unicode_buffer(1024)
    fs_name_buf = ctypes.create_unicode_buffer(1024)
    serial = ctypes.c_ulong()
    max_comp_len = ctypes.c_ulong()
    fs_flags = ctypes.c_ulong()

    ok = kernel32.GetVolumeInformationW(
        ctypes.c_wchar_p(drive_root),
        volume_name_buf,
        ctypes.sizeof(volume_name_buf),
        ctypes.byref(serial),
        ctypes.byref(max_comp_len),
        ctypes.byref(fs_flags),
        fs_name_buf,
        ctypes.sizeof(fs_name_buf),
    )

    label = volume_name_buf.value if ok else ""
    fs_name = fs_name_buf.value if ok else "UNKNOWN"
    serial_hex = f"{serial.value:08X}" if ok else "UNKNOWN"

    total_bytes, free_bytes = get_drive_size_bytes(drive_root)

    return {
        "label": label,
        "fs_name": fs_name,
        "serial_hex": serial_hex,
        "total_bytes": total_bytes,
        "free_bytes": free_bytes,
    }


def get_drive_size_bytes(drive_root: str):
    """Return (total_bytes, free_bytes) or (None, None)."""
    try:
        st = os.statvfs(drive_root)
        free = st.f_bavail * st.f_frsize
        total = st.f_blocks * st.f_frsize
        return total, free
    except Exception:
        return None, None


def select_usb(drives):
    print("\n[Detected Removable Devices]\n")
    for idx, drive in enumerate(drives, 1):
        info = get_volume_info(drive)
        label = info["label"] or "(no label)"
        fs_name = info["fs_name"]
        total = fmt_size(info["total_bytes"]) if info["total_bytes"] else "-"
        print(f"[{idx}] {drive} - {label} / {fs_name} / {total}")

    while True:
        choice = input("\nSelect a device to analyze (number): ")
        if choice.isdigit() and 1 <= int(choice) <= len(drives):
            return drives[int(choice) - 1]
        print("Invalid selection. Try again.")


# -----------------------------
# Host / time metadata
# -----------------------------
def get_host_metadata():
    user = getpass.getuser()
    hostname = socket.gethostname()
    ip = get_local_ip()

    return {
        "user": user,
        "hostname": hostname,
        "ip": ip
    }


def get_local_ip():
    """
    Get best-effort local IP without external calls.
    This does not contact the internet; it uses socket routing trick.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "UNKNOWN"


def print_scan_header(meta, usb_info, start_time):
    print("\n[Scanning Start]\n")
    print(f"User          : {meta['user']}")
    print(f"Hostname      : {meta['hostname']}")
    print(f"IP Address    : {meta['ip']}")
    print(f"Start Time    : {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Target USB    : {usb_info['drive']} - {usb_info['label']} ({usb_info['fs_name']})")
    print(f"File System   : {usb_info['fs_name']}")
    print(f"Volume Serial : {usb_info['serial_hex']}")
    if usb_info["total_bytes"] is not None:
        print(f"Total Size    : {fmt_size(usb_info['total_bytes'])}")
    if usb_info["free_bytes"] is not None:
        print(f"Free Space    : {fmt_size(usb_info['free_bytes'])}")
    print("")


def print_scan_footer(end_time, start_time, total_matches: int):
    elapsed = (end_time - start_time).total_seconds()
    print("\n[Scanning End]\n")
    print(f"End Time      : {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Elapsed Time  : {elapsed:.2f} seconds")
    print(f"Total Matches : {total_matches}")


# -----------------------------
# RAW Volume helpers (Windows)
# -----------------------------
def open_volume_raw(drive_root: str):
    """
    drive_root: 'E:\\' 형태
    return file handle for r'\\.\E:'
    """
    vol = r"\\.\{}".format(drive_root[0:2])  # 'E:' -> '\\.\E:'
    return open(vol, "rb", buffering=0)

def read_at(fh, offset: int, size: int) -> bytes:
    fh.seek(offset)
    return fh.read(size)

# -----------------------------
# FAT32 BPB parsing
# -----------------------------
def parse_fat32_bpb(fh):
    """
    Read BPB from sector 0 and return FAT32 params.
    Raises ValueError if not FAT32-like.
    """
    bpb = read_at(fh, 0, 512)

    bytes_per_sec = struct.unpack_from("<H", bpb, 0x0B)[0]
    sec_per_clus  = bpb[0x0D]
    rsvd_sec_cnt  = struct.unpack_from("<H", bpb, 0x0E)[0]
    num_fats      = bpb[0x10]
    root_ent_cnt  = struct.unpack_from("<H", bpb, 0x11)[0]  # FAT32는 보통 0
    tot_sec_16    = struct.unpack_from("<H", bpb, 0x13)[0]
    tot_sec_32    = struct.unpack_from("<I", bpb, 0x20)[0]
    fatsz_16      = struct.unpack_from("<H", bpb, 0x16)[0]
    fatsz_32      = struct.unpack_from("<I", bpb, 0x24)[0]
    root_clus     = struct.unpack_from("<I", bpb, 0x2C)[0]

    tot_sec = tot_sec_16 if tot_sec_16 != 0 else tot_sec_32
    fatsz   = fatsz_16 if fatsz_16 != 0 else fatsz_32

    # 간단 검증: FAT32는 root_ent_cnt=0, fatsz_32!=0인 경우가 많음
    if bytes_per_sec not in (512, 1024, 2048, 4096):
        raise ValueError("Invalid bytes/sector")
    if sec_per_clus == 0 or num_fats == 0 or fatsz == 0 or tot_sec == 0:
        raise ValueError("Invalid FAT params")

    first_data_sec = rsvd_sec_cnt + (num_fats * fatsz)

    return {
        "bytes_per_sec": bytes_per_sec,
        "sec_per_clus": sec_per_clus,
        "rsvd_sec_cnt": rsvd_sec_cnt,
        "num_fats": num_fats,
        "fatsz": fatsz,
        "tot_sec": tot_sec,
        "root_clus": root_clus,
        "first_data_sec": first_data_sec,
    }

def cluster_to_offset(bpb, cluster_num: int) -> int:
    """
    FAT32 data region offset:
      first_data_sec * bytes_per_sec + (cluster-2)*cluster_size
    """
    cluster_size = bpb["bytes_per_sec"] * bpb["sec_per_clus"]
    return (bpb["first_data_sec"] * bpb["bytes_per_sec"]) + ((cluster_num - 2) * cluster_size)

def fat_offset(bpb, cluster_num: int) -> int:
    """
    FAT start at rsvd_sec_cnt * bytes_per_sec
    FAT32 entry size: 4 bytes
    """
    fat_start = bpb["rsvd_sec_cnt"] * bpb["bytes_per_sec"]
    return fat_start + (cluster_num * 4)

def read_fat32_entry(fh, bpb, cluster_num: int) -> int:
    """
    Return next cluster from FAT (masked 28-bit)
    """
    off = fat_offset(bpb, cluster_num)
    ent = struct.unpack_from("<I", read_at(fh, off, 4), 0)[0]
    return ent & 0x0FFFFFFF

def iter_cluster_chain(fh, bpb, start_cluster: int, max_steps: int = 200000):
    """
    Follow FAT chain until EOC
    """
    cur = start_cluster
    steps = 0
    while cur >= 2 and cur < 0x0FFFFFF8:
        yield cur
        cur = read_fat32_entry(fh, bpb, cur)
        steps += 1
        if steps > max_steps:
            break

# -----------------------------
# FAT directory entry parsing
# -----------------------------
def is_lfn_entry(attr: int) -> bool:
    return attr == 0x0F

def decode_short_name(ent: bytes) -> str:
    name = ent[0:8]
    ext  = ent[8:11]
    # 0xE5(삭제)면 첫 글자 복원 불가 → '?'로 표시
    first = name[0]
    if first == 0xE5:
        name = bytes([ord('?')]) + name[1:]

    name_str = name.decode("ascii", errors="replace").rstrip()
    ext_str  = ext.decode("ascii", errors="replace").rstrip()
    name_str = name_str.replace("\x00", "").replace("\xFF", "")
    ext_str  = ext_str.replace("\x00", "").replace("\xFF", "")
    if ext_str:
        return f"{name_str}.{ext_str}"
    return name_str

def decode_lfn_part(ent: bytes) -> str:
    """
    LFN entry stores UTF-16LE chars in 3 regions:
      0x01-0x0A (5 chars)
      0x0E-0x19 (6 chars)
      0x1C-0x1F (2 chars)
    """
    chars = ent[0x01:0x0B] + ent[0x0E:0x1A] + ent[0x1C:0x20]
    # remove 0xFFFF padding and 0x0000 terminator
    out = b""
    for i in range(0, len(chars), 2):
        w = chars[i:i+2]
        if w == b"\x00\x00":
            break
        if w == b"\xFF\xFF":
            continue
        out += w
    return out.decode("utf-16le", errors="replace")

def fat_date_time_to_dt(date_val: int, time_val: int) -> datetime | None:
    if date_val == 0:
        return None
    year = ((date_val >> 9) & 0x7F) + 1980
    month = (date_val >> 5) & 0x0F
    day = date_val & 0x1F
    hour = (time_val >> 11) & 0x1F
    minute = (time_val >> 5) & 0x3F
    second = (time_val & 0x1F) * 2
    try:
        return datetime(year, month, day, hour, minute, second)
    except Exception:
        return None

def parse_dir_entries_from_cluster(fh, bpb, dir_start_cluster: int, parent_path: str = "", max_deleted: int = 50000):
    """
    Traverse directory cluster chain, parse entries.
    Return list of deleted file entries and subdir clusters to visit.
    """
    deleted = []
    subdirs = []

    lfn_stack = []  # LFN entries preceding a short entry

    cluster_size = bpb["bytes_per_sec"] * bpb["sec_per_clus"]

    for clus in iter_cluster_chain(fh, bpb, dir_start_cluster):
        data = read_at(fh, cluster_to_offset(bpb, clus), cluster_size)

        for i in range(0, len(data), 32):
            ent = data[i:i+32]
            if len(ent) < 32:
                continue

            first = ent[0]
            attr = ent[0x0B]

            # 0x00: no more entries
            if first == 0x00:
                lfn_stack.clear()
                return deleted, subdirs

            # LFN entry
            if is_lfn_entry(attr):
                # LFN also can be deleted; still collect parts
                lfn_stack.append(ent)
                continue

            # Volume label or special
            if attr & 0x08:
                lfn_stack.clear()
                continue

            # "." and ".."
            short = decode_short_name(ent).strip()
            if short in (".", "..", ""):
                lfn_stack.clear()
                continue

            # Build name: if LFN exists, reconstruct in reverse order
            if lfn_stack:
                # LFN stack collected in forward order as encountered; actual name is reverse
                parts = [decode_lfn_part(e) for e in reversed(lfn_stack)]
                long_name = "".join(parts).strip()
                name = long_name if long_name else short
            else:
                name = short
            lfn_stack.clear()

            # cluster hi/lo
            clus_hi = struct.unpack_from("<H", ent, 0x14)[0]
            clus_lo = struct.unpack_from("<H", ent, 0x1A)[0]
            start_clus = (clus_hi << 16) | clus_lo

            size = struct.unpack_from("<I", ent, 0x1C)[0]

            c_time = struct.unpack_from("<H", ent, 0x0E)[0]
            c_date = struct.unpack_from("<H", ent, 0x10)[0]
            m_time = struct.unpack_from("<H", ent, 0x16)[0]
            m_date = struct.unpack_from("<H", ent, 0x18)[0]

            created_dt = fat_date_time_to_dt(c_date, c_time)
            modified_dt = fat_date_time_to_dt(m_date, m_time)

            full_path = os.path.join(parent_path, name) if parent_path else name

            is_dir = bool(attr & 0x10)

            # ✅ Deleted entry check
            if first == 0xE5:
                deleted.append({
                    "time": modified_dt or created_dt,      # FAT에 "삭제시각" 없음 → 마지막 수정시각을 대표로
                    "original_path": full_path,
                    "size": size,
                    "start_cluster": start_clus,
                    "is_dir": is_dir,
                })
                if len(deleted) >= max_deleted:
                    return deleted, subdirs

            # Recurse directories (active or deleted - FTK는 삭제 폴더도 보여줌)
            # 삭제 폴더까지 들어가면 오탐/폭주 가능해서 v0.1은 "활성 폴더"만 재귀 추천
            if is_dir and first != 0xE5 and start_clus >= 2:
                subdirs.append((start_clus, full_path))

    return deleted, subdirs

def parse_fat32_deleted_entries_raw(drive_root: str, max_depth: int = 20, max_deleted: int = 50000):
    """
    Main entry:
      - open raw volume
      - parse BPB
      - recursively scan directories from root cluster
      - collect deleted entries (0xE5)
    """
    fh = open_volume_raw(drive_root)
    try:
        bpb = parse_fat32_bpb(fh)

        # Root directory begins at root_clus (FAT32)
        root_cluster = bpb["root_clus"]

        deleted_all = []
        stack = [(root_cluster, "")]  # (cluster, path)
        depth = 0

        while stack and depth < max_depth:
            next_stack = []
            for clus, path in stack:
                deleted, subdirs = parse_dir_entries_from_cluster(
                    fh, bpb, clus, parent_path=path, max_deleted=max_deleted - len(deleted_all)
                )
                deleted_all.extend(deleted)
                next_stack.extend(subdirs)
                if len(deleted_all) >= max_deleted:
                    break
            stack = next_stack
            depth += 1
            if len(deleted_all) >= max_deleted:
                break

        # 정렬
        deleted_all.sort(key=lambda x: x["time"] or datetime.min)
        return deleted_all

    finally:
        fh.close()

# -----------------------------
# Utilities
# -----------------------------
def fmt_dt(dt: datetime | None) -> str:
    if not dt:
        return "-"
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def fmt_size(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "-"
    if num_bytes < 1024:
        return f"{num_bytes} B"
    kb = num_bytes / 1024
    if kb < 1024:
        return f"{kb:.1f} KB"
    mb = kb / 1024
    if mb < 1024:
        return f"{mb:.1f} MB"
    gb = mb / 1024
    return f"{gb:.2f} GB"


def safe_stat(path: str):
    try:
        return os.stat(path)
    except Exception:
        return None


# -----------------------------
# Core: file scan (Created/Modified)
# -----------------------------
def scan_files(base_path: str, max_files: int = 200000):
    results = []
    count = 0

    for root, dirs, files in os.walk(base_path):
        for name in files:
            full_path = os.path.join(root, name)
            st = safe_stat(full_path)
            if not st:
                continue

            ctime = datetime.fromtimestamp(st.st_ctime)
            mtime = datetime.fromtimestamp(st.st_mtime)

            results.append({
                "path": full_path,
                "ctime": ctime,
                "mtime": mtime,
                "size": st.st_size
            })

            count += 1
            if count >= max_files:
                return results

    return results


def classify_created_modified(files):
    created = []
    modified = []

    for f in files:
        ctime = f["ctime"]
        mtime = f["mtime"]

        # within 2 seconds -> created
        if abs((mtime - ctime).total_seconds()) <= 2:
            created.append({"time": ctime, "path": f["path"], "size": f["size"]})
        else:
            modified.append({"time": mtime, "path": f["path"], "size": f["size"]})

    created.sort(key=lambda x: x["time"])
    modified.sort(key=lambda x: x["time"])
    return created, modified


# -----------------------------
# Deleted: Recycle Bin ($I parsing)
# -----------------------------
def parse_recycle_bin(base_path: str):
    recycle_root = os.path.join(base_path, "$RECYCLE.BIN")
    deleted_events = []

    if not os.path.exists(recycle_root):
        return deleted_events

    for root, dirs, files in os.walk(recycle_root):
        for name in files:
            if not name.startswith("$I"):
                continue
            full_path = os.path.join(root, name)
            evt = parse_i_file(full_path)
            if evt:
                deleted_events.append(evt)

    deleted_events.sort(key=lambda x: x["time"] or datetime.min)
    return deleted_events


def parse_i_file(i_path: str):
    try:
        with open(i_path, "rb") as f:
            data = f.read()
        if len(data) < 0x20:
            return None

        # <Q version, <Q original_size, <Q FILETIME
        _ver = struct.unpack_from("<Q", data, 0x00)[0]
        orig_size = struct.unpack_from("<Q", data, 0x08)[0]
        filetime = struct.unpack_from("<Q", data, 0x10)[0]
        deleted_time = filetime_to_dt(filetime)

        raw = data[0x18:]
        end = raw.find(b"\x00\x00")
        if end != -1:
            raw = raw[:end]
        original_path = raw.decode("utf-16le", errors="replace")

        return {"time": deleted_time, "original_path": original_path or "(unknown)", "size": orig_size}
    except Exception:
        return None


def filetime_to_dt(filetime: int):
    # FILETIME: 100ns ticks since 1601-01-01
    if filetime == 0:
        return None
    from datetime import timedelta, timezone
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    dt_utc = epoch + timedelta(seconds=filetime / 10_000_000)
    return dt_utc.astimezone().replace(tzinfo=None)


# -----------------------------
# Timeline + output
# -----------------------------
def build_timeline(created, modified, deleted):
    timeline = []
    for e in created:
        timeline.append({"time": e["time"], "action": "CREATED", "path": e["path"], "size": e.get("size")})
    for e in modified:
        timeline.append({"time": e["time"], "action": "MODIFIED", "path": e["path"], "size": e.get("size")})
    for e in deleted:
        timeline.append({"time": e["time"], "action": "DELETED", "path": e["original_path"], "size": e.get("size")})

    timeline.sort(key=lambda x: x["time"] or datetime.min)
    return timeline


def print_tables(created, modified, deleted, timeline):
    print("\n[CREATED FILES]")
    print(tabulate([[fmt_dt(e["time"]), e["path"], fmt_size(e.get("size"))] for e in created],
                   headers=["Time", "Path", "Size"], tablefmt="grid"))

    print("\n[MODIFIED FILES]")
    print(tabulate([[fmt_dt(e["time"]), e["path"], fmt_size(e.get("size"))] for e in modified],
                   headers=["Time", "Path", "Size"], tablefmt="grid"))

    print("\n[DELETED FILES]")
    print(tabulate([[fmt_dt(e["time"]), e["original_path"], fmt_size(e.get("size"))] for e in deleted],
                   headers=["Time", "Original Path", "Size"], tablefmt="grid"))

    print("\n[FILE ACTIVITY TIMELINE]")
    print(tabulate([[fmt_dt(e["time"]), e["action"], e["path"]] for e in timeline],
                   headers=["Time", "Action", "Path"], tablefmt="grid"))


def show_loading():
    steps = [
        "Scanning file system",
        "Collecting file metadata",
        "Parsing deletion artifacts ($RECYCLE.BIN)",
        "Building activity timeline"
    ]
    print("\n[USBTracer] Analyzing selected device...\n")
    for step in steps:
        print(f" - {step}...")
        time.sleep(0.35)


# -----------------------------
# Main
# -----------------------------
def main():
    print_banner()
    input("\nPress ENTER to scan connected USB devices...")

    drives = get_removable_drives()
    if not drives:
        print("No removable USB devices detected.")
        return

    selected = select_usb(drives)

    # --- Start metadata
    start_time = datetime.now()
    meta = get_host_metadata()
    vol = get_volume_info(selected)

    usb_info = {
        "drive": selected,
        "label": vol["label"] or "(no label)",
        "fs_name": vol["fs_name"],
        "serial_hex": vol["serial_hex"],
        "total_bytes": vol["total_bytes"],
        "free_bytes": vol["free_bytes"],
    }

    print_scan_header(meta, usb_info, start_time)

    # --- Analysis
    show_loading()

    # 1) Created / Modified (논리 파일시스템)
    files = scan_files(selected)
    created, modified = classify_created_modified(files)

    # 2) Deleted (파일시스템 기반)
    fs = usb_info["fs_name"].upper()
    deleted = []

    if fs == "FAT32":
        print("[*] FAT32 detected → scanning RAW directory entries (0xE5)")
        try:
            deleted = parse_fat32_deleted_entries_raw(selected)
            print(f"[*] FAT32 deleted entries found: {len(deleted)}")
        except PermissionError:
            print("[!] RAW volume access denied (run as Administrator)")
        except Exception as e:
            print(f"[!] FAT32 RAW parsing failed: {e}")

        # FAT32에서 휴지통은 의미 없지만, 보조로 병합 가능
        rb = parse_recycle_bin(selected)
        if rb:
            print(f"[*] Recycle Bin entries merged: {len(rb)}")
            deleted.extend(rb)

    else:
        print(f"[*] {fs} detected → Recycle Bin only (RAW parser not implemented)")
        deleted = parse_recycle_bin(selected)

    # 3) Timeline
    timeline = build_timeline(created, modified, deleted)

    # --- Output
    print_tables(created, modified, deleted, timeline)

    # --- End metadata
    end_time = datetime.now()
    total_matches = len(created) + len(modified) + len(deleted)
    print_scan_footer(end_time, start_time, total_matches)

if __name__ == "__main__":
    main()
