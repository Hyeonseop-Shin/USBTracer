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
# NTFS BPB / MFT parsing
# -----------------------------
def parse_ntfs_bpb(fh):
    """Read NTFS boot sector and return params. Raises ValueError if not NTFS."""
    bpb = read_at(fh, 0, 512)

    if bpb[3:11] != b"NTFS    ":
        raise ValueError("Not an NTFS volume (OEM signature mismatch)")

    bytes_per_sec = struct.unpack_from("<H", bpb, 0x0B)[0]
    sec_per_clus  = bpb[0x0D]
    total_sectors = struct.unpack_from("<Q", bpb, 0x28)[0]
    mft_cluster   = struct.unpack_from("<Q", bpb, 0x30)[0]
    mft_rec_raw   = struct.unpack_from("<b", bpb, 0x40)[0]  # signed int8

    if bytes_per_sec not in (512, 1024, 2048, 4096):
        raise ValueError("Invalid NTFS bytes/sector")
    if sec_per_clus == 0:
        raise ValueError("Invalid NTFS sectors/cluster")

    cluster_size = bytes_per_sec * sec_per_clus

    if mft_rec_raw > 0:
        mft_record_size_bytes = mft_rec_raw * cluster_size
    else:
        mft_record_size_bytes = 1 << (-mft_rec_raw)

    return {
        "bytes_per_sec": bytes_per_sec,
        "sec_per_clus": sec_per_clus,
        "total_sectors": total_sectors,
        "mft_cluster": mft_cluster,
        "mft_record_size_bytes": mft_record_size_bytes,
        "cluster_size": cluster_size,
    }


def apply_fixup(data: bytes, bytes_per_sec: int):
    """Apply NTFS fixup array. Returns corrected bytearray or None if corrupt."""
    buf = bytearray(data)
    fixup_offset = struct.unpack_from("<H", buf, 0x04)[0]
    fixup_count  = struct.unpack_from("<H", buf, 0x06)[0]

    if fixup_count < 2 or fixup_offset + fixup_count * 2 > len(buf):
        return None

    signature = struct.unpack_from("<H", buf, fixup_offset)[0]

    for i in range(fixup_count - 1):
        pos = (i + 1) * bytes_per_sec - 2
        if pos + 2 > len(buf):
            break
        actual = struct.unpack_from("<H", buf, pos)[0]
        if actual != signature:
            return None
        replacement = struct.unpack_from("<H", buf, fixup_offset + 2 + i * 2)[0]
        struct.pack_into("<H", buf, pos, replacement)

    return buf


def parse_mft_record(data: bytes, bytes_per_sec: int):
    """Parse a single MFT record. Returns dict or None."""
    if len(data) < 48:
        return None
    if data[0:4] != b"FILE":
        return None

    buf = apply_fixup(data, bytes_per_sec)
    if buf is None:
        return None

    flags = struct.unpack_from("<H", buf, 0x16)[0]
    is_deleted = not (flags & 0x01)
    is_dir     = bool(flags & 0x02)

    first_attr_offset = struct.unpack_from("<H", buf, 0x14)[0]
    if first_attr_offset < 0x30 or first_attr_offset >= len(buf):
        return None

    filename = None
    parent_ref = None
    created = None
    modified = None
    size = 0
    start_cluster = 0
    has_attribute_list = False
    fn_size = 0

    offset = first_attr_offset
    while offset + 8 <= len(buf):
        attr_type = struct.unpack_from("<I", buf, offset)[0]
        if attr_type == 0xFFFFFFFF or attr_type == 0:
            break

        attr_len = struct.unpack_from("<I", buf, offset + 4)[0]
        if attr_len == 0 or offset + attr_len > len(buf):
            break

        resident_flag = buf[offset + 0x08] if offset + 0x09 <= len(buf) else 1

        # $STANDARD_INFORMATION (0x10) — timestamps
        if attr_type == 0x10 and resident_flag == 0:
            if offset + 0x16 <= len(buf):
                content_offset = struct.unpack_from("<H", buf, offset + 0x14)[0]
                val = offset + content_offset
                if val + 0x10 <= len(buf):
                    created  = filetime_to_dt(struct.unpack_from("<Q", buf, val + 0x00)[0])
                    modified = filetime_to_dt(struct.unpack_from("<Q", buf, val + 0x08)[0])

        # $ATTRIBUTE_LIST (0x20) — completeness flag
        elif attr_type == 0x20:
            has_attribute_list = True

        # $FILE_NAME (0x30) — name and parent
        elif attr_type == 0x30 and resident_flag == 0:
            if offset + 0x16 <= len(buf):
                content_offset = struct.unpack_from("<H", buf, offset + 0x14)[0]
                val = offset + content_offset
                if val + 0x42 <= len(buf):
                    p_ref     = struct.unpack_from("<Q", buf, val + 0x00)[0]
                    p_ref_num = p_ref & 0x0000FFFFFFFFFFFF
                    fn_real   = struct.unpack_from("<Q", buf, val + 0x30)[0]
                    fn_len    = buf[val + 0x40]
                    ns        = buf[val + 0x41]

                    if ns == 0x02 and filename is not None:
                        pass  # skip DOS name if we already have a better one
                    elif val + 0x42 + fn_len * 2 <= len(buf):
                        fn_bytes = buf[val + 0x42 : val + 0x42 + fn_len * 2]
                        fn = fn_bytes.decode("utf-16le", errors="replace")
                        filename   = fn
                        parent_ref = p_ref_num
                        fn_size    = fn_real

        # $DATA (0x80) — authoritative file size + start cluster
        elif attr_type == 0x80:
            if resident_flag == 0:
                if offset + 0x14 <= len(buf):
                    size = struct.unpack_from("<I", buf, offset + 0x10)[0]
            else:
                if offset + 0x38 <= len(buf):
                    size = struct.unpack_from("<Q", buf, offset + 0x30)[0]
                # Extract start cluster from first data run
                if offset + 0x22 <= len(buf):
                    runs_off = struct.unpack_from("<H", buf, offset + 0x20)[0]
                    rs = offset + runs_off
                    if rs < offset + attr_len:
                        hdr = buf[rs]
                        if hdr != 0:
                            l_sz = hdr & 0x0F
                            o_sz = (hdr >> 4) & 0x0F
                            if rs + 1 + l_sz + o_sz <= len(buf) and o_sz > 0:
                                start_cluster = int.from_bytes(
                                    buf[rs + 1 + l_sz : rs + 1 + l_sz + o_sz],
                                    byteorder="little",
                                )

        offset += attr_len

    if size == 0 and fn_size > 0:
        size = fn_size

    if filename is None:
        return None

    return {
        "flags": flags,
        "is_deleted": is_deleted,
        "is_dir": is_dir,
        "filename": filename,
        "parent_ref": parent_ref,
        "created": created,
        "modified": modified,
        "size": size,
        "start_cluster": start_cluster,
        "has_attribute_list": has_attribute_list,
    }


def get_mft_total_size(fh, bpb):
    """Read $MFT record 0. Returns (total_bytes, first_extent_bytes, is_fragmented) or None."""
    rec_size  = bpb["mft_record_size_bytes"]
    mft_start = bpb["mft_cluster"] * bpb["cluster_size"]
    data = read_at(fh, mft_start, rec_size)

    if data[:4] != b"FILE":
        return None

    buf = apply_fixup(data, bpb["bytes_per_sec"])
    if buf is None:
        return None

    first_attr = struct.unpack_from("<H", buf, 0x14)[0]
    if first_attr < 0x30 or first_attr >= len(buf):
        return None

    offset = first_attr

    while offset + 8 <= len(buf):
        attr_type = struct.unpack_from("<I", buf, offset)[0]
        if attr_type == 0xFFFFFFFF or attr_type == 0:
            break
        attr_len = struct.unpack_from("<I", buf, offset + 4)[0]
        if attr_len == 0 or offset + attr_len > len(buf):
            break

        if attr_type == 0x80:  # $DATA
            resident_flag = buf[offset + 0x08]
            if resident_flag != 0 and offset + 0x38 <= len(buf):
                total_size = struct.unpack_from("<Q", buf, offset + 0x30)[0]

                # Detect fragmentation via data runs
                first_extent_bytes = total_size
                is_fragmented = False
                if offset + 0x22 <= len(buf):
                    runs_off = struct.unpack_from("<H", buf, offset + 0x20)[0]
                    runs_start = offset + runs_off
                    if runs_start < offset + attr_len:
                        hdr = buf[runs_start]
                        if hdr != 0:
                            len_sz = hdr & 0x0F
                            off_sz = (hdr >> 4) & 0x0F
                            if runs_start + 1 + len_sz + off_sz <= len(buf) and len_sz > 0:
                                run_clusters = int.from_bytes(
                                    buf[runs_start + 1 : runs_start + 1 + len_sz],
                                    byteorder="little",
                                )
                                first_extent_bytes = run_clusters * bpb["cluster_size"]
                                next_hdr_pos = runs_start + 1 + len_sz + off_sz
                                if next_hdr_pos < offset + attr_len and buf[next_hdr_pos] != 0:
                                    is_fragmented = True

                return (total_size, first_extent_bytes, is_fragmented)

        offset += attr_len

    return None


def reconstruct_ntfs_path(parent_map, record_num, rec):
    """Walk parent chain to build full path."""
    parts = [rec["filename"]]
    prefix = ""

    if rec["has_attribute_list"]:
        prefix = "[partial]"

    current_parent = rec["parent_ref"]
    depth = 0

    while current_parent is not None and depth < 20:
        if current_parent == 5:  # MFT record 5 = root directory
            break
        if current_parent not in parent_map:
            prefix = prefix or "[orphan]"
            break

        parent_name, grandparent = parent_map[current_parent]
        parts.append(parent_name)
        current_parent = grandparent
        depth += 1

    parts.reverse()
    path = os.path.join(*parts) if parts else rec["filename"]
    if prefix:
        path = f"{prefix}/{path}"
    return path


def parse_ntfs_deleted_entries_raw(drive_root: str, max_deleted: int = 50000):
    """Open NTFS volume, parse MFT, collect deleted entries."""
    fh = open_volume_raw(drive_root)
    try:
        bpb = parse_ntfs_bpb(fh)
        rec_size  = bpb["mft_record_size_bytes"]
        mft_start = bpb["mft_cluster"] * bpb["cluster_size"]

        mft_info = get_mft_total_size(fh, bpb)
        if mft_info is not None:
            total_size, first_extent_bytes, is_fragmented = mft_info
            if is_fragmented:
                print("[!] Fragmented MFT detected -- only the first extent will be parsed.")
                scannable_bytes = min(total_size, first_extent_bytes)
            else:
                scannable_bytes = total_size
            total_records = scannable_bytes // rec_size
        else:
            total_records = 100000  # fallback

        parent_map = {}   # record_num -> (filename, parent_ref)
        deleted = []
        corrupt_count = 0

        for i in range(total_records):
            if i > 0 and i % 10000 == 0:
                print(f"\r[*] MFT progress: {i} / {total_records} records...", end="", flush=True)

            file_offset = mft_start + i * rec_size
            try:
                data = read_at(fh, file_offset, rec_size)
            except Exception:
                corrupt_count += 1
                continue

            if len(data) < rec_size:
                break

            if data[:4] == b"\x00\x00\x00\x00":
                continue

            rec = parse_mft_record(data, bpb["bytes_per_sec"])
            if rec is None:
                corrupt_count += 1
                continue

            if len(parent_map) < 2_000_000:
                parent_map[i] = (rec["filename"], rec["parent_ref"])

            if rec["is_deleted"]:
                deleted.append({"record_num": i, "rec": rec})
                if len(deleted) >= max_deleted:
                    break

        print()  # newline after progress

        if corrupt_count > 0:
            print(f"[*] Skipped {corrupt_count} corrupt MFT records")
        if len(parent_map) >= 2_000_000:
            print("[!] MFT parent map capped at 2M entries -- some paths may show as [orphan]")

        results = []
        for entry in deleted:
            rec = entry["rec"]
            path = reconstruct_ntfs_path(parent_map, entry["record_num"], rec)
            results.append({
                "time": rec["modified"] or rec["created"],
                "original_path": path,
                "size": rec["size"],
                "start_cluster": rec["start_cluster"],
                "is_dir": rec["is_dir"],
            })

        results.sort(key=lambda x: x["time"] or datetime.min)
        return results

    finally:
        fh.close()


# -----------------------------
# exFAT VBR / directory parsing
# -----------------------------
def parse_exfat_vbr(fh):
    """Read exFAT Volume Boot Record. Raises ValueError if not exFAT."""
    vbr = read_at(fh, 0, 512)

    if vbr[3:11] != b"EXFAT   ":
        raise ValueError("Not an exFAT volume (signature mismatch)")

    fat_offset          = struct.unpack_from("<I", vbr, 0x50)[0]
    cluster_heap_offset = struct.unpack_from("<I", vbr, 0x58)[0]
    cluster_count       = struct.unpack_from("<I", vbr, 0x5C)[0]
    root_dir_cluster    = struct.unpack_from("<I", vbr, 0x60)[0]

    bps_shift = vbr[0x6C]
    spc_shift = vbr[0x6D]
    bytes_per_sec = 1 << bps_shift
    sec_per_clus  = 1 << spc_shift
    cluster_size  = bytes_per_sec * sec_per_clus

    if bytes_per_sec not in (512, 1024, 2048, 4096):
        raise ValueError("Invalid exFAT bytes/sector")

    return {
        "bytes_per_sec": bytes_per_sec,
        "sec_per_clus": sec_per_clus,
        "cluster_heap_offset": cluster_heap_offset,
        "cluster_count": cluster_count,
        "root_dir_cluster": root_dir_cluster,
        "fat_offset": fat_offset,
        "cluster_size": cluster_size,
    }


def exfat_cluster_to_offset(vbr, cluster_num: int) -> int:
    return (vbr["cluster_heap_offset"] * vbr["bytes_per_sec"]) + (
        (cluster_num - 2) * vbr["cluster_size"]
    )


def read_exfat_fat_entry(fh, vbr, cluster_num: int) -> int:
    fat_start = vbr["fat_offset"] * vbr["bytes_per_sec"]
    off = fat_start + cluster_num * 4
    return struct.unpack_from("<I", read_at(fh, off, 4), 0)[0]


def iter_exfat_cluster_chain(fh, vbr, start_cluster: int,
                             no_fat_chain: bool = False,
                             data_length: int = 0,
                             max_steps: int = 200000):
    """Follow exFAT cluster chain. If NoFatChain, yield contiguous clusters."""
    if no_fat_chain and data_length > 0:
        num_clusters = (data_length + vbr["cluster_size"] - 1) // vbr["cluster_size"]
        for i in range(num_clusters):
            yield start_cluster + i
        return

    cur = start_cluster
    steps = 0
    while cur >= 2 and cur != 0xFFFFFFFF:
        yield cur
        cur = read_exfat_fat_entry(fh, vbr, cur)
        steps += 1
        if steps > max_steps:
            break


def exfat_timestamp_to_dt(ts_uint32: int, utc_offset_byte: int = 0x00):
    """Convert exFAT timestamp uint32 + UTC offset byte to datetime."""
    if ts_uint32 == 0:
        return None

    date_val = (ts_uint32 >> 16) & 0xFFFF
    time_val = ts_uint32 & 0xFFFF

    dt = fat_date_time_to_dt(date_val, time_val)
    if dt is None:
        return None

    if utc_offset_byte & 0x80:
        raw = utc_offset_byte & 0x7F
        offset_val = raw - 128 if raw >= 64 else raw
        from datetime import timedelta, timezone
        utc_dt = dt - timedelta(minutes=offset_val * 15)
        utc_dt = utc_dt.replace(tzinfo=timezone.utc)
        return utc_dt.astimezone().replace(tzinfo=None)

    return dt


def parse_exfat_dir_entries(fh, vbr, dir_start_cluster: int,
                            parent_path: str = "", max_deleted: int = 50000):
    """Parse exFAT directory. Return (deleted_entries, subdirs_to_visit)."""
    deleted = []
    subdirs = []
    cluster_size = vbr["cluster_size"]

    dir_data = bytearray()
    max_dir_bytes = 100 * 1024 * 1024  # 100 MB safety cap
    for clus in iter_exfat_cluster_chain(fh, vbr, dir_start_cluster):
        chunk = read_at(fh, exfat_cluster_to_offset(vbr, clus), cluster_size)
        dir_data.extend(chunk)
        if len(dir_data) > max_dir_bytes:
            break

    i = 0
    while i + 32 <= len(dir_data):
        ent = dir_data[i:i + 32]
        entry_type = ent[0]

        if entry_type == 0x00:
            break

        # System metadata (Bitmap 0x81/0x01, Upcase 0x82/0x02, Label 0x83/0x03)
        type_code = entry_type & 0x7F
        if type_code in (0x01, 0x02, 0x03, 0x04):
            i += 32
            continue

        # Orphaned secondary entries without preceding primary
        if type_code in (0x40, 0x41):
            i += 32
            continue

        # File Directory Entry (active 0x85 / deleted 0x05)
        if type_code == 0x05:
            is_deleted_entry = not (entry_type & 0x80)
            secondary_count = ent[0x01]

            if secondary_count == 0:
                i += 32
                continue

            if i + (1 + secondary_count) * 32 > len(dir_data):
                break

            attr_flags = struct.unpack_from("<H", ent, 0x04)[0]
            is_dir_ent = bool(attr_flags & 0x10)
            create_ts  = struct.unpack_from("<I", ent, 0x08)[0]
            modify_ts  = struct.unpack_from("<I", ent, 0x0C)[0]
            create_utc = ent[0x16]
            modify_utc = ent[0x17]

            stream_ext = None
            name_parts = []
            valid_set  = True

            for j in range(secondary_count):
                sec_ent  = dir_data[i + (1 + j) * 32 : i + (2 + j) * 32]
                sec_type = sec_ent[0] & 0x7F

                if j == 0:
                    if sec_type != 0x40:
                        valid_set = False
                        break
                    stream_ext = sec_ent
                else:
                    if sec_type != 0x41:
                        valid_set = False
                        break
                    name_parts.append(sec_ent)

            if not valid_set or stream_ext is None:
                i += (1 + secondary_count) * 32
                continue

            sec_flags    = stream_ext[0x01]
            no_fat_chain = bool(sec_flags & 0x01)
            name_length  = stream_ext[0x03]
            first_clus   = struct.unpack_from("<I", stream_ext, 0x14)[0]
            data_length  = struct.unpack_from("<Q", stream_ext, 0x18)[0]

            name_chars = b""
            for np in name_parts:
                name_chars += np[0x02:0x02 + 30]
            name_bytes = name_chars[: name_length * 2]
            filename = name_bytes.decode("utf-16le", errors="replace")

            full_path  = os.path.join(parent_path, filename) if parent_path else filename
            created_dt  = exfat_timestamp_to_dt(create_ts, create_utc)
            modified_dt = exfat_timestamp_to_dt(modify_ts, modify_utc)

            if is_deleted_entry:
                deleted.append({
                    "time": modified_dt or created_dt,
                    "original_path": full_path,
                    "size": data_length,
                    "start_cluster": first_clus,
                    "is_dir": is_dir_ent,
                })
                if len(deleted) >= max_deleted:
                    break

            if not is_deleted_entry and is_dir_ent and first_clus >= 2:
                subdirs.append((first_clus, full_path))

            i += (1 + secondary_count) * 32
            continue

        i += 32

    return deleted, subdirs


def parse_exfat_deleted_entries_raw(drive_root: str, max_depth: int = 20,
                                    max_deleted: int = 50000):
    """Recursively scan exFAT directories for deleted entries."""
    fh = open_volume_raw(drive_root)
    try:
        vbr = parse_exfat_vbr(fh)
        root_cluster = vbr["root_dir_cluster"]

        deleted_all = []
        stack = [(root_cluster, "")]
        depth = 0

        while stack and depth < max_depth:
            next_stack = []
            for clus, path in stack:
                d, subs = parse_exfat_dir_entries(
                    fh, vbr, clus, parent_path=path,
                    max_deleted=max_deleted - len(deleted_all),
                )
                deleted_all.extend(d)
                next_stack.extend(subs)
                if len(deleted_all) >= max_deleted:
                    break
            stack = next_stack
            depth += 1
            if len(deleted_all) >= max_deleted:
                break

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
        "Parsing raw filesystem structures (MFT / directory entries)",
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

        rb = parse_recycle_bin(selected)
        if rb:
            print(f"[*] Recycle Bin entries merged: {len(rb)}")
            deleted.extend(rb)

    elif fs == "NTFS":
        print("[*] NTFS detected → scanning MFT for deleted records")
        print("[*] Note: NTFS parser handles single-record entries. Files with attribute lists may not be fully detected.")
        try:
            deleted = parse_ntfs_deleted_entries_raw(selected)
            print(f"[*] NTFS deleted entries found: {len(deleted)}")
        except PermissionError:
            print("[!] RAW volume access denied (run as Administrator)")
        except Exception as e:
            print(f"[!] NTFS MFT parsing failed: {e}")

        rb = parse_recycle_bin(selected)
        if rb:
            print(f"[*] Recycle Bin entries merged: {len(rb)}")
            deleted.extend(rb)

    elif fs == "EXFAT":
        print("[*] exFAT detected → scanning directory entries for deleted files")
        try:
            deleted = parse_exfat_deleted_entries_raw(selected)
            print(f"[*] exFAT deleted entries found: {len(deleted)}")
        except PermissionError:
            print("[!] RAW volume access denied (run as Administrator)")
        except Exception as e:
            print(f"[!] exFAT directory parsing failed: {e}")

        rb = parse_recycle_bin(selected)
        if rb:
            print(f"[*] Recycle Bin entries merged: {len(rb)}")
            deleted.extend(rb)

    else:
        print(f"[*] {fs} detected → Recycle Bin only")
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
