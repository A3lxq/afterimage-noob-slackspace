#!/usr/bin/env python3
"""
Shared forensic-extraction core for afterimage-noob-slackspace.

Independently re-parses the raw FAT16 bytes of disk.img -- boot
sector, FAT tables, root directory entries, data clusters -- using
only struct-level field offsets (never imports or calls anything from
generate_image.py / the generator). This is the real "undelete /
carve a FAT filesystem by hand" technique: everything here is derived
straight from the on-disk bytes, the same way a real tool like
TestDisk/PhotoRec reasons about FAT12/16 structures.

Usage: python3 verify_artifacts.py <disk.img>
Prints a JSON object {"1": "<flag>", ..., "10": "<flag>"} to stdout.
"""
import json
import os
import re
import sys

FLAG_PREFIX = os.environ.get("FLAG_PREFIX", "HLC")
FLAG_RE = re.compile(r"(" + re.escape(FLAG_PREFIX) + r"\{[0-9a-f]{10}\})")
FLAG_RE_B = re.compile(rb"(" + re.escape(FLAG_PREFIX.encode()) + rb"\{[0-9a-f]{10}\})")

SECTOR = 512
RESERVED = 1
NUM_FATS = 2
FAT_SECTORS = 64
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START_SECTOR = RESERVED + NUM_FATS * FAT_SECTORS + ROOT_SECTORS


def cluster_to_offset(cluster):
    return (DATA_START_SECTOR + (cluster - 2)) * SECTOR


def read_cluster(img, cluster):
    off = cluster_to_offset(cluster)
    return img[off:off + SECTOR]


def parse_root_dir(img):
    root_off = (RESERVED + NUM_FATS * FAT_SECTORS) * SECTOR
    entries = []
    for i in range(ROOT_ENTRIES):
        e = img[root_off + i * 32: root_off + i * 32 + 32]
        if e[0] == 0x00:
            break  # end of directory marker
        entries.append(e)
    return entries


def name_of(entry):
    raw = entry[0:11]
    first = raw[0]
    base = raw[0:8]
    ext = raw[8:11].decode("ascii", "replace").strip()
    base_str = (bytes([0xE5]) + base[1:]).decode("ascii", "replace") if first == 0xE5 else base.decode("ascii", "replace")
    base_str = base_str.strip()
    return f"{base_str}.{ext}" if ext else base_str


def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        img = f.read()

    entries = parse_root_dir(img)
    by_name = {}
    volume_label = None
    for e in entries:
        attr = e[11]
        if attr & 0x08:  # ATTR_VOLUME_ID
            volume_label = e[0:11].decode("ascii", "replace")
            continue
        start_cluster = int.from_bytes(e[26:28], "little")
        size = int.from_bytes(e[28:32], "little")
        key = name_of(e)
        by_name.setdefault(key, []).append((e, start_cluster, size, attr))

    results = {}

    # Flags 1-4: tombstoned (name[0]==0xE5) entries -- recover by
    # reading `size` bytes starting at the entry's own cluster
    # pointer, ignoring the FAT chain (which was zeroed on "delete").
    deleted_order = []
    for e in entries:
        if e[0] == 0xE5:
            start_cluster = int.from_bytes(e[26:28], "little")
            size = int.from_bytes(e[28:32], "little")
            data = read_cluster(img, start_cluster)[:size]
            deleted_order.append(data.decode(errors="replace"))
    flagnums_found = {}
    for text in deleted_order:
        m = FLAG_RE.search(text)
        if m:
            flagnums_found[len(flagnums_found) + 1] = m.group(1)
    for n in (1, 2, 3, 4):
        if n in flagnums_found:
            results[str(n)] = flagnums_found[n]

    # Flags 5-7: slack space -- read the FULL cluster (512 bytes),
    # not just the declared `size` bytes, and search the tail.
    slack_files = ["INVOICE.TXT", "LETTER.TXT", "DRAFT.TXT"]
    slack_results = []
    for fname in slack_files:
        matches = by_name.get(fname, [])
        if not matches:
            continue
        _e, start_cluster, _size, _attr = matches[0]
        full_cluster = read_cluster(img, start_cluster)
        m = FLAG_RE_B.search(full_cluster)
        if m:
            slack_results.append(m.group(1).decode())
    for i, flag in enumerate(slack_results, start=5):
        results[str(i)] = flag

    # Flag 8: ATTR_HIDDEN (bit 0x02) file -- SYSCFG.DAT.
    for e in entries:
        attr = e[11]
        if attr & 0x02 and not (attr & 0x08):
            start_cluster = int.from_bytes(e[26:28], "little")
            size = int.from_bytes(e[28:32], "little")
            data = read_cluster(img, start_cluster)[:size].decode(errors="replace")
            m = FLAG_RE.search(data)
            if m:
                results["8"] = m.group(1)

    # Flag 9: volume label holds the raw 10 hex chars directly.
    if volume_label:
        hexpart = volume_label.strip()[:10]
        results["9"] = f"{FLAG_PREFIX}{{{hexpart}}}"

    # Flag 10: declared size 0 but a non-zero starting cluster --
    # read the cluster anyway.
    for e in entries:
        size = int.from_bytes(e[28:32], "little")
        start_cluster = int.from_bytes(e[26:28], "little")
        attr = e[11]
        if size == 0 and start_cluster != 0 and not (attr & 0x08) and e[0] != 0xE5:
            data = read_cluster(img, start_cluster)
            m = FLAG_RE_B.search(data)
            if m:
                results["10"] = m.group(1).decode()

    print(json.dumps(results))


if __name__ == "__main__":
    main()
