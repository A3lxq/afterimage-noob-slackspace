#!/usr/bin/env python3
"""
Generates disk.img -- a small, genuine FAT16 filesystem image -- for
afterimage-noob-slackspace. Hand-built sector-by-sector (no mtools/
mkfs.vfat dependency) so every byte, including the "forensic residue",
is deliberate and reproducible from CTF_SECRET.

Layout (512-byte sectors, 1 sector/cluster, 2 FATs):
  sector 0          boot sector / BPB
  sectors 1-128     FAT #1 (64 sectors) + FAT #2 (64 sectors)
  sectors 129-160   root directory (512 entries x 32 bytes = 32 sectors)
  sectors 161+      data region (cluster 2 = sector 161)

Ten genuine forensic artifacts, matching the 10 scoring flags:
  1-4  "deleted" files: directory entry's name is zeroed with the
       classic 0xE5 tombstone byte, but the starting cluster + size
       fields and the actual cluster data are left untouched (their
       FAT chain entries ARE zeroed, like a real delete) -- recoverable
       by reading size bytes starting at the dir entry's own cluster
       pointer, the textbook "undelete a FAT file" technique.
  5-7  file slack space: three ordinary, still-listed files whose
       logical size is smaller than their one allocated cluster: bytes
       beyond the logical EOF (up to the 512-byte cluster boundary)
       hold the flag, modeling leftover data from whatever used to
       occupy that cluster.
  8    a file with the ATTR_HIDDEN bit set in its directory entry --
       absent from a naive listing that skips hidden entries, present
       to anyone who parses every raw 32-byte directory entry.
  9    the volume label itself (an 11-byte SFN-style directory entry
       with ATTR_VOLUME_ID set) holds the flag's raw 10 hex chars.
 10    a file truncated to a declared size of 0 whose directory entry
       still points at a real, non-freed starting cluster -- the
       classic "metadata says empty, data says otherwise" residue.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(__file__))
from generate_flags import flag_for  # noqa: E402

SECTOR = 512
RESERVED = 1
NUM_FATS = 2
FAT_SECTORS = 64
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR  # 32
TOTAL_SECTORS = 16384
DATA_START_SECTOR = RESERVED + NUM_FATS * FAT_SECTORS + ROOT_SECTORS  # 161


def cluster_to_sector(cluster):
    return DATA_START_SECTOR + (cluster - 2)


def build_boot_sector(vol_id):
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", bs, 11, SECTOR)          # bytes per sector
    bs[13] = 1                                       # sectors per cluster
    struct.pack_into("<H", bs, 14, RESERVED)          # reserved sectors
    bs[16] = NUM_FATS
    struct.pack_into("<H", bs, 17, ROOT_ENTRIES)
    struct.pack_into("<H", bs, 19, TOTAL_SECTORS)     # fits in 16 bits
    bs[21] = 0xF8                                     # media descriptor
    struct.pack_into("<H", bs, 22, FAT_SECTORS)       # FAT size (16-bit FAT)
    struct.pack_into("<H", bs, 24, 32)                # sectors per track
    struct.pack_into("<H", bs, 26, 64)                # number of heads
    struct.pack_into("<I", bs, 28, 0)                 # hidden sectors
    struct.pack_into("<I", bs, 32, 0)                 # total sectors 32 (unused, using 16-bit field)
    bs[36] = 0x80                                      # drive number
    bs[37] = 0                                         # reserved
    bs[38] = 0x29                                      # boot signature
    struct.pack_into("<I", bs, 39, vol_id)
    bs[43:54] = b"AFTERIMAGE ".ljust(11)[:11]
    bs[54:62] = b"FAT16   "
    bs[510] = 0x55
    bs[511] = 0xAA
    return bytes(bs)


class Fat16Image:
    def __init__(self):
        self.data_clusters = {}  # cluster_num -> 512 bytes
        self.root_entries = []   # list of 32-byte dir entries
        self.next_free_cluster = 2

    def alloc_cluster(self, content: bytes):
        c = self.next_free_cluster
        self.next_free_cluster += 1
        padded = content[:SECTOR].ljust(SECTOR, b"\x00")
        self.data_clusters[c] = padded
        return c

    @staticmethod
    def sfn(name: str) -> bytes:
        # name like "NOTES.TXT" -> 8.3 padded, no dot
        if "." in name:
            base, ext = name.split(".", 1)
        else:
            base, ext = name, ""
        return base.ljust(8)[:8].encode("ascii") + ext.ljust(3)[:3].encode("ascii")

    def add_file(self, name, content, attr=0x20, deleted=False, size_override=None,
                 free_fat_chain=False):
        cluster = self.alloc_cluster(content)
        entry = bytearray(32)
        raw_name = self.sfn(name)
        entry[0:11] = raw_name
        if deleted:
            entry[0] = 0xE5
        entry[11] = attr
        size = len(content) if size_override is None else size_override
        struct.pack_into("<H", entry, 26, cluster)   # starting cluster
        struct.pack_into("<I", entry, 28, size)        # file size
        self.root_entries.append((bytes(entry), cluster, free_fat_chain))
        return cluster

    def add_volume_label(self, label11: bytes):
        entry = bytearray(32)
        entry[0:11] = label11.ljust(11)[:11]
        entry[11] = 0x08  # ATTR_VOLUME_ID
        self.root_entries.append((bytes(entry), None, False))

    def render(self, vol_id):
        img = bytearray(TOTAL_SECTORS * SECTOR)
        img[0:SECTOR] = build_boot_sector(vol_id)

        fat = bytearray(FAT_SECTORS * SECTOR)
        struct.pack_into("<H", fat, 0, 0xFFF8)
        struct.pack_into("<H", fat, 2, 0xFFFF)
        for _, cluster, free_chain in self.root_entries:
            if cluster is None:
                continue
            offset = cluster * 2
            if free_chain:
                struct.pack_into("<H", fat, offset, 0x0000)  # simulated delete: chain freed
            else:
                struct.pack_into("<H", fat, offset, 0xFFFF)  # single-cluster EOC

        fat_bytes = bytes(fat)
        img[RESERVED * SECTOR: RESERVED * SECTOR + FAT_SECTORS * SECTOR] = fat_bytes
        img[(RESERVED + FAT_SECTORS) * SECTOR: (RESERVED + 2 * FAT_SECTORS) * SECTOR] = fat_bytes

        root_off = (RESERVED + NUM_FATS * FAT_SECTORS) * SECTOR
        for i, (entry, _c, _f) in enumerate(self.root_entries):
            img[root_off + i * 32: root_off + i * 32 + 32] = entry

        data_off = DATA_START_SECTOR * SECTOR
        for cluster, content in self.data_clusters.items():
            sector = cluster_to_sector(cluster)
            img[sector * SECTOR: sector * SECTOR + SECTOR] = content

        return bytes(img)


def build(secret: str):
    fs = Fat16Image()

    # Decoy, normal-looking visible files (no flag content).
    fs.add_file("REPORT.TXT",
                b"Shoreline branch Q3 incident summary -- see shared drive for the full writeup.\n")
    fs.add_file("BUDGET.XLS", b"BIFF5-style stub, not a real workbook -- decoy.\n")

    # Flags 1-4: "deleted" files -- name tombstoned (0xE5), FAT chain
    # freed, but starting cluster/size in the directory entry AND the
    # actual cluster data are left on disk.
    for n, name in [(1, "NOTES.TXT"), (2, "PASSWD.BAK"), (3, "SECRET.OLD"), (4, "MEMO.TMP")]:
        flag = flag_for(secret, n)
        content = f"(recovered fragment) internal note -- {flag}\n".encode()
        fs.add_file(name, content, deleted=True, free_fat_chain=True)

    # Flags 5-7: slack space -- visible files, logical size smaller
    # than the one allocated 512-byte cluster; the flag sits in the
    # unused tail of that cluster, past the declared EOF.
    for n, name, visible_text in [
        (5, "INVOICE.TXT", b"Invoice #4471 -- Net 30 -- paid in full.\n"),
        (6, "LETTER.TXT", b"Dear team, please see the attached for Friday's handover.\n"),
        (7, "DRAFT.TXT", b"Draft -- do not distribute -- v3 pending review.\n"),
    ]:
        flag = flag_for(secret, n)
        slack = f"[residual cluster data -- old file] {flag}".encode()
        cluster_content = visible_text + b"\x00" * max(0, SECTOR - len(visible_text) - len(slack)) + slack
        fs.add_file(name, cluster_content, size_override=len(visible_text))

    # Flag 8: ATTR_HIDDEN file -- a naive directory listing (one that
    # skips hidden entries, like a default `dir`/GUI view) won't show
    # it; parsing every raw 32-byte entry will.
    flag8 = flag_for(secret, 8)
    fs.add_file("SYSCFG.DAT", f"(hidden) system config residue -- {flag8}\n".encode(), attr=0x22)

    # Flag 9: the volume label field itself -- an 11-byte SFN-style
    # entry with ATTR_VOLUME_ID set. The flag's raw 10 hex chars fit
    # exactly (+1 padding byte); reconstruct as HLC{...} yourself.
    flag9 = flag_for(secret, 9)
    hex9 = flag9[len("HLC{"):-1]
    fs.add_volume_label((hex9 + " ").encode("ascii"))

    # Flag 10: directory entry declares size 0 (looks empty / "already
    # wiped") but the starting-cluster pointer is still set to a real,
    # non-freed cluster holding the actual bytes.
    flag10 = flag_for(secret, 10)
    content10 = f"(truncated-but-not-wiped) {flag10}\n".encode()
    fs.add_file("EMPTY.TXT", content10, size_override=0)

    import random
    vol_id = random.getrandbits(32)
    return fs.render(vol_id)


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out_dir, exist_ok=True)
    img = build(secret)
    path = os.path.join(out_dir, "disk.img")
    with open(path, "wb") as f:
        f.write(img)
    print(f"Wrote {path} ({len(img)} bytes)")
