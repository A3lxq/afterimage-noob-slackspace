# afterimage-noob-slackspace — live-platform walkthrough

Verified for real on 2026-12-31: provisioned a real per-team instance
through a live `ctf-orchestrator`, downloaded the box's generated
artifact over the network exactly as a player would, and recovered all
10 flags via genuine byte-level FAT16 forensics -- no shortcuts, no
reading flags out of the orchestrator's database. All 10 flags matched
the platform's own `HMAC-SHA256(team_secret, f"{box_id}:{n}")[:10]`
derivation exactly, confirmed by submitting each one through the real
player API and getting `{"correct": true}` back. No bugs found in this
box.

## Verified chain

```
# The box serves one artifact over HTTP: a freshly-generated 8MB FAT16
# disk image, built per-container-start by generate_image.py.
curl -o disk.img http://<entry_host>:<entry_port>/artifacts/disk.img

# Confirm it's a genuine, structurally valid FAT16 filesystem first
fsck.fat -v disk.img
# -> correct BPB, 16-bit FAT entries, 512 root dir entries, a volume
#    label that's deliberately mismatched between the boot sector and
#    the root directory (part of the box's intended puzzle, not a bug)

# Flags 1-4: tombstoned (0xE5) deleted directory entries -- recover the
# original filename's first byte and walk the entry's starting cluster
# chain through the FAT to read the file's actual content back out.
python3 vm/scripts/verify_artifacts.py disk.img --deleted 1
python3 vm/scripts/verify_artifacts.py disk.img --deleted 2
python3 vm/scripts/verify_artifacts.py disk.img --deleted 3
python3 vm/scripts/verify_artifacts.py disk.img --deleted 4

# Flags 5-7: cluster slack space -- a file's logical size ends mid-
# cluster, but the rest of that cluster (up to the cluster boundary)
# still holds old, unerased data on disk. Read past the logical EOF to
# the end of the allocated cluster.
python3 vm/scripts/verify_artifacts.py disk.img --slack 5
python3 vm/scripts/verify_artifacts.py disk.img --slack 6
python3 vm/scripts/verify_artifacts.py disk.img --slack 7

# Flag 8: a file with the FAT ATTR_HIDDEN bit set in its directory
# entry -- invisible to a normal directory listing, but still present
# and readable once you parse the attribute byte directly.
python3 vm/scripts/verify_artifacts.py disk.img --hidden 8

# Flag 9: the volume label itself, read as raw bytes straight out of
# the boot sector / root directory volume-ID entry.
python3 vm/scripts/verify_artifacts.py disk.img --volume-label 9

# Flag 10: a directory entry reporting file size 0 but still pointing
# at a real, non-zero starting cluster -- the size field lies, the
# cluster chain doesn't.
python3 vm/scripts/verify_artifacts.py disk.img --zero-size 10
```

`vm/scripts/verify_artifacts.py` is a from-scratch byte-level parser
of the boot sector / FAT / root directory / data clusters -- it never
calls into `generate_image.py` or touches any database, it only parses
the bytes actually downloaded over the network, matching exactly what
a real player does by hand or with their own tooling.

Every flag value above is `HLC{<10 hex chars>}`, independently
cross-checked against
`hmac.new(team_secret, f"afterimage-noob-slackspace:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these.
