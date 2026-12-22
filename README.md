# Afterimage -- First Image

![banner](banner.jpeg)

**Difficulty: Noob tier.** The first of eight tiers in **Afterimage**,
a digital-forensics-and-incident-response game -- a separate ladder
from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, following Latchkey Forensics' consultants through one case
file per tier. Each box hands you artifacts to analyse, never a
service to break into.

**This box is forensics only -- there is no live target.** Download
`disk.img`, a real 8MB FAT16 filesystem image, and recover all 10
flags purely by analysing it: raw directory-entry parsing, FAT
"undelete" technique, file slack space, hidden-attribute files, and
the filesystem's own volume-label metadata. Nothing is running
anywhere in this box except the plain file-download page.

> See [`STORY.md`](STORY.md) for the case file.

## The flag chain

All 10 flags are genuinely recoverable from the one shipped artifact
-- no decoys, nothing shaped like a flag is fake.

1-4. **Deleted files.** Four files were "deleted" the ordinary way:
their directory entry's name byte was tombstoned (`0xE5`) and their
FAT chain entries freed, but the entry's starting-cluster pointer and
file-size fields -- and the actual cluster data -- were never
overwritten. Read `size` bytes starting at that cluster.

5-7. **File slack space.** Three ordinary, still-listed files
(`INVOICE.TXT`, `LETTER.TXT`, `DRAFT.TXT`) have a logical size smaller
than their one allocated 512-byte cluster. The bytes between the
declared EOF and the cluster boundary -- the "slack space" -- still
hold leftover data.

8. **Hidden attribute.** `SYSCFG.DAT` has `ATTR_HIDDEN` set in its
directory entry. A naive listing that skips hidden entries won't show
it; parsing every raw 32-byte directory entry will.

9. **Volume label.** The filesystem's own volume-label entry (an
11-byte SFN-style directory entry with `ATTR_VOLUME_ID` set) holds the
flag's raw 10 hex characters directly.

10. **Truncated-but-not-wiped.** `EMPTY.TXT`'s directory entry
declares a size of 0 bytes, but its starting-cluster pointer still
points at a real, non-freed cluster. Read the cluster anyway.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source, which
the orchestrator pulls in as a git submodule under its own
`boxes-src/afterimage-noob-slackspace/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/afterimage-noob-slackspace:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/afterimage-noob-slackspace:latest
```

Then just download and analyse:
```bash
curl -O http://<host>:5000/artifacts/disk.img
fsck.fat -v disk.img      # confirms it's a real, valid FAT16 image
python3 vm/scripts/verify_artifacts.py disk.img   # the real extraction technique, for reference
```

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse `disk.img`.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
