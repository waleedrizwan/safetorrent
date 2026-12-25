# safetorrent

[![CI](https://github.com/waleedrizwan/safetorrent/actions/workflows/ci.yml/badge.svg)](https://github.com/waleedrizwan/safetorrent/actions/workflows/ci.yml)

I wanted to grab torrents on my Mac without trusting them, so this downloads
them inside a throwaway Linux VM, scans them, and only copies them over if
they come back clean.

```
safetorrent get "magnet:?xt=urn:btih:…"
```

## What it does

1. Looks at the file list before downloading anything and rejects the obvious
   tricks (`movie.mp4.exe`, a program inside a "movie"). It warns about odd ones,
   like a 2 MB 1080p film, and asks first.
2. Downloads inside a Lima VM that shares no folders with the Mac and can't
   reach your home network or the Mac's own services. Every download goes
   through Proton VPN with a kill switch; the Mac checks the tunnel and runs a
   leak test itself before each one, and refuses if anything fails.
3. In films, shows and books, rebuilds MKV, MP4, MOV and WebM videos, JPEG and PNG
   pictures, subtitles and PDFs to drop what's hidden in them (fonts, scripts,
   attached files). Pictures are fully re-encoded; video and sound are repackaged,
   not re-encoded. Other kinds (EPUB, AVI, music...) can't be rebuilt, and the
   report says which those were.
4. Scans everything: real file type vs. extension, unpacks archives and disk
   images, ClamAV (plus Sanesecurity's malware lists), YARA rules, Windows
   code signatures, and hash lookups on VirusTotal and CIRCL hashlookup.
   Archives and disk images are recognised by their contents, whatever they're named.
5. Holds it for a day, so virus scanners can catch up with anything new. Then it
   restores the VM to a clean copy, gets fresh virus definitions and scans again.
6. Checks the copy again on the Mac, under the name it will have there (the same
   rules, plus Apple's code-signing checks for any app), then copies CLEAN results to
   `~/Downloads/SafeTorrents.noindex` (or wherever `DOWNLOAD_DIR` points, such
   as an external drive). Every other verdict stays in the VM unless you copy
   it with `--force`.

There's also a small app (`safetorrent gui`) if you'd rather click than type.

## Setup

You need a Mac with [Homebrew](https://brew.sh), a paid Proton VPN plan, and
free disk space for your downloads (the VM's disks only take up what they use,
up to 80 GB each). Then:

```bash
./safetorrent setup
```

That installs Lima (2.3 or later), builds the VM and puts `safetorrent` on your
PATH. Then:

- **VirusTotal (optional):** put a free API key in `~/.config/safetorrent/config` as `VT_API_KEY=…`.
- **Proton VPN (required):** needs a paid plan and a P2P server. Drop the
  WireGuard file in through the app, or run `safetorrent vpn-import wg0.conf`.
  Downloads are refused until it works.
- **AI review (optional):** set `AI_REVIEW=yes` and `ANTHROPIC_API_KEY=…` to have Claude look
  over each scan for things no single check catches. It can only add warnings.
  Each scan sends the file list, the findings and readable text from programs
  to Anthropic, and costs a few cents. The Mac makes the call, so the key never
  goes into the VM.

### On Windows

SafeTorrent runs inside WSL 2 (Ubuntu 24.04), with the VM nested in it. You need
Windows 11, virtualization turned on in the BIOS (Intel VT-x or AMD-V), and:

1. In PowerShell: `wsl --install -d Ubuntu-24.04`. A distro of its own is best,
   because setup makes Windows drives private to your Linux user.
2. In `%UserProfile%\.wslconfig`, under `[wsl2]`, add `nestedVirtualization=true`,
   then run `wsl --shutdown`.
3. In Ubuntu: `git clone https://github.com/waleedrizwan/safetorrent && cd safetorrent && ./safetorrent setup`.
   It asks for your Linux password once, and may ask you to restart WSL and run it again.

What's different from a Mac, and why it's no weaker:

- **The VM runs as its own Linux user, `safetorrent-vm`.** Lima's switch that keeps
  the VM away from the computer's own services (`hostLoopback`) only exists on macOS.
  On Windows a host firewall (`host/wsl/safetorrent.nft`) refuses every new
  connection from that user to local and private addresses, so the VM can't reach
  the app, other WSL distros, Windows or your LAN. `safetorrent gate` reads the
  firewall itself and blocks downloads unless it's exactly the one installed.
- **Copies out of the VM are unpacked in a bubblewrap sandbox** with no network and
  no Windows interop, writing only into the staging folder.
- **Released files get the Mark of the Web** (zone 3, "from the internet"), like a
  browser download, so SmartScreen checks programs before they run and Office opens
  documents in Protected View. They're also marked "not content indexed" so Windows
  Search doesn't open them. If the drive can't keep the mark (it must be NTFS),
  nothing is released.
- **Programs:** nothing here can check a Windows signature yet, so a
  `release --program` of a Windows program also needs `--force`.

`DOWNLOAD_DIR` must be on a Windows drive, e.g. `/mnt/e/SafeTorrents` for an
external SSD on E:. Setup points it at your Windows Downloads folder. WSL only
mounts drives that were connected when it started; for one plugged in later,
release tells you the `mount` command.

## Commands you'll actually use

```
safetorrent get <magnet|file.torrent>   download and scan (nothing is copied yet)
safetorrent list                        what's in quarantine
safetorrent report <id>                 why it got the verdict it did
safetorrent release <id> [--force]      copy to your Mac, a day after the scan (see verdicts below)
safetorrent release <id> --no-wait      copy now, skipping the day but not the second scan
safetorrent release <id> --program      also copy programs and disk images (normally kept in the VM)
safetorrent purge <id|all>              delete from the VM
safetorrent health                      are the safety checks green (VM's view)
safetorrent gate                        the same checks, decided on the Mac
safetorrent update                      new virus definitions, YARA rules, tools
safetorrent stop                        shut the VM down to free RAM
safetorrent rebuild                     fresh VM (do it monthly; empties quarantine)
```

`safetorrent` with no arguments lists the rest. The app copies clean downloads by
itself once their day is up, if it's running.

## Verdicts and what `release` does

| Verdict | Meaning | `release` |
|---|---|---|
| CLEAN | every check passed | copies |
| WARNING | something a check couldn't rule out | needs `--force` |
| UNVOUCHED | a program nothing vouches for | needs `--force`, and `--program` for the program itself |
| UNSCANNED | a check didn't run, or part of it couldn't be scanned | needs `--force` |
| SUSPICIOUS | a check flagged it | needs `--force` |
| INFECTED | a virus scanner identified malware | needs `--force` |

`--force` is an override, not a second opinion: only use it when you trust
where the file came from. The Mac's own re-check can also hold a download back,
which `--force` overrides too. If the second scan comes back worse than the
result you saw, even `--force` stops once so you can look at the new one.

## Programs stay in the VM

A normal `release` never copies a program: apps, installers, disk images, scripts
and Windows, Linux or Mac executables, recognised by what they contain, not
just their names. That includes Linux ISOs, and zip and tar archives with a program
anywhere in them. They're listed and left in the VM, and nothing that is copied
keeps an execute bit. (The Mac can't look inside `.rar` and `.7z` files, so for
those it relies on the VM's scan.) To take programs out on purpose:

```
safetorrent release <id> --program
```

Even then, only a Mac app or program that Apple's `codesign` and Gatekeeper
both accept stays executable. For a Linux ISO, give `get` the publisher's checksum
with `--sha256`; without it, an ISO is almost always UNVOUCHED or UNSCANNED.

## Where released files go

`DOWNLOAD_DIR` in `~/.config/safetorrent/config` (default
`~/Downloads/SafeTorrents.noindex`). An external drive is fine, e.g.
`/Volumes/MySSD/SafeTorrents.noindex`; if it's unplugged, nothing is copied and
the download stays in quarantine. Keep the `.noindex` ending so Spotlight
doesn't open and index the files, and use a drive formatted APFS or HFS+:
every released file gets macOS's quarantine flag, and if the drive can't keep
it, nothing is released.

## Heads up

This cuts the risk a lot, but it's not magic. New malware can slip past every
scanner, and cracked software is risky no matter what. Once you open a file on
your Mac, you're trusting the scan. A few specifics:

- A program nothing vouches for (VirusTotal has never seen it, saw it only days
  ago, or too few engines actually examined it; it isn't a known published
  file; it has no valid, unrevoked code-signing signature from a publisher
  Windows or Apple trusts) is held as UNVOUCHED. That's what brand-new malware
  looks like. Copy it only if you trust where it came from:
  `safetorrent release <id> --force --program`.
- The Mac also holds anything a double-click would run that macOS can't check a
  signature on: `.command`, `.jar`, `.workflow` and executable files with no
  extension. The same `--force --program` copies them.
- A video or song is as risky as the player that opens it: a file that attacks the
  video decoder itself survives being repackaged. Keep your player up to date.
- Rebuilt media isn't byte-identical to the torrent's, so you can't seed it
  back. `DISARM_MEDIA=no` in the config keeps the originals.
- VirusTotal and CIRCL hashlookup see the hashes of the files they're asked
  about (not the files). `HASHLOOKUP=no` turns the second one off.
- Once something is on your Mac, macOS may still read it by itself (Quick
  Look thumbnails) before you open it. The `.noindex` folder keeps Spotlight out.

## Tests

```bash
python3 -m unittest discover -s tests      # fast, fakes the VM
python3 -m unittest discover -s e2e -v     # real VM, needs setup done
```

The same lint checks CI runs:

```bash
pip install -r requirements-dev.txt
ruff format --check . && ruff check . && mypy
pylint vm/st-guest.py vm/stguest gui/server.py gui/appserver host
shellcheck safetorrent gui/launch.sh gui/make-app.sh
```

Found a way around a check? See [SECURITY.md](SECURITY.md).

## License

MIT
