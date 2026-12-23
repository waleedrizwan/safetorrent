"""The safety gates a download must pass, decided on the Mac.

    /usr/bin/python3 -I gates.py

The VM agent runs the same kind of checks, but a VM that something took over can
answer "healthy" to anything. This asks the VM nothing through the agent: it reads
raw facts with fixed commands over `limactl shell` (interface state, firewall rules,
definition dates, the exit IP the torrent user gets), measures the Mac's own public
IP itself, and decides here. Every gate fails closed: a fact that can't be read is a
failure. Prints each failure and exits 1 if there is any, 0 otherwise.

Runs on macOS's own Python 3.9.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vm"))
import stguest  # the VM agent's rules, from this repo (never the VM's copy)

VM = "safetorrent"
MIN_LIMA = (2, 3, 0)
MAX_HANDSHAKE_AGE = 180  # WireGuard re-handshakes every 2 minutes on a live tunnel
MAX_DEFS_AGE_DAYS = 7
SEAL_MAX_AGE_DAYS = 30
IP_URL = "https://api.ipify.org"
TIMEOUT = 90  # the exit-IP check can take three tries of 15 s

# Fixed commands run as root in the guest. Each line is key=value; nothing the agent
# computes is used. The exit IP is fetched as the torrent user, the one aria2 runs as.
FACTS_SH = r"""
ip -o link show wg0 >/dev/null 2>&1 && echo wg=up || echo wg=down
echo "handshake=$(wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -n | tail -1)"
echo "now=$(date +%s)"
echo "defs=$(stat -c %Y /var/lib/clamav/daily.cvd /var/lib/clamav/daily.cld 2>/dev/null | sort -n | tail -1)"
iptables -w -S ST_OUT 2>/dev/null | sed 's/^/ipt4=/'
ip6tables -w -S ST_OUT 2>/dev/null | sed 's/^/ipt6=/'
iptables -w -S ST_DNS 2>/dev/null | sed 's/^/dns4=/'
iptables -w -S OUTPUT 2>/dev/null | sed 's/^/out4=/'
ip6tables -w -S OUTPUT 2>/dev/null | sed 's/^/out6=/'
echo "uid=$(id -u torrent 2>/dev/null)"
# Right after a restore the tunnel can take a moment to pass traffic: three tries.
for try in 1 2 3; do
  ip=$(runuser -u torrent -- curl -4 -s --max-time 15 https://api.ipify.org 2>/dev/null) && [ -n "$ip" ] && break
  sleep 5
done
echo "exit_ip=$ip"
"""

RULE_KEYS = ("ipt4", "ipt6", "dns4", "out4", "out6")
PRIVATE4 = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10"


def parse_version(text: str) -> tuple[Any, ...] | None:
    """Return the first x.y.z version number in text, or None."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def lima_gate(version_text: str) -> str | None:
    """Return why this Lima version can't be used, or None if it can."""
    v = parse_version(version_text)
    if v is None:
        return "couldn't tell which Lima version is installed"
    if v < MIN_LIMA:
        return (
            f"Lima {'.'.join(map(str, v))} is too old: 2.3.0 or later is needed to keep the VM away from "
            "the Mac's own services. Run: brew upgrade lima, then safetorrent rebuild"
        )
    return None


def vm_config_gate(yaml_text: str) -> str | None:
    """The VM's own copy of its config (Lima keeps it in the instance folder) must be
    sealed: plain mode (no guest agent, mounts or port forwards) and no host loopback.
    """
    if not yaml_text:
        return "couldn't read the VM's Lima config"
    plain = re.search(r"(?m)^plain:\s*true\s*(#.*)?$", yaml_text)
    loopback = re.search(r"(?m)^networkOpts:\s*\n(?:[ \t]+#.*\n)*[ \t]+hostLoopback:\s*false\b", yaml_text)
    mounts = re.search(r"(?m)^mounts:\s*\[\]\s*(#.*)?$", yaml_text)
    qdisk = re.search(r"(?m)^additionalDisks:\s*\n(?:[ \t]+#.*\n)*-[ \t]+name:[ \t]*\"?stq\"?\s*$", yaml_text)
    if not (plain and loopback and mounts and qdisk):
        return (
            "the VM was built without full isolation (plain mode, no host loopback, no mounts, a separate "
            "quarantine disk). "
            "Rebuild it: safetorrent rebuild"
        )
    return None


def seal_gate(sealed_at_text: str, sealed_exists: bool, revert_failed: bool, mac_now: float) -> str | None:
    """The system disk has a sealed copy, recent enough, and the last restore worked."""
    if revert_failed:
        return "the last restore of the VM's sealed disk failed: safetorrent reset (or safetorrent rebuild)"
    if not sealed_exists:
        return "the VM has no sealed system disk: safetorrent rebuild"
    sealed_at = int(sealed_at_text) if re.fullmatch(r"\d{1,12}", (sealed_at_text or "").strip()) else None
    if sealed_at is None:
        return "couldn't tell when the VM's system disk was sealed: safetorrent update"
    age = (mac_now - sealed_at) / 86400
    if age > SEAL_MAX_AGE_DAYS:
        return f"the VM's sealed system disk is {age:.0f} days old: safetorrent update (patches and re-seals it)"
    return None


def config_value(raw: str) -> str:
    """Return a config value with surrounding quotes or a trailing comment removed."""
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        return raw[1:].split(raw[0], 1)[0]
    return raw.split(" #", 1)[0].strip()


def read_config(path: Path) -> dict[str, Any]:
    """Read a KEY=value config file; a missing or unreadable file reads as empty."""
    out: dict[str, Any] = {}
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Z_]+)=(.*)$", line)
        if m:
            out[m.group(1)] = config_value(m.group(2))
    return out


def vpn_config_gate(cfg: dict[str, Any], wg_conf_exists: bool) -> str | None:
    """Return why the VPN setup isn't ready for downloads, or None."""
    if cfg.get("USE_VPN", "").lower() not in ("yes", "true", "1"):
        return (
            "the VPN is required for downloads: import a WireGuard config with "
            "safetorrent vpn-import <file> (it switches USE_VPN on)"
        )
    if not wg_conf_exists:
        return "USE_VPN is on but there is no WireGuard config: safetorrent vpn-import <file>"
    return None


def parse_facts(text: str) -> dict[str, Any]:
    """Parse the key=value facts the VM prints about its network and definitions."""
    facts: dict[str, Any] = {k: [] for k in RULE_KEYS}
    for line in (text or "").splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        if key in RULE_KEYS:
            facts[key].append(value.strip())
        else:
            facts[key] = value.strip()
    return facts


def as_int(value: object) -> int | None:
    """Return value as an int if it is a short string of digits, else None."""
    return int(value) if isinstance(value, str) and re.fullmatch(r"\d{1,12}", value) else None


def tunnel_gate(facts: dict[str, Any]) -> str | None:
    """Return why the VM's WireGuard tunnel can't be trusted right now, or None."""
    if facts.get("wg") != "up":
        return "the VPN tunnel (wg0) isn't up in the VM"
    hs, now = as_int(facts.get("handshake")), as_int(facts.get("now"))
    if not hs or now is None or now - hs > MAX_HANDSHAKE_AGE:
        return "the VPN tunnel has no recent handshake, so it isn't passing traffic"
    return None


def firewall_gate(facts: dict[str, Any]) -> str | None:
    """IPv4: the torrent user's chain blocks private ranges, has the tunnel, and ends in
    the kill switch. IPv6: everything but loopback is rejected.
    """
    rules = facts.get("ipt4") or []
    blocked = {n for r in rules if r.startswith("-A ST_OUT -d ") and "-j REJECT" in r for n in r.split()[3].split(",")}
    if not set(PRIVATE4.split(",")) <= blocked:
        return "the VM's firewall doesn't block the Mac and the home network for the downloader"
    if not rules or not rules[-1].startswith("-A ST_OUT -j REJECT"):
        return "the VM's kill switch is missing: torrent traffic could leave outside the VPN"
    if "-A ST_OUT -o wg0 -j RETURN" not in rules:
        return "the VM's firewall has no rule for the VPN tunnel"
    rules6 = [r for r in facts.get("ipt6") or [] if r.startswith("-A ")]
    if (
        rules6 != ["-A ST_OUT -o lo -j RETURN", *rules6[1:]]
        or not rules6
        or not rules6[-1].startswith("-A ST_OUT -j REJECT")
        or len(rules6) != 2
    ):
        return "the VM's firewall lets the downloader use IPv6"
    return None


def rules_of(facts: dict[str, Any], key: str) -> list[str]:
    """The rules (not the chain's own -N or -P line) the VM printed for one chain."""
    return [r for r in facts.get(key) or [] if r.startswith("-A ")]


def hooked(rules: list[str], jump: str) -> bool:
    """Return True if OUTPUT reaches the jump: it's there, and nothing before it lets traffic past."""
    if jump not in rules:
        return False
    return all(r.endswith(("-j ST_OUT", "-j ST_DNS")) for r in rules[: rules.index(jump)])


def hooks_gate(facts: dict[str, Any], cfg: dict[str, Any], wg_conf: str) -> str | None:
    """The chains must be exactly the ones this Mac's copy of the rules calls for, in that
    order, and OUTPUT must actually send traffic through them.
    """
    resolver = stguest.dns_resolver(cfg)
    want = stguest.firewall_rules(True, stguest.parse_endpoint(wg_conf), resolver)
    chains = (("ipt4", "iptables"), ("ipt6", "ip6tables"), ("dns4", "dns"))
    if any(rules_of(facts, key) != want[name] for key, name in chains):
        return "the VM's firewall rules aren't the ones this Mac expects: safetorrent reset, then try again"
    owner = f"-A OUTPUT -m owner --uid-owner {facts.get('uid') or '?'} -j ST_OUT"
    dns = [f"-A OUTPUT -p {p} -m {p} --dport 53 -j ST_DNS" for p in ("udp", "tcp")]
    jumps = [("out4", owner), ("out6", owner), *(("out4", j) for j in dns)]
    if not all(hooked(rules_of(facts, key), jump) for key, jump in jumps):
        return "the VM's firewall rules are loaded but not switched on for the downloader"
    return None


def defs_gate(facts: dict[str, Any], mac_now: float) -> str | None:
    """Return why the VM's virus definitions are missing or too old, or None."""
    defs = as_int(facts.get("defs"))
    if defs is None:
        return "the VM's virus definitions are missing"
    age = (mac_now - defs) / 86400
    if age > MAX_DEFS_AGE_DAYS:
        return f"the VM's virus definitions are {age:.0f} days old: run safetorrent update"
    return None


def public_ip(text: str) -> str | None:
    """Return the text as a public IP address string, or None if it isn't one."""
    try:
        ip = ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None
    return str(ip) if ip.version == 4 and ip.is_global else None


def leak_gate(exit_ip_text: str, mac_ip_text: str) -> str | None:
    """Return why the leak test failed (the VM's exit IP is the Mac's own), or None."""
    exit_ip, mac_ip = public_ip(exit_ip_text), public_ip(mac_ip_text)
    if exit_ip is None:
        return "couldn't confirm the downloader's exit IP through the VPN (leak test didn't finish)"
    if mac_ip is None:
        return "couldn't read this Mac's own public IP, so the leak test can't finish"
    if exit_ip == mac_ip:
        return f"leak test failed: the downloader leaves from {exit_ip}, this Mac's own public IP"
    return None


def evaluate(  # noqa: PLR0913 - keyword-only: one fact per gate
    *,
    lima_version: str,
    vm_yaml: str,
    cfg: dict[str, Any],
    wg_conf_exists: bool,
    facts_text: str,
    mac_ip: str,
    mac_now: float,
    sealed_at: str = "",
    sealed_exists: bool = False,
    revert_failed: bool = False,
    wg_conf: str = "",
) -> list[Any]:
    """Run every gate and return the reasons downloads must not start (empty means go)."""
    facts = parse_facts(facts_text)
    gates = [
        lima_gate(lima_version),
        vm_config_gate(vm_yaml),
        seal_gate(sealed_at, sealed_exists, revert_failed, mac_now),
        vpn_config_gate(cfg, wg_conf_exists),
        tunnel_gate(facts),
        firewall_gate(facts) or hooks_gate(facts, cfg, wg_conf),
        defs_gate(facts, mac_now),
        leak_gate(facts.get("exit_ip", ""), mac_ip),
    ]
    return [g for g in gates if g]


def sh(*cmd: str, timeout: int = TIMEOUT) -> str:
    """Run a command and return its stdout ("" if it fails or times out)."""
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return res.stdout if res.returncode == 0 else ""


def main() -> int:
    """Gather the facts, run the gates and print any failures; exit status 1 means blocked."""
    home = Path(os.environ.get("HOME", "~")).expanduser()
    conf_dir = home / ".config" / "safetorrent"
    vm_dir = sh("limactl", "list", "--format", "{{.Dir}}", VM).strip()
    try:
        vm_yaml = (Path(vm_dir) / "lima.yaml").read_text(errors="replace") if vm_dir else ""
    except OSError:
        vm_yaml = ""
    try:
        sealed_at = (Path(vm_dir) / "sealed-at").read_text() if vm_dir else ""
    except OSError:
        sealed_at = ""
    try:
        wg_conf = (conf_dir / "wg0.conf").read_text(errors="replace")
    except OSError:
        wg_conf = ""  # vpn_config_gate says so
    problems = evaluate(
        lima_version=sh("limactl", "--version"),
        vm_yaml=vm_yaml,
        cfg=read_config(conf_dir / "config"),
        wg_conf_exists=(conf_dir / "wg0.conf").is_file(),
        facts_text=sh("limactl", "shell", "--workdir", "/", VM, "--", "sudo", "sh", "-c", FACTS_SH, timeout=90),
        mac_ip=sh("/usr/bin/curl", "-4", "-s", "--max-time", "15", IP_URL),
        mac_now=time.time(),
        sealed_at=sealed_at,
        sealed_exists=bool(vm_dir) and (Path(vm_dir) / "diffdisk.sealed").is_file(),
        revert_failed=(conf_dir / "revert-failed").exists(),
        wg_conf=wg_conf,
    )
    for p in problems:
        print(f"  ✖ {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
