"""The torrent user's firewall, DNS and WireGuard VPN."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

from . import display, filekinds, readiness, settings, store, system

# ---------------------------------------------------------------- network isolation


def iptables(binary: str, *args: str, check: bool = True) -> int:
    """Run iptables or ip6tables and return its exit status."""
    return system.run(
        [binary, "-w", *args], check=check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode


PRIVATE_NETS = {
    "iptables": ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"),
    "ip6tables": ("fc00::/7", "fe80::/10"),
}
WG_CONF = Path("/etc/wireguard/wg0.conf")
SYSCTL_CONF = Path("/etc/sysctl.d/90-safetorrent.conf")
RESOLVED_CONF = Path("/etc/systemd/resolved.conf.d/safetorrent.conf")
IPV4_RE = re.compile(r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)")


def wg_endpoint() -> tuple[str, str] | None:
    """(IPv4, port) of the WireGuard server, or None if there's no config or the
    endpoint isn't a literal IPv4 address (a hostname can't be pinned in the firewall).
    """
    try:
        return parse_endpoint(WG_CONF.read_text(errors="replace"))
    except OSError:
        return None


def parse_endpoint(text: str) -> tuple[str, str] | None:
    """wg_endpoint() for a config's text (the Mac's gate reads its own copy)."""
    m = re.search(r"(?im)^\s*Endpoint\s*=\s*([\d.]+):(\d{1,5})\s*$", text)
    if not m or not IPV4_RE.fullmatch(m.group(1)) or not 0 < int(m.group(2)) < 65536:
        return None
    return m.group(1), m.group(2)


def dns_resolver(cfg: filekinds.Config | None = None) -> str:
    """Return the configured DNS resolver if it is a valid IPv4 address, else the default."""
    value = (
        (cfg if cfg is not None else store.load_config()).get("DNS_RESOLVER", settings.DEFAULTS["DNS_RESOLVER"]).strip()
    )
    return value if IPV4_RE.fullmatch(value) else settings.DEFAULTS["DNS_RESOLVER"]


def firewall_rules(use_vpn: bool, endpoint: tuple[str, str] | None, resolver: str) -> dict[str, list[str]]:
    """Return every firewall rule, written the way `iptables -S` prints it back.

    That lets firewall_ok() compare what's loaded with what should be. For the torrent user (ST_OUT):

    - never the Mac or the LAN; never anything over IPv6 (N-3);
    - with the VPN: only out through wg0, plus the tunnel's own encrypted UDP to the
      WireGuard endpoint (N-2), and DNS only to the chosen resolver inside the tunnel (N-4).
      Everything else is rejected, so traffic stops when the tunnel goes down.

    With the VPN on, ST_DNS (every user) lets DNS out only to the resolver through wg0.
    """
    v4 = ["-A ST_OUT -o lo -j RETURN"]
    v4 += [f"-A ST_OUT -d {net} -j REJECT --reject-with icmp-port-unreachable" for net in PRIVATE_NETS["iptables"]]
    dns: list[str] = []
    if use_vpn:
        for proto in ("udp", "tcp"):
            v4.append(
                f"-A ST_OUT ! -d {resolver}/32 -p {proto} -m {proto} --dport 53 "
                "-j REJECT --reject-with icmp-port-unreachable"
            )
        v4.append("-A ST_OUT -o wg0 -j RETURN")
        if endpoint:
            ip, port = endpoint
            v4.append(
                f"-A ST_OUT -d {ip}/32 -p udp -m udp --dport {port} "
                f"-m mark --mark 0x{int(settings.WG_FWMARK):x} -j RETURN"
            )
        v4.append("-A ST_OUT -j REJECT --reject-with icmp-port-unreachable")
        dns = [
            "-A ST_DNS -o lo -j RETURN",
            f"-A ST_DNS -d {resolver}/32 -o wg0 -j RETURN",
            "-A ST_DNS -j REJECT --reject-with icmp-port-unreachable",
        ]
    v6 = ["-A ST_OUT -o lo -j RETURN", "-A ST_OUT -j REJECT --reject-with icmp6-port-unreachable"]
    return {"iptables": v4, "ip6tables": v6, "dns": dns}


def _restore_text(chains: dict[str, list[str]]) -> str:
    """An iptables-restore file that redefines (and so empties) each chain and refills
    it in the same commit. Ubuntu's iptables is iptables-nft: the whole file is one
    nftables transaction, so there is never a moment with an empty chain, and a file
    that fails to load changes nothing (N-5).
    """
    lines = ["*filter"] + [f":{name} - [0:0]" for name in chains]
    lines += [rule for rules in chains.values() for rule in rules]
    return "\n".join([*lines, "COMMIT", ""])


def ensure_jump(binary: str, *match: str, chain: str) -> None:
    """Make sure OUTPUT jumps to chain for matching packets, adding the rule if it is missing."""
    if iptables(binary, "-C", "OUTPUT", *match, "-j", chain, check=False) != 0:
        iptables(binary, "-I", "OUTPUT", "1", *match, "-j", chain)


OWNER = ("-m", "owner", "--uid-owner", settings.TORRENT_USER)
DNS_MATCHES = (("-p", "udp", "--dport", "53"), ("-p", "tcp", "--dport", "53"))


def apply_firewall(use_vpn: bool) -> None:
    """Load the rules from firewall_rules() atomically, then hook the chains up."""
    rules = firewall_rules(use_vpn, wg_endpoint(), dns_resolver())
    for binary in ("iptables", "ip6tables"):
        chains = {"ST_OUT": rules[binary]}
        if binary == "iptables":
            chains["ST_DNS"] = rules["dns"]
        res = system.run(
            [f"{binary}-restore", "-w", "--noflush"], input=_restore_text(chains), text=True, capture_output=True
        )
        if res.returncode != 0:
            raise display.StError(
                f"the firewall rules didn't load ({(res.stderr.strip().splitlines() or ['?'])[-1]}); "
                "the previous rules are still in place"
            )
        ensure_jump(binary, *OWNER, chain="ST_OUT")
    for match in DNS_MATCHES:
        ensure_jump("iptables", *match, chain="ST_DNS")


def disable_ipv6() -> None:
    """The guest doesn't use IPv6 at all (N-3); also set at provisioning."""
    want = "net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n"
    if not SYSCTL_CONF.exists() or SYSCTL_CONF.read_text() != want:
        SYSCTL_CONF.write_text(want)
    system.run(
        ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"],
        capture_output=True,
    )


def ipv6_disabled() -> bool:
    """Return True if IPv6 is switched off in the VM."""
    try:
        return Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").read_text().strip() == "1"
    except OSError:
        return True  # no IPv6 in this kernel at all


def use_resolver(resolver: str) -> None:
    """System DNS goes to the chosen resolver (through the tunnel, see ST_DNS)."""
    want = f"[Resolve]\nDNS={resolver}\nDomains=~.\n"
    if RESOLVED_CONF.exists() and RESOLVED_CONF.read_text() == want:
        return
    RESOLVED_CONF.parent.mkdir(parents=True, exist_ok=True)
    RESOLVED_CONF.write_text(want)
    system.run(["systemctl", "restart", "systemd-resolved"], capture_output=True)


def public_ip_as_torrent_user() -> str | None:
    """Return the public IP the torrent user's traffic leaves from, or None."""
    res = system.run(
        system.as_torrent_user(["curl", "-4", "-s", "--max-time", "15", "https://api.ipify.org"]),
        capture_output=True,
        text=True,
    )
    ip = res.stdout.strip()
    return ip if res.returncode == 0 and re.fullmatch(r"[\d.]+", ip) else None


VPN_EXPIRED_HELP = (
    "Proton isn't answering this WireGuard config: the server may be down or blocked "
    "on this network, or the config has expired. Try again later, or download a new one from "
    "account.protonvpn.com > WireGuard (GNU/Linux, a P2P server) and import it."
)
VPN_NO_TRAFFIC_HELP = (
    "The VPN is connected (Proton answered recently), but traffic isn't getting through it. "
    "That points to this network or the VPN server, not an expired config. Try again later "
    "or pick another server."
)


def vpn_help(age: float | None) -> str:
    """Why the VPN isn't passing traffic, from the last handshake: a recent one means Proton
    accepts the config, so don't tell the person to replace it.
    """
    return VPN_NO_TRAFFIC_HELP if age is not None and age < 180 else VPN_EXPIRED_HELP


VPN_STATE = settings.STATE_DIR / "vpn-state.json"


def wg_up() -> bool:
    """Return True if the WireGuard interface exists."""
    return system.run(["ip", "link", "show", "wg0"], capture_output=True).returncode == 0


def handshake_age() -> float | None:
    """Return seconds since the last WireGuard handshake, or None if there hasn't been one."""
    res = system.run(["wg", "show", "wg0", "latest-handshakes"], capture_output=True, text=True)
    stamps = [int(line.split()[1]) for line in res.stdout.splitlines() if len(line.split()) == 2]
    if not stamps or max(stamps) == 0:
        return None
    return time.time() - max(stamps)


def vpn_up() -> str:
    """Bring up the WireGuard tunnel from the imported config and return the exit IP."""
    conf = Path("/etc/wireguard/wg0.conf")
    if not conf.exists():
        display.die("The VPN is switched on but no WireGuard config has been imported yet.")
    if not wg_up():
        res = system.run(["wg-quick", "up", "wg0"], capture_output=True, text=True)
        if res.returncode != 0:
            display.die(
                "The VPN config couldn't be loaded: " + (res.stderr.strip().splitlines() or ["unknown error"])[-1]
            )
    ip = public_ip_as_torrent_user()
    if not ip:
        # One retry from scratch before blaming the config.
        vpn_down()
        system.run(["wg-quick", "up", "wg0"], capture_output=True)
        ip = public_ip_as_torrent_user()
    if not ip:
        display.die(vpn_help(handshake_age()))
    VPN_STATE.write_text(json.dumps({"ip": ip, "at": time.time()}))
    return ip


def vpn_healthy() -> str | None:
    """Cheap check (recent handshake) with a full reconnect as fallback. Returns exit IP."""
    if wg_up():
        age = handshake_age()
        if age is not None and age < 200 and VPN_STATE.exists():
            ip: str = json.loads(VPN_STATE.read_text())["ip"]
            return ip
    try:
        return vpn_up()
    except display.StError:
        return None


def vpn_down() -> None:
    """Take the WireGuard tunnel down if it is up."""
    if system.run(["ip", "link", "show", "wg0"], capture_output=True).returncode != 0:
        return
    if system.run(["wg-quick", "down", "wg0"], capture_output=True).returncode != 0:
        # Config already gone: remove the interface and its DNS entry directly.
        system.run(["ip", "link", "delete", "wg0"], capture_output=True)
        system.run(["resolvconf", "-d", "wg0", "-f"], capture_output=True)


def strip_wg_dns(text: str) -> str:
    """Remove DNS= lines from a WireGuard config (DNS is pinned by the firewall instead)."""
    return "".join(ln for ln in text.splitlines(keepends=True) if not re.match(r"(?i)^\s*DNS\s*=", ln))


def strip_wg_ipv6(text: str) -> str:
    """Drop IPv6 entries from Address and AllowedIPs. IPv6 is off in the guest, so
    wg-quick would fail adding them and the VPN would never come up.
    """
    out = []
    for raw in text.splitlines(keepends=True):
        ln = raw
        m = re.match(r"(?i)^(\s*(?:Address|AllowedIPs)\s*=\s*)(.*?)(\r?\n?)$", raw)
        if m:
            kept = [v.strip() for v in m.group(2).split(",") if v.strip() and ":" not in v]
            if not kept:
                continue
            ln = m.group(1) + ", ".join(kept) + m.group(3)
        out.append(ln)
    return "".join(out)


def sync_inbox() -> None:
    """Move config/VPN files the host just copied in to root-only locations."""
    box = store.inbox()
    wg_conf = Path("/etc/wireguard/wg0.conf")
    new_wg = box / "wg0.conf"
    if new_wg.exists():
        # DNS is the agent's job (see use_resolver): wg-quick must not point the
        # system at the provider's resolver, which ST_DNS wouldn't let through.
        # IPv6 is off in the guest, so its addresses would stop wg-quick.
        new_wg.write_text(strip_wg_ipv6(strip_wg_dns(new_wg.read_text(errors="replace"))))
    if (box / "no-vpn-config").exists():
        vpn_down()  # needs the old config, so tear down before deleting it
        wg_conf.unlink(missing_ok=True)
        (box / "no-vpn-config").unlink()
    elif new_wg.exists() and (not wg_conf.exists() or wg_conf.read_bytes() != new_wg.read_bytes()):
        vpn_down()  # VPN config changed: restart with the new one
    for name, dest in (("config", settings.CONFIG_DIR / "config"), ("wg0.conf", wg_conf)):
        src = box / name
        if src.exists():
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            data = src.read_bytes()
            if name == "config":
                data = b"".join(
                    ln
                    for ln in data.splitlines(keepends=True)
                    if not settings.SECRET_LINE.match(ln.decode("utf-8", "replace"))
                )
            dest.write_bytes(data)
            os.chmod(dest, 0o600)
            src.unlink()


def vpn_enabled(cfg: filekinds.Config) -> bool:
    """Return True if the config switches the VPN on."""
    return cfg["USE_VPN"].lower() in ("yes", "true", "1")


def prepare(cfg: filekinds.Config) -> str | None:
    """Make networking safe before anything touches a torrent. Returns VPN exit IP."""
    sync_inbox()
    cfg.update(store.load_config())
    readiness.ensure_firewall(vpn_enabled(cfg))
    if vpn_enabled(cfg):
        use_resolver(dns_resolver(cfg))
        return vpn_up()
    vpn_down()
    return None
