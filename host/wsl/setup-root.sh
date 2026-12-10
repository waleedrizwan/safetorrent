#!/bin/bash
# safetorrent's one-time Windows (WSL) setup, the part that needs root. Run by
# `safetorrent setup` as: sudo bash host/wsl/setup-root.sh <your user name>
#
#  - installs QEMU, bubblewrap (the sandbox copies are unpacked in), nftables and Lima;
#  - creates safetorrent-vm, the Linux user the VM runs as (no password, no sudo);
#  - installs the host firewall that keeps that user off local and private addresses;
#  - lets you run things as safetorrent-vm, and read the firewall, without a password;
#  - makes Windows drives under /mnt readable by you only, not by safetorrent-vm.
set -euo pipefail
LIMA_VERSION=2.3.1
VM_USER=safetorrent-vm
HERE=$(cd "$(dirname "$0")" && pwd)

me=${1:?usage: sudo bash setup-root.sh <user>}
id "$me" >/dev/null
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
[[ "$(cat /proc/1/comm)" == systemd ]] || {
  echo "systemd isn't running in this WSL distro. Add [boot] systemd=true to /etc/wsl.conf, run 'wsl --shutdown' in Windows, and try again." >&2
  exit 1
}

echo "Installing QEMU, bubblewrap and nftables…"
DEBIAN_FRONTEND=noninteractive apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils ovmf bubblewrap nftables curl >/dev/null

if ! /usr/local/bin/limactl --version 2>/dev/null | grep -q "$LIMA_VERSION"; then
  echo "Installing Lima $LIMA_VERSION…"
  arch=$(uname -m)
  base="https://github.com/lima-vm/lima/releases/download/v$LIMA_VERSION"
  tarball="lima-$LIMA_VERSION-Linux-$arch.tar.gz"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  curl -fsSL -o "$tmp/$tarball" "$base/$tarball"
  curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"
  (cd "$tmp" && grep " $tarball\$" SHA256SUMS | sha256sum -c --quiet -) || { echo "Lima's download didn't match its checksum" >&2; exit 1; }
  tar -C /usr/local -xzf "$tmp/$tarball"
fi

if ! id "$VM_USER" >/dev/null 2>&1; then
  echo "Creating the $VM_USER user…"
  useradd --create-home --shell /usr/sbin/nologin --comment "safetorrent VM" "$VM_USER"
fi
usermod -aG kvm "$VM_USER"
chmod 750 "/home/$VM_USER"
# You can read the VM's folder (its age, sealed copy), not change it.
usermod -aG "$VM_USER" "$me"

echo "Installing the host firewall…"
install -d -m 755 /etc/safetorrent
install -m 644 "$HERE/safetorrent.nft" /etc/safetorrent/safetorrent.nft
install -m 644 "$HERE/safetorrent-firewall.service" /etc/systemd/system/safetorrent-firewall.service
systemctl daemon-reload
systemctl enable --now safetorrent-firewall.service >/dev/null
systemctl restart safetorrent-firewall.service

cat > /etc/sudoers.d/safetorrent <<SUDO
# safetorrent: run the VM as its own user, and let the download gate read the firewall.
$me ALL=($VM_USER) NOPASSWD: ALL
$me ALL=(root) NOPASSWD: /usr/sbin/nft list table inet safetorrent
SUDO
chmod 440 /etc/sudoers.d/safetorrent
visudo -cf /etc/sudoers.d/safetorrent >/dev/null

# Windows drives: only you (the first WSL user) can read or write them, so a process
# running as safetorrent-vm can't reach your Windows files through /mnt. Takes effect
# after 'wsl --shutdown'.
if ! grep -q 'safetorrent' /etc/wsl.conf 2>/dev/null; then
  if grep -q '^\[automount\]' /etc/wsl.conf 2>/dev/null; then
    echo "Note: /etc/wsl.conf already has an [automount] section; add umask=077,fmask=077 to its options yourself." >&2
  else
    printf '\n# safetorrent: Windows drives readable by you only\n[automount]\noptions = "metadata,umask=077,fmask=077"\n' >> /etc/wsl.conf
    echo "RESTART_WSL"
  fi
fi
