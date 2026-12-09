# Security

SafeTorrent's job is to keep untrusted downloads away from your Mac, so a way
around any of its checks is a bug worth reporting.

## Reporting a vulnerability

Please report it privately through GitHub:
[Report a vulnerability](https://github.com/waleedrizwan/safetorrent/security/advisories/new).
Don't open a public issue. Include the steps to reproduce it and the
`safetorrent report <id>` output if a download is involved.

I'll reply within a week and credit you in the fix unless you'd rather not be.

## In scope

- Anything that lets a download reach the Mac without the checks described in
  the README, or keep an execute bit it shouldn't.
- A way for the VM, or a file in it, to reach the Mac's files, services or
  home network, or to learn the API keys.
- Traffic that leaves the VM outside the VPN tunnel.

## Out of scope

- Malware that no scanner detects yet. The README's "Heads up" section covers
  what the scans can and can't promise.
- Files you copied out yourself with `--force`.
