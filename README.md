# homelab-harden

[![CI](https://github.com/omnifern/homelab-harden/actions/workflows/ci.yml/badge.svg)](https://github.com/omnifern/homelab-harden/actions/workflows/ci.yml)

A read-only security auditor for a Linux homelab server. Run it on the box and it
checks the handful of things a fresh server usually gets wrong: SSH left open to
root or passwords, no firewall, no automatic updates, no brute-force protection, a
database listening on every interface. It prints a prioritized report with a
concrete fix for each finding.

It **never changes your system.** It only reads config files and runs read-only
commands (`sshd -T`, `ufw status`, `ss`, `systemctl is-active`). Nothing it does can
break anything.

![homelab-harden on its bundled sample host: root login and password logins over SSH, no firewall, PostgreSQL on every interface, no automatic updates, no fail2ban, passwordless sudo](docs/demo.svg)

A real run of `--demo`, which audits bundled sample data so it works on any machine. Write-up: [ravuri.dev/work/homelab-harden](https://www.ravuri.dev/work/homelab-harden).

<details>
<summary>The same run as text</summary>

```
$ python3 -m homelab_harden --demo
homelab-harden  linux (sample) host

  [HIGH] SSH permits direct root login (PermitRootLogin yes)
         -> Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload sshd
  [HIGH] SSH allows password authentication
         -> Set up key-based login, then set `PasswordAuthentication no` and reload sshd
  [HIGH] No active host firewall (ufw is not filtering traffic)
         -> Enable a firewall, e.g. `ufw default deny incoming && ufw enable`
  [HIGH] PostgreSQL is listening on all interfaces at port 5432 (postgres)
         -> Bind it to 127.0.0.1 or a LAN IP, or firewall the port; do not expose PostgreSQL
  [MED ] Automatic security updates are not enabled
         -> Enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic.timer (RHEL/Fedora)
  [MED ] fail2ban is not running (no brute-force protection for SSH)
         -> Install and enable it: `apt install fail2ban && systemctl enable --now fail2ban`
  [MED ] Passwordless sudo is configured (1 NOPASSWD rule(s))
         -> Remove NOPASSWD from sudoers entries unless a specific automation needs it

  4 high, 3 medium, 0 low
  note: sample data shown by --demo; run without --demo on a Linux host to audit it
```

</details>

## Why

If you just stood up your first homelab server, the risky stuff is not exotic. It is
the defaults: root SSH still enabled, password login still on, no firewall, the
database container bound to `0.0.0.0` where the whole LAN can reach it. `homelab-harden`
checks those in one command so you can close them before something finds them first.

## Usage

Run it on the server you want to audit. It needs Python 3.11+ (already on virtually
every Linux box) and nothing else.

```bash
# see what it does, from any machine, with bundled sample data:
python3 -m homelab_harden --demo

# audit the real host (some checks read more when run with sudo):
sudo homelab-harden

python3 -m homelab_harden --json         # machine-readable output
homelab-harden --fail-on medium          # exit non-zero on medium+ findings
homelab-harden --ignore HH006            # leave out a rule you've accepted (repeat, or HH006,HH007)
homelab-harden --list-rules              # every rule id, its severity and what it checks
```

Run with `sudo` for the full picture: reading `/etc/shadow` (empty-password accounts),
the firewall's rules and the effective `sshd -T` config all need root. Without root it still audits
everything it can and tells you what it skipped. Without `sshd -T` it reads
`/etc/ssh/sshd_config` with its `Include` files expanded in place, as sshd does.
`sshd -T` prints only the global settings, so the file is read for its `Match` blocks
too: when one sets its own login options, a global key-only `AuthenticationMethods`
does not clear HH002, and one that lets passwords back in raises HH002 by name.

### Install

```bash
# one file, nothing to install: build it anywhere, copy it to the server, run it
python3 scripts/build_pyz.py                       # writes dist/homelab-harden.pyz
scp dist/homelab-harden.pyz server: && ssh server 'sudo python3 homelab-harden.pyz'

pipx install homelab-harden      # once it's on PyPI
# or, from source:
git clone https://github.com/omnifern/homelab-harden && cd homelab-harden
python3 -m homelab_harden
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Clean, or only findings below the `--fail-on` threshold |
| `1`  | Findings at or above `--fail-on` (default `high`) |
| `2`  | Usage error |

## What it checks

| ID | Severity | Check |
|----|----------|-------|
| HH001 | high | SSH permits direct root login (`PermitRootLogin yes`), globally or in a `Match` block |
| HH002 | high | SSH allows password logins (`PasswordAuthentication yes`, or keyboard-interactive through PAM) not behind a key in `AuthenticationMethods`, globally or in a `Match` block |
| HH003 | high | SSH permits empty passwords |
| HH004 | high | No active host firewall (ufw / firewalld / nftables / iptables) |
| HH005 | medium | Automatic security updates not enabled |
| HH006 | medium | fail2ban not running |
| HH007 | medium | Passwordless sudo (`NOPASSWD`, or `Defaults !authenticate`) configured |
| HH008 | high | Accounts with empty passwords |
| HH009 | high | A datastore (Postgres, MySQL, Redis, Mongo, …) listening on all interfaces |
| HH010 | low | SSH `MaxAuthTries` raised above OpenSSH's default of 6 |
| HH011 | low | SSH X11 forwarding enabled (`X11Forwarding yes`) |
| HH012 | medium | SSH lets users set their own environment (`PermitUserEnvironment` not `no`) |
| HH013 | medium | SSH remote forwards can listen on every interface (`GatewayPorts` not `no`) |
| HH014 | medium | SSH lets clients open tun/tap tunnels into the network (`PermitTunnel` not `no`) |
| HH015 | medium | SSH offers weak ciphers, MACs, key exchange or SHA-1 signatures (CBC, arcfour, MD5, SHA-1 groups, `ssh-rsa`, `ssh-dss`) |
| HH016 | medium / low | Address space randomization turned off (`kernel.randomize_va_space = 0`, medium) or partial (`1`, low) |
| HH017 | low | Any local user can read the kernel log (`kernel.dmesg_restrict = 0`) |
| HH018 | low | Kernel addresses are shown to every local user (`kernel.kptr_restrict = 0`) |
| HH019 | medium | Any local user can load eBPF programs (`kernel.unprivileged_bpf_disabled = 0`) |
| HH020 | medium | Symlink or hardlink protection in `/tmp` and other world-writable directories turned off (`fs.protected_symlinks` or `fs.protected_hardlinks = 0`) |
| HH021 | low | Any process can attach to (ptrace) another running as the same user and read its memory (`kernel.yama.ptrace_scope = 0`) |
| HH022 | medium | Setuid programs dump core files the user who ran them can read (`fs.suid_dumpable = 1`) |
| HH023 | low | Any local user can profile the kernel and CPU-wide events (`kernel.perf_event_paranoid` below the kernel's default of 2) |

It only reports things that are actually misconfigured. An SSH directive that is simply
unset, or a check it couldn't run, becomes a `note`, not a false alarm.

Firewall detection is best-effort across ufw, firewalld, nftables, and raw iptables; an
unusual setup may need a second look. For nftables and iptables only rules on the way in
count (the input hook or `INPUT` chain, and the chains it jumps to), so the forward-chain
drops Docker adds for its bridges don't pass for a host firewall, and neither do the
addresses fail2ban has banned. Pairs well with
[homelab-audit](https://github.com/omnifern/homelab-audit), which does the same job
for your `docker-compose.yml`.

## Roadmap

Kept small for v0.1. Likely next:

- **Remote mode**: audit another box over SSH (`homelab-harden user@host`).
- **More checks, opt-in**: world-writable files, SUID anomalies, sysctl hardening,
  SSH key algorithms.
- **A config file** for the rules you `--ignore` every time, so cron runs stay short.
- **Release the single-file build** (`scripts/build_pyz.py`) as a download, so it runs with one `curl`.

Have a check you keep wishing existed? Open an issue.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

Tests run on any OS with no root and no network: the OS-specific collection is isolated
in one module, and everything else is pure functions over fixtures. See
[CLAUDE.md](CLAUDE.md) for conventions.

## License

MIT
