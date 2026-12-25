from __future__ import annotations

from dataclasses import replace

from homelab_harden.facts import SEVERITY_RANK, Facts, Finding, SshConfig

SENSITIVE_PORTS = {
    1433: "SQL Server",
    2375: "Docker API",
    2376: "Docker API",
    3306: "MySQL",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    5984: "CouchDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    15672: "RabbitMQ management",
    27017: "MongoDB",
}

_WILDCARD_HOSTS = {"0.0.0.0", "::", "*", ""}
# Each extra attempt per connection is another free guess for a brute-forcer;
# only a value raised above the default is flagged.
_SSH_DEFAULT_MAX_AUTH_TRIES = 6

# Every rule: id -> (severity, what it checks). The README's table says the same.
RULES: dict[str, tuple[str, str]] = {
    "HH001": ("high", "SSH permits direct root login (PermitRootLogin yes)"),
    "HH002": (
        "high",
        "SSH allows password logins (PasswordAuthentication, or keyboard-interactive via PAM)",
    ),
    "HH003": ("high", "SSH permits empty passwords"),
    "HH004": ("high", "No active host firewall (ufw / firewalld / nftables / iptables)"),
    "HH005": ("medium", "Automatic security updates not enabled"),
    "HH006": ("medium", "fail2ban not running"),
    "HH007": ("medium", "Passwordless sudo (NOPASSWD or Defaults !authenticate) configured"),
    "HH008": ("high", "Accounts with empty passwords"),
    "HH009": (
        "high",
        "A datastore (Postgres, MySQL, Redis, Mongo, ...) listening on all interfaces",
    ),
    "HH010": ("low", "SSH MaxAuthTries raised above OpenSSH's default of 6"),
    "HH011": ("low", "SSH X11 forwarding enabled on a server"),
    "HH012": ("medium", "SSH lets users set their own environment (PermitUserEnvironment)"),
    "HH013": ("medium", "SSH remote forwards can listen on every interface (GatewayPorts)"),
    "HH014": ("medium", "SSH lets clients open tun/tap tunnels into the network (PermitTunnel)"),
    "HH015": ("medium", "SSH offers weak ciphers, MACs or key exchange (CBC, arcfour, MD5, SHA-1)"),
    "HH016": ("medium", "Kernel address space randomization (ASLR) turned off or partial"),
    "HH017": ("low", "Any local user can read the kernel log (dmesg)"),
    "HH018": ("low", "Kernel addresses are shown to every local user (kptr_restrict)"),
    "HH019": ("medium", "Any local user can load eBPF programs (unprivileged_bpf_disabled)"),
    "HH020": ("medium", "Symlink or hardlink protection turned off (fs.protected_*)"),
    "HH021": ("low", "Any process can attach to another of the same user (yama.ptrace_scope)"),
    "HH022": ("medium", "Setuid programs dump core readable by the user (fs.suid_dumpable = 1)"),
    "HH023": ("low", "Any local user can profile the kernel (kernel.perf_event_paranoid below 2)"),
}
RULE_IDS = tuple(RULES)


def evaluate(facts: Facts) -> list[Finding]:
    out: list[Finding] = []
    if facts.ssh:
        out += _ssh_rules(facts.ssh)
    out += _firewall_rules(facts)
    out += _updates_rules(facts)
    out += _fail2ban_rules(facts)
    out += _sudo_rules(facts)
    out += _shadow_rules(facts)
    out += _listener_rules(facts)
    out += _aslr_rules(facts)
    out += _dmesg_rules(facts)
    out += _kptr_rules(facts)
    out += _bpf_rules(facts)
    out += _protected_links_rules(facts)
    out += _ptrace_rules(facts)
    out += _suid_dumpable_rules(facts)
    out += _perf_event_rules(facts)
    return sorted(out, key=lambda f: (-SEVERITY_RANK[f.severity], f.rule))


_WEAK_SSH = {
    "ciphers": {
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "blowfish-cbc",
        "cast128-cbc",
        "arcfour",
        "arcfour128",
        "arcfour256",
        "rijndael-cbc@lysator.liu.se",
    },
    "macs": {
        "hmac-md5",
        "hmac-md5-96",
        "hmac-sha1-96",
        "hmac-md5-etm@openssh.com",
        "hmac-md5-96-etm@openssh.com",
        "hmac-sha1-96-etm@openssh.com",
    },
    "kexalgorithms": {
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
    },
    # SHA-1 signatures: OpenSSH 8.8+ turns these off by default; an old config turns them back on
    "hostkeyalgorithms": {
        "ssh-rsa",
        "ssh-dss",
        "ssh-rsa-cert-v01@openssh.com",
        "ssh-dss-cert-v01@openssh.com",
    },
    "pubkeyacceptedalgorithms": {
        "ssh-rsa",
        "ssh-dss",
        "ssh-rsa-cert-v01@openssh.com",
        "ssh-dss-cert-v01@openssh.com",
    },
}


def weak_ssh_algorithms(ssh: SshConfig) -> list[str]:
    """The weak names each list offers. A config file's `+a,b` appends them to the defaults and
    still offers them; `-a` removes and `^a` puts first, so only `-` drops a name."""
    out: list[str] = []
    for key, value in (
        ("ciphers", ssh.ciphers),
        ("macs", ssh.macs),
        ("kexalgorithms", ssh.kex_algorithms),
        ("hostkeyalgorithms", ssh.host_key_algorithms),
        ("pubkeyacceptedalgorithms", ssh.pubkey_algorithms),
    ):
        text = (value or "").strip()
        if not text or text.startswith("-"):
            continue
        names = [n.strip().lower() for n in text.lstrip("+^").split(",")]
        out += [n for n in names if n in _WEAK_SSH[key]]
    return out


def _key_first(methods: str | None) -> bool:
    # sshd offers only the next method of each list, so one starting with publickey asks for no
    # password until a key is accepted; `password,publickey` answers password guesses first
    return all(m.split(",")[0] == "publickey" for m in (methods or "any").split())


def _key_required(ssh: SshConfig) -> bool:
    # A Match block's own settings replace the global ones for the connections it matches
    return _key_first(ssh.authentication_methods) and not ssh.match_sets_auth


def _match_note(ssh: SshConfig) -> str:
    if ssh.match_sets_auth and _key_first(ssh.authentication_methods):
        return (
            "; a Match block changes the login options, so the global AuthenticationMethods "
            "does not cover every login"
        )
    return ""


def _pam_password_prompt(ssh: SshConfig) -> bool:
    # With PAM, keyboard-interactive asks for the account password, so `PasswordAuthentication
    # no` alone does not stop password guessing. A method list that needs a key first does.
    if (ssh.kbd_interactive_authentication or "").lower() != "yes":
        return False
    if (ssh.use_pam or "").lower() != "yes":
        return False
    return not _key_required(ssh)


def _match_password_logins(ssh: SshConfig) -> list[str]:
    # What a Match block leaves unset keeps its global value for the connections it matches
    out = []
    for block in ssh.match_blocks:
        merged = replace(
            ssh,
            password_authentication=block.password_authentication or ssh.password_authentication,
            kbd_interactive_authentication=block.kbd_interactive_authentication
            or ssh.kbd_interactive_authentication,
            use_pam=block.use_pam or ssh.use_pam,
            authentication_methods=block.authentication_methods or ssh.authentication_methods,
            match_sets_auth=False,
        )
        password = (merged.password_authentication or "").lower() == "yes"
        if (password and not _key_required(merged)) or _pam_password_prompt(merged):
            out.append(f"Match {block.criteria}")
    return out


def _ssh_rules(ssh: SshConfig) -> list[Finding]:
    out = []
    if (ssh.permit_root_login or "").lower() == "yes":
        out.append(
            Finding(
                "HH001",
                "high",
                "SSH permits direct root login (PermitRootLogin yes)",
                "Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload sshd",
            )
        )
    elif blocks := [
        f"Match {b.criteria}"
        for b in ssh.match_blocks
        if (b.permit_root_login or "").lower() == "yes"
    ]:
        out.append(
            Finding(
                "HH001",
                "high",
                f"SSH permits direct root login in a Match block ({', '.join(blocks)})",
                "Set `PermitRootLogin no` in that Match block (or `prohibit-password` if root "
                "must log in with a key) and reload sshd",
            )
        )
    if (ssh.password_authentication or "").lower() == "yes" and not _key_required(ssh):
        out.append(
            Finding(
                "HH002",
                "high",
                "SSH allows password authentication" + _match_note(ssh),
                "Set up key-based login, then set `PasswordAuthentication no` and reload sshd",
            )
        )
    elif _pam_password_prompt(ssh):
        out.append(
            Finding(
                "HH002",
                "high",
                "SSH allows password logins through PAM "
                "(KbdInteractiveAuthentication yes with UsePAM yes)" + _match_note(ssh),
                "Set `KbdInteractiveAuthentication no` in /etc/ssh/sshd_config (or ask for a key "
                "first: `AuthenticationMethods publickey,keyboard-interactive`) and reload sshd",
            )
        )
    elif blocks := _match_password_logins(ssh):
        out.append(
            Finding(
                "HH002",
                "high",
                f"SSH allows password logins in a Match block ({', '.join(blocks)})",
                "Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` in that "
                "Match block (or ask for a key first: `AuthenticationMethods publickey,password`) "
                "and reload sshd",
            )
        )
    if (ssh.permit_empty_passwords or "").lower() == "yes":
        out.append(
            Finding(
                "HH003",
                "high",
                "SSH permits empty passwords (PermitEmptyPasswords yes)",
                "Set `PermitEmptyPasswords no` in /etc/ssh/sshd_config and reload sshd",
            )
        )
    tries = ssh.max_auth_tries or ""
    if tries.isdigit() and int(tries) > _SSH_DEFAULT_MAX_AUTH_TRIES:
        out.append(
            Finding(
                "HH010",
                "low",
                f"SSH allows {tries} authentication attempts per connection (MaxAuthTries {tries})",
                "Set `MaxAuthTries 4` in /etc/ssh/sshd_config and reload sshd",
            )
        )
    if (ssh.x11_forwarding or "").lower() == "yes":
        out.append(
            Finding(
                "HH011",
                "low",
                "SSH allows X11 forwarding (X11Forwarding yes); a headless server rarely needs it",
                "Set `X11Forwarding no` in /etc/ssh/sshd_config and reload sshd",
            )
        )
    # "yes", or a pattern list (OpenSSH 7.8+): anything but "no" lets ~/.ssh/environment set
    # variables like LD_PRELOAD before a forced command runs, which can step around it
    env = (ssh.permit_user_environment or "").strip()
    if env and env.lower() != "no":
        out.append(
            Finding(
                "HH012",
                "medium",
                f"SSH lets users set their own environment (PermitUserEnvironment {env})",
                "Set `PermitUserEnvironment no` in /etc/ssh/sshd_config and reload sshd",
            )
        )
    # "yes" binds every `ssh -R` forward on all interfaces; "clientspecified" lets the client
    # ask for that. Either way a user can open a port on the LAN that the firewall plan never saw
    gw = (ssh.gateway_ports or "").strip()
    if gw and gw.lower() != "no":
        out.append(
            Finding(
                "HH013",
                "medium",
                f"SSH remote forwards can listen on every interface (GatewayPorts {gw})",
                "Set `GatewayPorts no` in /etc/ssh/sshd_config and reload sshd",
            )
        )
    # Any value but "no" lets an ssh -w client bring up a tun/tap device on the server: a VPN into
    # the LAN that skips whatever the firewall allows between hosts
    tun = (ssh.permit_tunnel or "").strip()
    if tun and tun.lower() != "no":
        out.append(
            Finding(
                "HH014",
                "medium",
                f"SSH lets clients open tun/tap tunnels into the network (PermitTunnel {tun})",
                "Set `PermitTunnel no` in /etc/ssh/sshd_config and reload sshd",
            )
        )
    weak = weak_ssh_algorithms(ssh)
    if weak:
        out.append(
            Finding(
                "HH015",
                "medium",
                f"SSH offers weak algorithms: {', '.join(weak)}",
                "Remove them from Ciphers / MACs / KexAlgorithms in /etc/ssh/sshd_config "
                "(OpenSSH's defaults are fine) and reload sshd",
            )
        )
    return out


def _firewall_rules(facts: Facts) -> list[Finding]:
    if facts.firewall_active is False:
        tool = facts.firewall_tool or "firewall"
        return [
            Finding(
                "HH004",
                "high",
                f"No active host firewall ({tool} is not filtering traffic)",
                "Enable a firewall, e.g. `ufw default deny incoming && ufw enable`",
            )
        ]
    return []


def _updates_rules(facts: Facts) -> list[Finding]:
    if facts.auto_updates is False:
        return [
            Finding(
                "HH005",
                "medium",
                "Automatic security updates are not enabled",
                "Enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic.timer (RHEL/Fedora)",
            )
        ]
    return []


def _fail2ban_rules(facts: Facts) -> list[Finding]:
    if facts.fail2ban_active is False:
        return [
            Finding(
                "HH006",
                "medium",
                "fail2ban is not running (no brute-force protection for SSH)",
                "Install and enable it: `apt install fail2ban && systemctl enable --now fail2ban`",
            )
        ]
    return []


def _sudo_rules(facts: Facts) -> list[Finding]:
    if not facts.nopasswd_sudo:
        return []
    count = sum("NOPASSWD" in line for line in facts.nopasswd_sudo)
    what = [f"{count} NOPASSWD rule(s)"] if count else []
    fix = "Remove NOPASSWD from sudoers entries"
    if count < len(facts.nopasswd_sudo):
        what.append("`Defaults !authenticate`")
        fix += " and `!authenticate` from Defaults lines"
    return [
        Finding(
            "HH007",
            "medium",
            f"Passwordless sudo is configured ({', '.join(what)})",
            f"{fix} unless a specific automation needs it",
        )
    ]


def _shadow_rules(facts: Facts) -> list[Finding]:
    if facts.empty_password_users:
        users = ", ".join(facts.empty_password_users)
        return [
            Finding(
                "HH008",
                "high",
                f"Accounts with empty passwords: {users}",
                "Set a password (`passwd <user>`) or lock the account (`passwd -l <user>`)",
            )
        ]
    return []


def _listener_rules(facts: Facts) -> list[Finding]:
    out = []
    for listener in facts.listeners:
        if listener.address not in _WILDCARD_HOSTS or listener.interface == "lo":
            continue
        name = SENSITIVE_PORTS.get(listener.port)
        if not name:
            continue
        proc = f" ({listener.process})" if listener.process else ""
        where = f"interface {listener.interface}" if listener.interface else "all interfaces"
        out.append(
            Finding(
                "HH009",
                "high",
                f"{name} is listening on {where} at port {listener.port}{proc}",
                f"Bind it to 127.0.0.1 or a LAN IP, or firewall the port; do not expose {name}",
            )
        )
    return out


def _aslr_rules(facts: Facts) -> list[Finding]:
    fix = (
        "Set `kernel.randomize_va_space = 2` in /etc/sysctl.d/99-aslr.conf, then `sysctl --system`"
    )
    if facts.aslr == 0:
        return [
            Finding("HH016", "medium", "ASLR is turned off (kernel.randomize_va_space = 0)", fix)
        ]
    if facts.aslr == 1:
        return [
            Finding(
                "HH016",
                "low",
                "ASLR is partial: the heap is not randomized (kernel.randomize_va_space = 1)",
                fix,
            )
        ]
    return []


def _dmesg_rules(facts: Facts) -> list[Finding]:
    # The kernel log carries kernel addresses and driver details that help an attacker who
    # already has a shell; only 0 means "anyone may read it".
    if facts.dmesg_restrict != 0:
        return []
    return [
        Finding(
            "HH017",
            "low",
            "Any local user can read the kernel log (kernel.dmesg_restrict = 0)",
            "Set `kernel.dmesg_restrict = 1` in /etc/sysctl.d/99-dmesg.conf, "
            "then `sysctl --system`",
        )
    ]


def _kptr_rules(facts: Facts) -> list[Finding]:
    # With 0, /proc/kallsyms and friends print real kernel addresses to anyone, which undoes
    # much of what ASLR buys against a local exploit. 1 hides them from unprivileged users.
    if facts.kptr_restrict != 0:
        return []
    return [
        Finding(
            "HH018",
            "low",
            "Kernel addresses are shown to every local user (kernel.kptr_restrict = 0)",
            "Set `kernel.kptr_restrict = 1` in /etc/sysctl.d/99-kptr.conf, then `sysctl --system`",
        )
    ]


def _bpf_rules(facts: Facts) -> list[Finding]:
    # With 0, any local user can load eBPF programs into the kernel: the verifier is a large
    # attack surface, and several local privilege escalations went through it. 1 or 2 limit
    # loading to CAP_BPF / CAP_SYS_ADMIN (1 can't be undone without a reboot).
    if facts.unprivileged_bpf_disabled != 0:
        return []
    return [
        Finding(
            "HH019",
            "medium",
            "Any local user can load eBPF programs (kernel.unprivileged_bpf_disabled = 0)",
            "Set `kernel.unprivileged_bpf_disabled = 2` in /etc/sysctl.d/99-bpf.conf, "
            "then `sysctl --system`",
        )
    ]


def _protected_links_rules(facts: Facts) -> list[Finding]:
    # With these off, a local user can plant a symlink or hardlink in /tmp (or any
    # world-writable sticky dir) and have a root process follow it and overwrite a file of
    # their choosing: the classic /tmp race. Every mainstream distro ships both at 1.
    off = [
        f"fs.protected_{kind}"
        for kind, value in (
            ("symlinks", facts.protected_symlinks),
            ("hardlinks", facts.protected_hardlinks),
        )
        if value == 0
    ]
    if not off:
        return []
    return [
        Finding(
            "HH020",
            "medium",
            f"Link protection in world-writable directories is off ({', '.join(off)} = 0)",
            "Set `fs.protected_symlinks = 1` and `fs.protected_hardlinks = 1` in "
            "/etc/sysctl.d/99-protected-links.conf, then `sysctl --system`",
        )
    ]


def _ptrace_rules(facts: Facts) -> list[Finding]:
    # With 0, any process can ptrace any other process running as the same user: one
    # compromised service account or browser tab can read the memory (keys, tokens) of every
    # other program that user runs. 1 limits it to a process's own descendants, which is what
    # debuggers launched from a shell need.
    if facts.ptrace_scope != 0:
        return []
    return [
        Finding(
            "HH021",
            "low",
            "Any process can attach to another of the same user (kernel.yama.ptrace_scope = 0)",
            "Set `kernel.yama.ptrace_scope = 1` in /etc/sysctl.d/10-ptrace.conf, "
            "then `sysctl --system`",
        )
    ]


def _suid_dumpable_rules(facts: Facts) -> list[Finding]:
    # 1 is the kernel's "debug" mode: a crashing setuid program dumps core owned by the user who
    # ran it, so what it held in memory (a password hash it read, a key) lands in a file that
    # user can open. 2 keeps those dumps root-only, and is what systemd-coredump sets.
    if facts.suid_dumpable != 1:
        return []
    return [
        Finding(
            "HH022",
            "medium",
            "Setuid programs dump core files the user who ran them can read (fs.suid_dumpable = 1)",
            "Set `fs.suid_dumpable = 0` (or 2 with a root-only core_pattern) in "
            "/etc/sysctl.d/10-coredump.conf, then `sysctl --system`",
        )
    ]


def _perf_event_rules(facts: Facts) -> list[Finding]:
    # The kernel's default is 2: unprivileged users may measure only their own user-space code.
    # Below that they can sample kernel code and CPU-wide events, which leaks kernel addresses
    # and timing, and perf_event_open has been the way in for local privilege escalations.
    # Debian and Ubuntu ship 3 or 4, which forbid it outright; only a value lowered below 2 is
    # flagged.
    value = facts.perf_event_paranoid
    if value is None or value >= 2:
        return []
    return [
        Finding(
            "HH023",
            "low",
            f"Any local user can profile the kernel (kernel.perf_event_paranoid = {value})",
            "Set `kernel.perf_event_paranoid = 2` (or higher) in /etc/sysctl.d/10-perf.conf, "
            "then `sysctl --system`; grant CAP_PERFMON to the users who profile",
        )
    ]
