from __future__ import annotations

import glob
import os
import platform as platform_mod
import shutil
import subprocess
from pathlib import Path

from homelab_harden import parsers
from homelab_harden.facts import Facts


def _run(cmd: list[str], must_succeed: bool = False) -> str | None:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if must_succeed and result.returncode != 0:
        return None
    return result.stdout


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def collect() -> Facts:
    system = platform_mod.system().lower()
    facts = Facts(platform=system)
    if system != "linux":
        facts.notes.append(
            "host auditing runs on Linux; run this on your server, or use --demo for sample output"
        )
        return facts
    facts.is_root = os.geteuid() == 0
    _collect_ssh(facts)
    _collect_firewall(facts)
    _collect_auto_updates(facts)
    _collect_fail2ban(facts)
    _collect_sudoers(facts)
    _collect_shadow(facts)
    _collect_listeners(facts)
    _collect_aslr(facts)
    _collect_dmesg_restrict(facts)
    _collect_kptr_restrict(facts)
    _collect_unprivileged_bpf(facts)
    _collect_protected_links(facts)
    _collect_ptrace_scope(facts)
    _collect_suid_dumpable(facts)
    _collect_perf_event_paranoid(facts)
    return facts


def _collect_ssh(facts: Facts, path: str = "/etc/ssh/sshd_config") -> None:
    effective = _run(["sshd", "-T"]) if shutil.which("sshd") else None
    config = read_sshd_config(path)
    from_file = parsers.parse_sshd_config(config) if config else None
    if effective:
        facts.ssh = parsers.parse_sshd_config(effective, "sshd -T")
        # sshd -T prints only the global settings, so the Match blocks come from the file
        facts.ssh.match_sets_auth = from_file is None or from_file.match_sets_auth
        facts.ssh.match_blocks = from_file.match_blocks if from_file else []
    elif from_file:
        facts.ssh = from_file
    else:
        facts.notes.append("could not read SSH configuration")


def read_sshd_config(path: str, depth: int = 0) -> str | None:
    """The config as sshd reads it: each `Include` replaced in place by the files it names
    (globbed, sorted, relative to /etc/ssh). sshd keeps the first value it sees, and Ubuntu's
    default file includes sshd_config.d/*.conf at the top, so a cloud image's
    `PasswordAuthentication yes` there wins."""
    text = _read(path)
    if text is None or depth > 4:
        return text
    out: list[str] = []
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) > 1 and parts[0].lower() == "include":
            for pattern in parts[1:]:
                full = pattern if os.path.isabs(pattern) else os.path.join("/etc/ssh", pattern)
                for name in sorted(glob.glob(full)):
                    included = read_sshd_config(name, depth + 1)
                    if included:
                        out.append(included)
            continue
        out.append(line)
    return "\n".join(out)


def _collect_firewall(facts: Facts) -> None:
    # Without root these exit non-zero and print nothing, which reads the same as a host with no
    # rules at all: that must be a note, not HH004
    unread = []
    if shutil.which("ufw"):
        out = _run(["ufw", "status"], must_succeed=True)
        if out is not None:
            facts.firewall_tool = "ufw"
            facts.firewall_active = parsers.parse_ufw_status(out)
            return
        unread.append("ufw")
    if shutil.which("firewall-cmd"):
        out = _run(["firewall-cmd", "--state"])
        if out is not None:
            facts.firewall_tool = "firewalld"
            facts.firewall_active = out.strip() == "running"
            return
    if shutil.which("nft"):
        out = _run(["nft", "list", "ruleset"], must_succeed=True)
        if out is not None:
            facts.firewall_tool = "nftables"
            facts.firewall_active = parsers.parse_nft_filters_input(out)
            return
        unread.append("nft")
    if shutil.which("iptables"):
        out = _run(["iptables", "-S"], must_succeed=True)
        if out is not None:
            facts.firewall_tool = "iptables"
            facts.firewall_active = parsers.parse_iptables_filters_input(out)
            return
        unread.append("iptables")
    if unread:
        tools = ", ".join(unread)
        facts.notes.append(
            f"could not read the firewall rules ({tools}); run as root to check them"
        )
        return
    facts.notes.append("no firewall tool detected (ufw/firewalld/nftables/iptables)")


def _collect_auto_updates(facts: Facts) -> None:
    apt = _read("/etc/apt/apt.conf.d/20auto-upgrades")
    if apt is not None:
        facts.auto_updates = parsers.parse_apt_periodic(apt)
        return
    if shutil.which("systemctl"):
        out = _run(["systemctl", "is-enabled", "dnf-automatic.timer"])
        if out is not None:
            facts.auto_updates = out.strip() == "enabled"
            return
    facts.notes.append("could not determine automatic-update status")


def _collect_fail2ban(facts: Facts) -> None:
    if not shutil.which("systemctl"):
        return
    out = _run(["systemctl", "is-active", "fail2ban"])
    if out is not None and out.strip():
        facts.fail2ban_active = out.strip() == "active"


def _collect_aslr(facts: Facts) -> None:
    text = _read("/proc/sys/kernel/randomize_va_space")
    if text is None:
        facts.notes.append("could not read kernel.randomize_va_space")
        return
    facts.aslr = parsers.parse_sysctl_int(text)


def _collect_dmesg_restrict(facts: Facts) -> None:
    text = _read("/proc/sys/kernel/dmesg_restrict")
    if text is None:
        facts.notes.append("could not read kernel.dmesg_restrict")
        return
    facts.dmesg_restrict = parsers.parse_sysctl_int(text)


def _collect_kptr_restrict(facts: Facts) -> None:
    text = _read("/proc/sys/kernel/kptr_restrict")
    if text is None:
        facts.notes.append("could not read kernel.kptr_restrict")
        return
    facts.kptr_restrict = parsers.parse_sysctl_int(text)


def _collect_unprivileged_bpf(facts: Facts) -> None:
    text = _read("/proc/sys/kernel/unprivileged_bpf_disabled")
    if text is None:
        facts.notes.append("could not read kernel.unprivileged_bpf_disabled")
        return
    facts.unprivileged_bpf_disabled = parsers.parse_sysctl_int(text)


def _collect_protected_links(facts: Facts) -> None:
    for kind in ("symlinks", "hardlinks"):
        text = _read(f"/proc/sys/fs/protected_{kind}")
        if text is None:
            facts.notes.append(f"could not read fs.protected_{kind}")
            continue
        setattr(facts, f"protected_{kind}", parsers.parse_sysctl_int(text))


def _collect_ptrace_scope(facts: Facts) -> None:
    # Present only when the Yama LSM is built in; without it there is nothing to read, and
    # nothing is guessed.
    text = _read("/proc/sys/kernel/yama/ptrace_scope")
    if text is None:
        facts.notes.append("could not read kernel.yama.ptrace_scope (Yama not enabled?)")
        return
    facts.ptrace_scope = parsers.parse_sysctl_int(text)


def _collect_suid_dumpable(facts: Facts) -> None:
    text = _read("/proc/sys/fs/suid_dumpable")
    if text is None:
        facts.notes.append("could not read fs.suid_dumpable")
        return
    facts.suid_dumpable = parsers.parse_sysctl_int(text)


def _collect_perf_event_paranoid(facts: Facts) -> None:
    text = _read("/proc/sys/kernel/perf_event_paranoid")
    if text is None:
        facts.notes.append("could not read kernel.perf_event_paranoid")
        return
    facts.perf_event_paranoid = parsers.parse_sysctl_int(text)


def _collect_sudoers(
    facts: Facts, main_path: str = "/etc/sudoers", include_dir: str = "/etc/sudoers.d"
) -> None:
    texts = []
    main = _read(main_path)
    if main:
        texts.append(main)
    try:
        for entry in sorted(Path(include_dir).iterdir()):
            # sudo skips these, so a rule renamed to `.disabled` or left as `.dpkg-old` is off
            if "." in entry.name or entry.name.endswith("~"):
                continue
            text = _read(str(entry))
            if text:
                texts.append(text)
    except OSError:
        pass
    if not texts:
        if not facts.is_root:
            facts.notes.append("sudoers not readable (run as root to check for passwordless sudo)")
        return
    for text in texts:
        facts.nopasswd_sudo.extend(parsers.parse_sudoers(text))


def _collect_shadow(facts: Facts) -> None:
    text = _read("/etc/shadow")
    if text is None:
        if not facts.is_root:
            facts.notes.append(
                "/etc/shadow not readable (run as root to check for empty passwords)"
            )
        return
    facts.empty_password_users = parsers.parse_shadow_empty(text)


def _collect_listeners(facts: Facts) -> None:
    out = _run(["ss", "-H", "-tuln"]) if shutil.which("ss") else None
    if out is None:
        facts.notes.append("could not list listening sockets (ss unavailable)")
        return
    facts.listeners = parsers.parse_ss_listeners(out)
