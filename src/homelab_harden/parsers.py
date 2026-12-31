from __future__ import annotations

import re

from homelab_harden.facts import Listener, SshConfig, SshMatch

_SSH_KEYS = {
    "permitrootlogin",
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "usepam",
    "authenticationmethods",
    "permitemptypasswords",
    "maxauthtries",
    "x11forwarding",
    "permituserenvironment",
    "gatewayports",
    "permittunnel",
    "ciphers",
    "macs",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
}
_MATCH_AUTH_KEYS = {
    "authenticationmethods",
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "usepam",
}
_PROC_NAME = re.compile(r'\("([^"]+)"')
# sudoers(5): "#" starts a comment anywhere on a line, unless digits follow it (a user ID), it's
# escaped ("\\#"), or it's inside a quoted value
_SUDO_COMMENT = re.compile(r'"(?:\\.|[^"\\])*"|(?<!\\)#(?!\d).*')
_SUDO_DEFAULTS = re.compile(r"Defaults(?:[:@!>]\S*)?\s+(.*)")
# apt.conf(5): "//" to the end of a line and anything between "/*" and "*/" are comments, wherever
# they start; a quoted value ("http://...") is not
_APT_COMMENT = re.compile(r'"[^"]*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
_APT_UNATTENDED = re.compile(r'(?<![\w-])Unattended-Upgrade\s+"([^"]*)"')
_NFT_HOOK_IN = re.compile(r"\btype\s+filter\s+hook\s+(?:input|ingress)\b")
_NFT_JUMP = re.compile(r'\b(?:jump|goto)\s+"?([\w.-]+)')
_NFT_DROP = re.compile(r"\b(?:drop|reject)\b")


def parse_sshd_config(text: str, source: str = "config file") -> SshConfig:
    found: dict[str, str] = {}
    blocks: list[tuple[str, dict[str, str]]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # A keyword is followed by whitespace or one "=" ("PermitRootLogin=yes", "MaxAuthTries = 3")
        parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
        if len(parts) != 2 or not parts[1]:
            continue
        key = parts[0].lower()
        # Everything after the first Match applies only to the connections it matches
        value = parts[1].strip().strip('"')
        if key == "match":
            blocks.append((value, {}))
        elif blocks:
            if key in _MATCH_AUTH_KEYS or key == "permitrootlogin":
                blocks[-1][1].setdefault(key, value)
        elif key in _SSH_KEYS and key not in found:
            found[key] = value
    match_blocks = [
        SshMatch(
            criteria,
            password_authentication=keys.get("passwordauthentication"),
            kbd_interactive_authentication=keys.get("kbdinteractiveauthentication")
            or keys.get("challengeresponseauthentication"),
            use_pam=keys.get("usepam"),
            authentication_methods=keys.get("authenticationmethods"),
            permit_root_login=keys.get("permitrootlogin"),
        )
        for criteria, keys in blocks
        if keys
    ]
    return SshConfig(
        permit_root_login=found.get("permitrootlogin"),
        password_authentication=found.get("passwordauthentication"),
        # ChallengeResponseAuthentication is the pre-8.7 name of the same setting
        kbd_interactive_authentication=found.get("kbdinteractiveauthentication")
        or found.get("challengeresponseauthentication"),
        use_pam=found.get("usepam"),
        authentication_methods=found.get("authenticationmethods"),
        # Only the login options: a block that just lets root in is HH001's, not a change
        # to how logins work
        match_sets_auth=any(_MATCH_AUTH_KEYS & keys.keys() for _, keys in blocks),
        match_blocks=match_blocks,
        permit_empty_passwords=found.get("permitemptypasswords"),
        max_auth_tries=found.get("maxauthtries"),
        x11_forwarding=found.get("x11forwarding"),
        permit_user_environment=found.get("permituserenvironment"),
        gateway_ports=found.get("gatewayports"),
        permit_tunnel=found.get("permittunnel"),
        ciphers=found.get("ciphers"),
        macs=found.get("macs"),
        kex_algorithms=found.get("kexalgorithms"),
        host_key_algorithms=found.get("hostkeyalgorithms"),
        # PubkeyAcceptedKeyTypes is the pre-8.5 name of the same setting
        pubkey_algorithms=found.get("pubkeyacceptedalgorithms")
        or found.get("pubkeyacceptedkeytypes"),
        source=source,
    )


def parse_sysctl_int(text: str) -> int | None:
    try:
        return int(text.strip())
    except ValueError:
        return None


def parse_ufw_status(text: str) -> bool | None:
    for line in text.splitlines():
        s = line.strip().lower()
        if s.startswith("status:"):
            if "inactive" in s:
                return False
            return "active" in s
    return None


# Only what traffic to the host passes through counts as a firewall. Docker sets the forward
# chain's policy to drop and adds drops for its bridges, which filter nothing addressed to the host.
# Nor do fail2ban's own chains count: they refuse the addresses it has banned and let the rest in.
def parse_nft_filters_input(text: str) -> bool:
    chains: dict[str, list[str]] = {}
    table = chain = ""
    depth = 0
    for raw in text.splitlines():
        line = raw.strip()
        words = line.split()
        if depth == 0 and words[:1] == ["table"]:
            table = " ".join(words[1:3])
        elif depth == 1 and words[:1] == ["chain"] and len(words) > 1:
            chain = table + " " + words[1].strip('"')
            chains[chain] = []
        elif depth >= 2 and chain:
            chains[chain].append(line)
        depth += line.count("{") - line.count("}")
        if depth <= 1:
            chain = ""
    starts = [
        name for name, body in chains.items() if any(_NFT_HOOK_IN.search(line) for line in body)
    ]
    jumps = {
        name: {f"{name.rsplit(' ', 1)[0]} {t}" for line in body for t in _NFT_JUMP.findall(line)}
        for name, body in chains.items()
    }
    return any(
        _NFT_DROP.search(line)
        for name in _reachable(starts, jumps)
        if " f2b-" not in name
        for line in chains.get(name, [])
    )


def parse_iptables_filters_input(text: str) -> bool:
    targets: dict[str, set[str]] = {}
    for line in text.splitlines():
        words = line.split()
        if words[:3] == ["-P", "INPUT", "DROP"]:
            return True
        if len(words) > 1 and words[0] == "-A":
            for flag in ("-j", "-g"):
                if flag in words[:-1]:
                    targets.setdefault(words[1], set()).add(words[words.index(flag) + 1])
    reached = _reachable(["INPUT"], targets)
    return any(
        targets.get(c, set()) & {"DROP", "REJECT"} for c in reached if not c.startswith("f2b-")
    )


def _reachable(starts: list[str], edges: dict[str, set[str]]) -> set[str]:
    seen: set[str] = set()
    todo = list(starts)
    while todo:
        node = todo.pop()
        if node not in seen:
            seen.add(node)
            todo.extend(edges.get(node, ()))
    return seen


def parse_apt_periodic(text: str) -> bool:
    interval = "0"
    text = _APT_COMMENT.sub(lambda m: m[0] if m[0].startswith('"') else " ", text)
    for line in text.splitlines():
        if match := _APT_UNATTENDED.search(line):
            interval = match.group(1)
    # The value is an interval ("1" daily, "7" weekly, "always"); only zero turns it off
    return not re.fullmatch(r"0*[smhd]?", interval)


def parse_sudoers(text: str) -> list[str]:
    out = []
    # A line ending in a backslash goes on to the next, as one rule (sudoers(5))
    text = re.sub(r"[ \t]*\\\r?\n[ \t]*", " ", text)
    for raw in text.splitlines():
        line = _SUDO_COMMENT.sub(lambda m: m[0] if m[0].startswith('"') else "", raw).strip()
        if not line:
            continue
        if "NOPASSWD" in line or _turns_off_authenticate(line):
            out.append(line)
    return out


def _turns_off_authenticate(line: str) -> bool:
    # `Defaults !authenticate` (or `Defaults:user`, `Defaults!cmd`, ...) drops the password
    # prompt for everyone it covers, the same as NOPASSWD on every rule
    match = _SUDO_DEFAULTS.match(line)
    if not match:
        return False
    return any(p.replace(" ", "") == "!authenticate" for p in match.group(1).split(","))


def parse_shadow_empty(text: str) -> list[str]:
    users = []
    for raw in text.splitlines():
        parts = raw.split(":")
        if len(parts) >= 2 and parts[1] == "":
            users.append(parts[0])
    return users


def parse_ss_listeners(text: str) -> list[Listener]:
    listeners = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        host, sep, port = fields[4].rpartition(":")
        if not sep or not port.isdigit():
            continue
        process = None
        if "users:" in fields[-1]:
            match = _PROC_NAME.search(fields[-1])
            process = match.group(1) if match else None
        # A socket bound to one device shows as 0.0.0.0%eth0 or [::]%lo
        address, _, interface = host.partition("%")
        listeners.append(
            Listener(
                proto=fields[0],
                address=address.strip("[]"),
                port=int(port),
                process=process,
                interface=interface or None,
            )
        )
    return listeners
