from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    message: str
    fix: str


@dataclass
class SshMatch:
    criteria: str
    password_authentication: str | None = None
    kbd_interactive_authentication: str | None = None
    use_pam: str | None = None
    authentication_methods: str | None = None
    permit_root_login: str | None = None


@dataclass
class SshConfig:
    permit_root_login: str | None = None
    password_authentication: str | None = None
    kbd_interactive_authentication: str | None = None
    use_pam: str | None = None
    authentication_methods: str | None = None
    # A Match block sets its own authentication options, so the global ones don't cover every login
    match_sets_auth: bool = False
    match_blocks: list[SshMatch] = field(default_factory=list)
    permit_empty_passwords: str | None = None
    max_auth_tries: str | None = None
    x11_forwarding: str | None = None
    permit_user_environment: str | None = None
    gateway_ports: str | None = None
    permit_tunnel: str | None = None
    ciphers: str | None = None
    macs: str | None = None
    kex_algorithms: str | None = None
    host_key_algorithms: str | None = None
    pubkey_algorithms: str | None = None
    source: str = "unavailable"


@dataclass
class Listener:
    proto: str
    address: str
    port: int
    process: str | None = None
    interface: str | None = None


@dataclass
class Facts:
    platform: str
    is_root: bool = False
    ssh: SshConfig | None = None
    firewall_active: bool | None = None
    firewall_tool: str | None = None
    auto_updates: bool | None = None
    fail2ban_active: bool | None = None
    nopasswd_sudo: list[str] = field(default_factory=list)
    empty_password_users: list[str] = field(default_factory=list)
    listeners: list[Listener] = field(default_factory=list)
    aslr: int | None = None
    dmesg_restrict: int | None = None
    kptr_restrict: int | None = None
    unprivileged_bpf_disabled: int | None = None
    protected_symlinks: int | None = None
    protected_hardlinks: int | None = None
    ptrace_scope: int | None = None
    suid_dumpable: int | None = None
    perf_event_paranoid: int | None = None
    notes: list[str] = field(default_factory=list)
