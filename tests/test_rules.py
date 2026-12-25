from homelab_harden import parsers
from homelab_harden.facts import Facts, Listener, SshConfig
from homelab_harden.rules import evaluate
from homelab_harden.sample import sample_clean_facts, sample_insecure_facts


def rule_ids(findings):
    return {f.rule for f in findings}


def test_clean_sample_has_no_findings():
    assert evaluate(sample_clean_facts()) == []


def test_insecure_sample_flags_expected_rules():
    ids = rule_ids(evaluate(sample_insecure_facts()))
    assert {"HH001", "HH002", "HH004", "HH005", "HH006", "HH007", "HH009"} <= ids


def test_unset_ssh_values_are_not_flagged():
    facts = Facts(platform="linux", ssh=SshConfig())
    assert evaluate(facts) == []


def test_root_login_without_password_is_not_flagged():
    facts = Facts(platform="linux", ssh=SshConfig(permit_root_login="prohibit-password"))
    assert rule_ids(evaluate(facts)) == set()


def test_firewall_unknown_is_not_flagged_but_inactive_is():
    assert evaluate(Facts(platform="linux", firewall_active=None)) == []
    assert rule_ids(evaluate(Facts(platform="linux", firewall_active=False))) == {"HH004"}


def test_listener_rule_only_flags_sensitive_wildcard_ports():
    facts = Facts(
        platform="linux",
        listeners=[
            Listener("tcp", "0.0.0.0", 22, "sshd"),
            Listener("tcp", "127.0.0.1", 5432, "postgres"),
            Listener("tcp", "0.0.0.0", 6379, "redis"),
        ],
    )
    findings = evaluate(facts)
    assert rule_ids(findings) == {"HH009"}
    assert "Redis" in findings[0].message


def test_findings_sorted_high_first():
    severities = [f.severity for f in evaluate(sample_insecure_facts())]
    assert severities == sorted(severities, key=lambda s: {"high": 0, "medium": 1, "low": 2}[s])


def test_max_auth_tries_flags_only_a_raised_value():
    def audit(tries):
        return evaluate(Facts(platform="linux", ssh=SshConfig(max_auth_tries=tries)))

    for tries in ("6", "3", "junk"):
        assert audit(tries) == []
    found = audit("10")
    assert [(f.rule, f.severity) for f in found] == [("HH010", "low")]
    assert "MaxAuthTries 10" in found[0].message


def test_x11_forwarding_is_flagged_only_when_on():
    def audit(value):
        return rule_ids(evaluate(Facts(platform="linux", ssh=SshConfig(x11_forwarding=value))))

    assert audit("yes") == {"HH011"}
    assert audit("no") == set() and audit(None) == set()


def test_permit_user_environment_is_flagged_unless_no():
    def audit(value):
        return rule_ids(
            evaluate(Facts(platform="linux", ssh=SshConfig(permit_user_environment=value)))
        )

    assert audit("yes") == {"HH012"} and audit("LANG,LC_*") == {"HH012"}
    assert audit("no") == set() and audit(None) == set()


def test_gateway_ports_is_flagged_unless_no():
    def audit(value):
        return rule_ids(evaluate(Facts(platform="linux", ssh=SshConfig(gateway_ports=value))))

    assert audit("yes") == {"HH013"} and audit("clientspecified") == {"HH013"}
    assert audit("no") == set() and audit("No") == set() and audit(None) == set()


def test_permit_tunnel_is_flagged_unless_no():
    def audit(value):
        return rule_ids(evaluate(Facts(platform="linux", ssh=SshConfig(permit_tunnel=value))))

    for value in ("yes", "ethernet", "point-to-point"):
        assert audit(value) == {"HH014"}
    assert audit("no") == set() and audit("No") == set() and audit(None) == set()


def test_weak_ssh_algorithms_are_flagged_and_a_removal_is_not():
    def audit(**kw):
        return rule_ids(evaluate(Facts(platform="linux", ssh=SshConfig(**kw))))

    modern = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr"
    assert audit(ciphers=modern) == set()
    assert audit(ciphers=modern + ",aes256-cbc") == {"HH015"}
    assert audit(ciphers="+3des-cbc") == {"HH015"}  # appended to the defaults: still offered
    assert audit(ciphers="-aes256-cbc,3des-cbc") == set()  # a removal list offers nothing
    assert audit(macs="hmac-sha2-256,hmac-md5") == {"HH015"}
    assert audit(kex_algorithms="curve25519-sha256,diffie-hellman-group14-sha1") == {"HH015"}
    assert audit(kex_algorithms="curve25519-sha256,diffie-hellman-group14-sha256") == set()


def test_sha1_signature_algorithms_are_weak():
    def audit(**kw):
        return rule_ids(evaluate(Facts(platform="linux", ssh=SshConfig(**kw))))

    assert audit(host_key_algorithms="ssh-ed25519,rsa-sha2-512") == set()
    assert audit(host_key_algorithms="+ssh-rsa") == {"HH015"}
    assert audit(pubkey_algorithms="ssh-ed25519,ssh-dss") == {"HH015"}
    assert audit(pubkey_algorithms="-ssh-rsa") == set()


def test_listener_rule_names_the_device_and_skips_loopback():
    facts = Facts(
        platform="linux",
        listeners=[
            Listener("tcp", "0.0.0.0", 6379, "redis", interface="eth0"),
            Listener("tcp", "::", 5432, "postgres", interface="lo"),
        ],
    )
    findings = evaluate(facts)
    assert [f.rule for f in findings] == ["HH009"]
    assert "Redis is listening on interface eth0" in findings[0].message


def test_aslr_off_or_partial_is_flagged_but_full_or_unknown_is_not():
    def audit(aslr):
        return [(f.rule, f.severity) for f in evaluate(Facts(platform="linux", aslr=aslr))]

    assert audit(0) == [("HH016", "medium")]
    assert audit(1) == [("HH016", "low")]
    assert audit(2) == []
    assert audit(None) == []


def test_a_kernel_log_anyone_can_read_is_flagged_but_restricted_or_unknown_is_not():
    def audit(value):
        facts = Facts(platform="linux", dmesg_restrict=value)
        return [(f.rule, f.severity) for f in evaluate(facts)]

    assert audit(0) == [("HH017", "low")]
    assert audit(1) == []
    assert audit(None) == []


def test_kernel_addresses_shown_to_everyone_are_flagged_but_hidden_or_unknown_are_not():
    def audit(value):
        facts = Facts(platform="linux", kptr_restrict=value)
        return [(f.rule, f.severity) for f in evaluate(facts)]

    assert audit(0) == [("HH018", "low")]
    assert audit(1) == []
    assert audit(2) == []
    assert audit(None) == []


def test_ebpf_open_to_every_user_is_flagged_but_restricted_or_unknown_is_not():
    def audit(value):
        facts = Facts(platform="linux", unprivileged_bpf_disabled=value)
        return [(f.rule, f.severity) for f in evaluate(facts)]

    assert audit(0) == [("HH019", "medium")]
    assert audit(1) == []
    assert audit(2) == []
    assert audit(None) == []


def test_symlink_or_hardlink_protection_off_is_flagged_but_on_or_unknown_is_not():
    def audit(symlinks, hardlinks):
        facts = Facts(platform="linux", protected_symlinks=symlinks, protected_hardlinks=hardlinks)
        return [(f.rule, f.severity, f.message) for f in evaluate(facts)]

    [(rule, severity, title)] = audit(0, 1)
    assert (rule, severity) == ("HH020", "medium")
    assert "fs.protected_symlinks" in title and "hardlinks" not in title
    [(_, _, title)] = audit(0, 0)
    assert "fs.protected_symlinks, fs.protected_hardlinks = 0" in title
    assert [r for r, _, _ in audit(None, 0)] == ["HH020"]
    assert audit(1, 1) == []
    assert audit(None, None) == []


def test_passwordless_sudo_names_nopasswd_rules_and_defaults_not_authenticate():
    def audit(lines):
        facts = Facts(platform="linux", nopasswd_sudo=lines)
        return [(f.rule, f.severity, f.message, f.fix) for f in evaluate(facts)]

    [(rule, severity, title, fix)] = audit(["deploy ALL=(ALL) NOPASSWD: ALL"])
    assert (rule, severity) == ("HH007", "medium")
    assert title == "Passwordless sudo is configured (1 NOPASSWD rule(s))"
    assert "!authenticate" not in fix
    [(_, _, title, fix)] = audit(["Defaults:%sudo !authenticate"])
    assert title == "Passwordless sudo is configured (`Defaults !authenticate`)"
    assert "`!authenticate` from Defaults lines" in fix
    [(_, _, title, _)] = audit(["Defaults !authenticate", "ci ALL=(ALL) NOPASSWD: ALL"])
    assert title == "Passwordless sudo is configured (1 NOPASSWD rule(s), `Defaults !authenticate`)"
    assert audit([]) == []


def test_ptrace_open_to_every_process_is_flagged_but_restricted_or_unknown_is_not():
    def audit(value):
        facts = Facts(platform="linux", ptrace_scope=value)
        return [(f.rule, f.severity, f.message) for f in evaluate(facts)]

    [(rule, severity, title)] = audit(0)
    assert (rule, severity) == ("HH021", "low")
    assert "kernel.yama.ptrace_scope = 0" in title
    assert audit(1) == []
    assert audit(2) == []
    assert audit(3) == []
    assert audit(None) == []  # Yama not built in, or unreadable: no guess


def test_suid_core_dumps_readable_by_the_user_are_flagged_but_off_or_root_only_is_not():
    def audit(value):
        facts = Facts(platform="linux", suid_dumpable=value)
        return [(f.rule, f.severity, f.message) for f in evaluate(facts)]

    [(rule, severity, title)] = audit(1)
    assert (rule, severity) == ("HH022", "medium")
    assert "fs.suid_dumpable = 1" in title
    assert audit(0) == []
    assert audit(2) == []  # root-only dumps, systemd-coredump's default
    assert audit(None) == []


def test_password_logins_through_keyboard_interactive_pam_are_flagged():
    def audit(**kw):
        return [(f.rule, f.message) for f in evaluate(Facts(platform="linux", ssh=SshConfig(**kw)))]

    def pam(methods=None):
        return audit(
            kbd_interactive_authentication="yes", use_pam="yes", authentication_methods=methods
        )

    [(rule, message)] = pam()
    assert rule == "HH002" and "KbdInteractiveAuthentication yes" in message
    both = audit(password_authentication="yes", kbd_interactive_authentication="yes", use_pam="yes")
    assert [r for r, _ in both] == ["HH002"]
    assert audit(kbd_interactive_authentication="yes", use_pam="no") == []
    assert audit(kbd_interactive_authentication="no", use_pam="yes") == []
    assert audit(kbd_interactive_authentication="yes") == []  # UsePAM unknown: no guess
    assert pam("publickey,keyboard-interactive") == []  # a key first, then the PAM prompt (2FA)
    assert [r for r, _ in pam("publickey,keyboard-interactive keyboard-interactive")] == ["HH002"]
    assert [r for r, _ in pam("keyboard-interactive,publickey")] == ["HH002"]


def test_password_authentication_is_not_flagged_when_every_login_needs_a_key():
    def audit(methods=None):
        ssh = SshConfig(password_authentication="yes", authentication_methods=methods)
        return [f.rule for f in evaluate(Facts(platform="linux", ssh=ssh))]

    assert audit() == ["HH002"]
    assert audit("any") == ["HH002"]
    assert audit("publickey") == []  # sshd never asks for the password
    assert audit("publickey,password") == []  # a key first, then the password (2FA)
    assert audit("publickey password") == ["HH002"]  # the password alone is one way in
    assert audit("password,publickey") == ["HH002"]  # the password is checked before the key


def test_a_match_block_with_its_own_login_options_keeps_password_logins_flagged():
    def audit(match):
        text = f"PasswordAuthentication yes\nAuthenticationMethods publickey\n{match}"
        ssh = parsers.parse_sshd_config(text)
        return [(f.rule, f.message) for f in evaluate(Facts(platform="linux", ssh=ssh))]

    [(rule, message)] = audit("Match Group sftp\n  AuthenticationMethods password\n")
    assert rule == "HH002" and "Match block" in message
    assert [r for r, _ in audit("Match Address 10.0.0.0/8\n  AuthenticationMethods any\n")] == [
        "HH002"
    ]
    assert audit("Match User backup\n  X11Forwarding no\n") == []


def test_a_match_block_that_turns_password_logins_back_on_is_flagged_by_name():
    def audit(text):
        ssh = parsers.parse_sshd_config(text)
        return [(f.rule, f.message) for f in evaluate(Facts(platform="linux", ssh=ssh))]

    off = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\n"
    [(rule, message)] = audit(off + "Match Group sftp\n  PasswordAuthentication yes\n")
    assert rule == "HH002" and "Match Group sftp" in message
    [(rule, message)] = audit(off + "Match User ci\n  KbdInteractiveAuthentication yes\n")
    assert rule == "HH002" and "Match User ci" in message
    both = "Match Group sftp\n  PasswordAuthentication yes\nMatch User ci\n  UsePAM no\n"
    [(_, message)] = audit(off + both)
    assert "Match Group sftp" in message and "Match User ci" not in message
    key_first = "  PasswordAuthentication yes\n  AuthenticationMethods publickey,password\n"
    assert audit(off + "Match Group sftp\n" + key_first) == []
    assert audit(off + "Match Group sftp\n  PasswordAuthentication no\n") == []
    assert (
        audit("PasswordAuthentication no\nMatch User ci\n  KbdInteractiveAuthentication yes\n")
        == []
    )
    on = "PasswordAuthentication yes\nMatch Group sftp\n  PasswordAuthentication yes\n"
    assert [r for r, _ in audit(on)] == ["HH002"]


def test_a_match_block_that_lets_root_in_is_flagged_by_name():
    def audit(text):
        ssh = parsers.parse_sshd_config(text)
        return [(f.rule, f.message) for f in evaluate(Facts(platform="linux", ssh=ssh))]

    off = "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
    [(rule, message)] = audit(off + "Match Address 10.0.0.0/8\n  PermitRootLogin yes\n")
    assert rule == "HH001" and "Match Address 10.0.0.0/8" in message
    assert audit(off + "Match User backup\n  PermitRootLogin prohibit-password\n") == []
    # said once, as the global finding, when root may log in everywhere
    everywhere = "PermitRootLogin yes\n" + off.split("\n", 1)[1]
    assert [r for r, _ in audit(everywhere + "Match User ci\n  PermitRootLogin yes\n")] == ["HH001"]


def test_a_match_block_that_only_lets_root_in_changes_no_login_options():
    ssh = parsers.parse_sshd_config(
        "PasswordAuthentication yes\nAuthenticationMethods publickey\n"
        "Match User ci\n  PermitRootLogin yes\n"
    )
    assert ssh.match_sets_auth is False
    assert [f.rule for f in evaluate(Facts(platform="linux", ssh=ssh))] == ["HH001"]


def test_a_match_block_with_its_own_login_options_keeps_pam_logins_flagged():
    ssh = SshConfig(
        kbd_interactive_authentication="yes",
        use_pam="yes",
        authentication_methods="publickey,keyboard-interactive",
        match_sets_auth=True,
    )
    assert [f.rule for f in evaluate(Facts(platform="linux", ssh=ssh))] == ["HH002"]


def test_kernel_profiling_open_to_every_user_is_flagged_but_the_default_or_stricter_is_not():
    def audit(value):
        facts = Facts(platform="linux", perf_event_paranoid=value)
        return [(f.rule, f.severity, f.message) for f in evaluate(facts)]

    for value in (1, 0, -1):
        [(rule, severity, title)] = audit(value)
        assert (rule, severity) == ("HH023", "low")
        assert f"kernel.perf_event_paranoid = {value}" in title
    assert audit(2) == []  # the kernel's default
    assert audit(3) == []  # Debian's
    assert audit(4) == []  # Ubuntu's
    assert audit(None) == []
