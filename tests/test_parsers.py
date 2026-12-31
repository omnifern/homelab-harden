from homelab_harden import parsers


def test_parse_sshd_config_reads_effective_output():
    text = "permitrootlogin yes\npasswordauthentication no\npermitemptypasswords no\n"
    ssh = parsers.parse_sshd_config(text, "sshd -T")
    assert ssh.permit_root_login == "yes"
    assert ssh.password_authentication == "no"
    assert ssh.permit_empty_passwords == "no"
    assert ssh.source == "sshd -T"


def test_parse_sshd_config_first_occurrence_wins_and_ignores_comments():
    text = "# comment\nPermitRootLogin no\nPermitRootLogin yes\n"
    ssh = parsers.parse_sshd_config(text)
    assert ssh.permit_root_login == "no"


def test_parse_sshd_config_reads_keyword_equals_value():
    # sshd takes "Keyword=value" and "Keyword = value" too (sshd -T on OpenSSH 9.9 reads both)
    text = (
        "PermitRootLogin=yes\nPasswordAuthentication = no\nMaxAuthTries =10\n"
        "Match User=backup\nX11Forwarding yes\n"
    )
    ssh = parsers.parse_sshd_config(text)
    assert ssh.permit_root_login == "yes"
    assert ssh.password_authentication == "no"
    assert ssh.max_auth_tries == "10"
    assert ssh.x11_forwarding is None


def test_parse_ufw_status():
    assert parsers.parse_ufw_status("Status: active\n") is True
    assert parsers.parse_ufw_status("Status: inactive\n") is False
    assert parsers.parse_ufw_status("something else") is None


def test_parse_apt_periodic():
    assert parsers.parse_apt_periodic('APT::Periodic::Unattended-Upgrade "1";') is True
    assert parsers.parse_apt_periodic('APT::Periodic::Unattended-Upgrade "0";') is False
    assert parsers.parse_apt_periodic('// APT::Periodic::Unattended-Upgrade "1";') is False


def test_parse_apt_periodic_reads_the_interval_not_just_daily():
    assert parsers.parse_apt_periodic('APT::Periodic::Unattended-Upgrade "7";') is True
    assert parsers.parse_apt_periodic('APT::Periodic::Unattended-Upgrade "always";') is True
    assert parsers.parse_apt_periodic('APT::Periodic::Unattended-Upgrade "10";') is True
    nested = 'APT {\n  Periodic {\n    Unattended-Upgrade "1";\n  };\n};'
    assert parsers.parse_apt_periodic(nested) is True


def test_parse_apt_periodic_last_value_wins_and_ignores_other_keys():
    off_later = 'APT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::Unattended-Upgrade "0";\n'
    assert parsers.parse_apt_periodic(off_later) is False
    other_key = 'Unattended-Upgrade::Remove-Unused-Dependencies "1";\n'
    assert parsers.parse_apt_periodic(other_key) is False


def test_parse_apt_periodic_skips_comments_wherever_they_start():
    # apt.conf(5): "//" comments run to the end of the line, "/* */" ones across lines
    after = 'APT::Periodic::Update-Package-Lists "1"; // APT::Periodic::Unattended-Upgrade "1";'
    assert parsers.parse_apt_periodic(after) is False
    block = '/*\nAPT::Periodic::Unattended-Upgrade "1";\n*/\nAPT::Periodic::Unattended-Upgrade "0";'
    assert parsers.parse_apt_periodic(block) is False
    inline = 'APT::Periodic::Unattended-Upgrade /* daily */ "1"; // was "0"'
    assert parsers.parse_apt_periodic(inline) is True
    quoted = 'Acquire::http::Proxy "http://cache:3142"; APT::Periodic::Unattended-Upgrade "1";'
    assert parsers.parse_apt_periodic(quoted) is True


def test_parse_sudoers_finds_nopasswd_only():
    text = "# header\nroot ALL=(ALL:ALL) ALL\ndeploy ALL=(ALL) NOPASSWD: ALL\n"
    rules = parsers.parse_sudoers(text)
    assert rules == ["deploy ALL=(ALL) NOPASSWD: ALL"]


def test_parse_sudoers_reads_a_rule_for_a_user_id_not_as_a_comment():
    # sudoers(5): "#" followed by digits in a user name is a user ID, not a comment
    text = (
        "#1000 ALL=(ALL) NOPASSWD: ALL\n"
        "#33,backup ALL=(root) NOPASSWD: /usr/bin/rsync\n"
        "# 1000 ALL=(ALL) NOPASSWD: ALL\n"
        "#includedir /etc/sudoers.d\n"
        "#deploy ALL=(ALL) NOPASSWD: ALL\n"
    )
    assert parsers.parse_sudoers(text) == [
        "#1000 ALL=(ALL) NOPASSWD: ALL",
        "#33,backup ALL=(root) NOPASSWD: /usr/bin/rsync",
    ]


def test_parse_sudoers_finds_defaults_that_turn_off_authentication():
    text = (
        "Defaults env_reset, !authenticate\n"
        "Defaults:%sudo !authenticate\n"
        "Defaults!/usr/bin/apt ! authenticate\n"
        "Defaults authenticate\n"
        "Defaults !authenticate_once\n"
        "# Defaults !authenticate\n"
    )
    assert parsers.parse_sudoers(text) == [
        "Defaults env_reset, !authenticate",
        "Defaults:%sudo !authenticate",
        "Defaults!/usr/bin/apt ! authenticate",
    ]


def test_parse_shadow_empty_flags_only_empty_field():
    text = "root:x:...\nbob::...\nalice:!:...\ncarol:*:...\n"
    assert parsers.parse_shadow_empty(text) == ["bob"]


def test_parse_ss_listeners_handles_ipv4_ipv6_and_process():
    text = (
        'tcp   LISTEN 0 128 0.0.0.0:22   0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
        'tcp   LISTEN 0 244 [::]:5432    [::]:*   users:(("postgres",pid=2,fd=7))\n'
        "tcp   LISTEN 0 128 127.0.0.1:6379 0.0.0.0:*\n"
    )
    listeners = parsers.parse_ss_listeners(text)
    assert (listeners[0].address, listeners[0].port, listeners[0].process) == (
        "0.0.0.0",
        22,
        "sshd",
    )
    assert (listeners[1].address, listeners[1].port, listeners[1].process) == (
        "::",
        5432,
        "postgres",
    )
    assert (listeners[2].address, listeners[2].port, listeners[2].process) == (
        "127.0.0.1",
        6379,
        None,
    )


def test_parse_sshd_config_reads_max_auth_tries():
    assert parsers.parse_sshd_config("maxauthtries 10\n", "sshd -T").max_auth_tries == "10"
    assert parsers.parse_sshd_config("MaxAuthTries 3\n").max_auth_tries == "3"


def test_parse_sshd_config_reads_x11_forwarding():
    assert parsers.parse_sshd_config("x11forwarding yes\n", "sshd -T").x11_forwarding == "yes"


def test_parse_sshd_config_reads_permit_user_environment():
    cfg = parsers.parse_sshd_config("permituserenvironment LANG,LC_*\n", "sshd -T")
    assert cfg.permit_user_environment == "LANG,LC_*"


def test_parse_sshd_config_reads_gateway_ports():
    cfg = parsers.parse_sshd_config("gatewayports clientspecified\n", "sshd -T")
    assert cfg.gateway_ports == "clientspecified"


def test_parse_sshd_config_reads_permit_tunnel():
    cfg = parsers.parse_sshd_config("permittunnel point-to-point\n", "sshd -T")
    assert cfg.permit_tunnel == "point-to-point"


def test_parse_sshd_config_ignores_settings_inside_match_blocks():
    text = (
        "PermitRootLogin no\n"
        "Match User backup\n"
        "    PasswordAuthentication yes\n"
        "    PermitRootLogin yes\n"
    )
    ssh = parsers.parse_sshd_config(text)
    assert ssh.permit_root_login == "no"
    assert ssh.password_authentication is None
    assert ssh.match_sets_auth is True


def test_parse_sshd_config_notes_only_match_blocks_that_change_login_options():
    def sets_auth(text):
        return parsers.parse_sshd_config(text).match_sets_auth

    assert sets_auth("AuthenticationMethods publickey\n") is False
    assert sets_auth("Match User backup\n    X11Forwarding no\n") is False
    assert sets_auth("Match Group sftp\n    AuthenticationMethods password\n") is True
    assert sets_auth("Match all\n    UsePAM yes\n") is True
    assert sets_auth("Match User ci\n    ChallengeResponseAuthentication=yes\n") is True


def test_parse_sshd_config_reads_the_login_options_of_each_match_block():
    text = (
        "PasswordAuthentication no\n"
        "Match User backup\n    X11Forwarding no\n"
        "Match Group sftp\n    PasswordAuthentication yes\n    PasswordAuthentication no\n"
        "Match User ci\n    ChallengeResponseAuthentication yes\n"
    )
    ssh = parsers.parse_sshd_config(text)
    assert ssh.password_authentication == "no"
    assert [(b.criteria, b.password_authentication) for b in ssh.match_blocks] == [
        ("Group sftp", "yes"),
        ("User ci", None),
    ]
    assert ssh.match_blocks[1].kbd_interactive_authentication == "yes"


def test_parse_sshd_config_reads_algorithm_lists():
    cfg = parsers.parse_sshd_config(
        "ciphers aes128-ctr,aes256-cbc\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256\n"
    )
    assert (cfg.ciphers, cfg.macs, cfg.kex_algorithms) == (
        "aes128-ctr,aes256-cbc",
        "hmac-sha2-256",
        "curve25519-sha256",
    )


def test_parse_sshd_config_reads_the_old_pubkey_name_too():
    cfg = parsers.parse_sshd_config(
        "pubkeyacceptedkeytypes +ssh-rsa\nhostkeyalgorithms ssh-ed25519\n"
    )
    assert (cfg.pubkey_algorithms, cfg.host_key_algorithms) == ("+ssh-rsa", "ssh-ed25519")


def test_parse_ss_listeners_reads_a_device_bound_socket():
    text = "udp   UNCONN 0 0 0.0.0.0%eth0:6379 0.0.0.0:*\ntcp   LISTEN 0 128 [::]%lo:5432 [::]:*\n"
    first, second = parsers.parse_ss_listeners(text)
    assert (first.address, first.port, first.interface) == ("0.0.0.0", 6379, "eth0")
    assert (second.address, second.port, second.interface) == ("::", 5432, "lo")


def test_parse_sysctl_int():
    assert parsers.parse_sysctl_int("2\n") == 2
    assert parsers.parse_sysctl_int("") is None
    assert parsers.parse_sysctl_int("garbage") is None


def test_parse_sshd_config_reads_keyboard_interactive_pam_and_methods():
    cfg = parsers.parse_sshd_config(
        "kbdinteractiveauthentication yes\nusepam yes\nauthenticationmethods any\n", "sshd -T"
    )
    assert (cfg.kbd_interactive_authentication, cfg.use_pam, cfg.authentication_methods) == (
        "yes",
        "yes",
        "any",
    )
    old = parsers.parse_sshd_config("ChallengeResponseAuthentication yes\n")
    assert old.kbd_interactive_authentication == "yes"


# What `nft list ruleset` shows on a Docker host with no firewall of its own (iptables-nft):
# a drop policy on forward, drops for the bridge, a raw-table drop, and an input chain that accepts.
NFT_DOCKER_ONLY = """\
table ip filter {
	chain DOCKER {
		iifname != "docker0" oifname "docker0" counter packets 0 bytes 0 drop
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER-USER
		counter packets 0 bytes 0 jump DOCKER-FORWARD
	}
	chain INPUT {
		type filter hook input priority filter; policy accept;
	}
	chain DOCKER-USER {
	}
	chain DOCKER-FORWARD {
		counter packets 0 bytes 0 jump DOCKER
	}
}
table ip raw {
	chain PREROUTING {
		type filter hook prerouting priority raw; policy accept;
		ip daddr 172.17.0.2 iifname != "docker0" counter packets 0 bytes 0 drop
	}
}
"""


def test_parse_nft_filters_input_ignores_dockers_forward_drops():
    assert parsers.parse_nft_filters_input(NFT_DOCKER_ONLY) is False
    assert parsers.parse_nft_filters_input("") is False


def test_parse_nft_filters_input_reads_the_input_hook_and_what_it_jumps_to():
    policy_drop = """\
table inet filter {
	set blocked {
		type ipv4_addr
		elements = { 10.0.0.9 }
	}
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		tcp dport 22 accept
	}
}
"""
    via_jump = """\
table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname vmap { "lo" : accept, "eth0" : jump wan }
	}
	chain wan {
		tcp dport 22 accept
		reject with icmpx type port-unreachable
	}
}
"""
    assert parsers.parse_nft_filters_input(policy_drop) is True
    assert parsers.parse_nft_filters_input(via_jump) is True
    assert parsers.parse_nft_filters_input(NFT_DOCKER_ONLY + policy_drop) is True


def test_parse_iptables_filters_input_follows_input_not_forward():
    docker_only = """\
-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N DOCKER-USER
-A INPUT -i lo -j ACCEPT
-A FORWARD -j DOCKER-USER
-A DOCKER ! -i docker0 -o docker0 -j DROP
"""
    assert parsers.parse_iptables_filters_input(docker_only) is False
    assert parsers.parse_iptables_filters_input("-P INPUT DROP\n") is True
    via_chain = (
        docker_only + "-N wan\n-A INPUT -i eth0 -j wan\n-A wan -p tcp --dport 23 -j REJECT\n"
    )
    assert parsers.parse_iptables_filters_input(via_chain) is True


def test_fail2bans_own_bans_are_not_a_firewall():
    iptables = """\
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-N f2b-sshd
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A f2b-sshd -s 192.0.2.7/32 -j REJECT --reject-with icmp-port-unreachable
-A f2b-sshd -j RETURN
"""
    nft = """\
table inet f2b-table {
	set addr-set-sshd {
		type ipv4_addr
		elements = { 192.0.2.7 }
	}
	chain f2b-chain {
		type filter hook input priority filter - 1; policy accept;
		tcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable
	}
}
"""
    iptables_nft = """\
table ip filter {
	chain f2b-sshd {
		ip saddr 192.0.2.7 counter packets 3 bytes 180 reject
		counter packets 9 bytes 540 return
	}
	chain INPUT {
		type filter hook input priority filter; policy accept;
		ip protocol tcp tcp dport 22 counter packets 12 bytes 720 jump f2b-sshd
	}
}
"""
    assert parsers.parse_iptables_filters_input(iptables) is False
    assert parsers.parse_nft_filters_input(nft) is False
    assert parsers.parse_nft_filters_input(iptables_nft) is False
    # a firewall beside fail2ban still counts
    assert parsers.parse_iptables_filters_input(iptables + "-A INPUT -j DROP\n") is True
    assert parsers.parse_nft_filters_input(nft + iptables_nft.replace("accept;", "drop;")) is True


def test_parse_sudoers_reads_a_comment_after_a_rule_as_a_comment():
    # sudoers(5): "#" starts a comment mid-line too; a rule that only mentions NOPASSWD in its
    # comment asks for a password
    text = (
        "deploy ALL=(ALL) ALL  # was NOPASSWD: ALL until the audit\n"
        "Defaults env_reset # !authenticate is off on purpose\n"
        "backup ALL=(root) NOPASSWD: /usr/bin/rsync # nightly job\n"
        "#1000 ALL=(#0) NOPASSWD: /usr/bin/apt\n"
        'Defaults:deploy lecture_file="/etc/#lecture", !authenticate\n'
    )
    assert parsers.parse_sudoers(text) == [
        "backup ALL=(root) NOPASSWD: /usr/bin/rsync",
        "#1000 ALL=(#0) NOPASSWD: /usr/bin/apt",
        'Defaults:deploy lecture_file="/etc/#lecture", !authenticate',
    ]


def test_parse_sudoers_reads_a_rule_continued_on_the_next_line_as_one():
    # sudoers(5): a backslash at the end of a line continues it; "!authenticate" alone on the
    # second line of a Defaults was missed, and a NOPASSWD there came out as half a rule
    text = (
        "Defaults env_reset, \\\n"
        "         !authenticate\n"
        "deploy ALL=(ALL) \\\r\n"
        "    NOPASSWD: /usr/bin/systemctl restart app\n"
        "Defaults secure_path=/usr/sbin:/usr/bin, \\\n"
        "    env_keep += HOME\n"
    )
    assert parsers.parse_sudoers(text) == [
        "Defaults env_reset, !authenticate",
        "deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart app",
    ]
