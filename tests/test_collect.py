from homelab_harden import collect, parsers
from homelab_harden.facts import Facts


def test_sshd_config_includes_are_read_in_place(tmp_path):
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    (d / "50-cloud-init.conf").write_text("PasswordAuthentication yes\n")
    (d / "60-local.conf").write_text("PasswordAuthentication no\nPermitRootLogin no\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {d}/*.conf\nPasswordAuthentication no\nX11Forwarding yes\n")

    cfg = parsers.parse_sshd_config(collect.read_sshd_config(str(main)))

    # sshd keeps the first value it sees: 50-cloud-init.conf wins over the main file's "no"
    assert cfg.password_authentication == "yes"
    assert cfg.permit_root_login == "no"
    assert cfg.x11_forwarding == "yes"


def test_an_include_that_matches_nothing_or_loops_is_harmless(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {tmp_path}/missing/*.conf\nInclude {main}\nPermitRootLogin yes\n")
    cfg = parsers.parse_sshd_config(collect.read_sshd_config(str(main)))
    assert cfg.permit_root_login == "yes"


def test_an_unreadable_config_is_none(tmp_path):
    assert collect.read_sshd_config(str(tmp_path / "nope")) is None


def test_match_blocks_sshd_t_leaves_out_are_read_from_the_file(tmp_path, monkeypatch):
    monkeypatch.setattr(collect.shutil, "which", lambda name: "/usr/sbin/sshd")
    monkeypatch.setattr(
        collect, "_run", lambda cmd: "passwordauthentication yes\nauthenticationmethods publickey\n"
    )

    def sets_auth(text=None):
        path = tmp_path / "sshd_config"
        path.unlink(missing_ok=True)
        if text is not None:
            path.write_text(text)
        facts = Facts(platform="linux")
        collect._collect_ssh(facts, str(path))
        assert facts.ssh.source == "sshd -T"
        return facts.ssh.match_sets_auth, [b.criteria for b in facts.ssh.match_blocks]

    assert sets_auth("AuthenticationMethods publickey\n") == (False, [])
    match = "Match Group sftp\n    AuthenticationMethods password\n"
    assert sets_auth(match) == (True, ["Group sftp"])
    assert sets_auth() == (True, [])  # no file to rule a Match block out


def test_sudoers_d_files_sudo_skips_are_not_read(tmp_path):
    main = tmp_path / "sudoers"
    main.write_text("root ALL=(ALL:ALL) ALL\n")
    d = tmp_path / "sudoers.d"
    d.mkdir()
    (d / "90-deploy").write_text("deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl\n")
    # sudo skips names that contain a "." or end in "~": renamed-to-disable, editor and
    # package-manager leftovers
    (d / "91-ci.disabled").write_text("ci ALL=(ALL) NOPASSWD: ALL\n")
    (d / "92-backup.dpkg-old").write_text("backup ALL=(ALL) NOPASSWD: ALL\n")
    (d / "90-deploy~").write_text("deploy ALL=(ALL) NOPASSWD: ALL\n")

    facts = Facts(platform="linux", is_root=True)
    collect._collect_sudoers(facts, str(main), str(d))

    assert facts.nopasswd_sudo == ["deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl"]


def _firewall(monkeypatch, ran):
    """What _collect_firewall makes of the tools in `ran`: {name: (exit code, stdout)}."""

    def run(cmd, **k):
        code, out = ran[cmd[0]]
        return collect.subprocess.CompletedProcess(cmd, code, stdout=out, stderr="must be root")

    monkeypatch.setattr(collect.shutil, "which", lambda name: name if name in ran else None)
    monkeypatch.setattr(collect.subprocess, "run", run)
    facts = Facts(platform="linux")
    collect._collect_firewall(facts)
    return facts


def test_firewall_rules_that_could_not_be_read_are_not_a_missing_firewall(monkeypatch):
    # Without root, `nft list ruleset` and `iptables -S` exit non-zero and print nothing
    for ran in ({"nft": (1, "")}, {"iptables": (4, "")}, {"nft": (1, ""), "iptables": (4, "")}):
        facts = _firewall(monkeypatch, ran)
        assert facts.firewall_active is None
        assert facts.notes == [
            f"could not read the firewall rules ({', '.join(ran)}); run as root to check them"
        ]


def test_an_empty_ruleset_that_was_read_is_no_firewall(monkeypatch):
    facts = _firewall(monkeypatch, {"nft": (0, "")})
    assert (facts.firewall_tool, facts.firewall_active, facts.notes) == ("nftables", False, [])


def test_iptables_is_read_when_nft_cannot_be(monkeypatch):
    facts = _firewall(monkeypatch, {"nft": (1, ""), "iptables": (0, "-P INPUT DROP\n")})
    assert (facts.firewall_tool, facts.firewall_active, facts.notes) == ("iptables", True, [])


def test_ufw_without_root_says_it_was_not_read(monkeypatch):
    facts = _firewall(monkeypatch, {"ufw": (1, "")})
    assert facts.firewall_active is None
    assert facts.notes == ["could not read the firewall rules (ufw); run as root to check them"]


def test_an_inactive_ufw_does_not_hide_the_firewall_that_filters(monkeypatch):
    # Ubuntu ships ufw installed and off; the host may filter with its own rules instead
    ufw_off, not_running = (0, "Status: inactive\n"), (252, "")
    nft_drop = (
        "table inet filter {\n\tchain input {\n"
        "\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
    )
    for ran, tool in (
        ({"ufw": ufw_off, "nft": (0, nft_drop)}, "nftables"),
        ({"ufw": ufw_off, "iptables": (0, "-P INPUT DROP\n")}, "iptables"),
        ({"ufw": ufw_off, "firewall-cmd": (0, "running\n")}, "firewalld"),
        ({"firewall-cmd": not_running, "nft": (0, nft_drop)}, "nftables"),
        ({"nft": (0, ""), "iptables": (0, "-P INPUT DROP\n")}, "iptables"),
    ):
        facts = _firewall(monkeypatch, ran)
        assert (facts.firewall_tool, facts.firewall_active, facts.notes) == (tool, True, [])


def test_nothing_filtering_is_reported_for_the_first_tool(monkeypatch):
    # `ufw disable` leaves its chains behind, empty, until the next boot
    leftover = "-P INPUT ACCEPT\n-N ufw-before-input\n-A INPUT -j ufw-before-input\n"
    facts = _firewall(
        monkeypatch,
        {"ufw": (0, "Status: inactive\n"), "nft": (0, ""), "iptables": (0, leftover)},
    )
    assert (facts.firewall_tool, facts.firewall_active, facts.notes) == ("ufw", False, [])


def test_a_stopped_firewalld_beside_rules_that_need_root_is_a_note(monkeypatch):
    facts = _firewall(monkeypatch, {"firewall-cmd": (252, ""), "nft": (1, "")})
    assert facts.firewall_active is None
    assert facts.notes == ["could not read the firewall rules (nft); run as root to check them"]
