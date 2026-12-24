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
