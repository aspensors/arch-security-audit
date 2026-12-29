import contextlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from arch_security_audit import checks
from arch_security_audit.cli import main, terminal_safe

BASE_SSH_OK = (
    "permitrootlogin prohibit-password\n"
    "passwordauthentication no\n"
    "kbdinteractiveauthentication no\n"
    "pubkeyauthentication yes\n"
    "permitemptypasswords no\n"
)


def _proc_ipv4(ip_text: str, port: int) -> str:
    import ipaddress
    raw = struct.unpack("=I", ipaddress.IPv4Address(ip_text).packed)[0]
    return f"{raw:08X}:{port:04X}"


def _proc_ipv6(ip_text: str, port: int) -> str:
    import ipaddress
    packed = ipaddress.IPv6Address(ip_text).packed
    words = "".join(f"{struct.unpack('=I', packed[i:i + 4])[0]:08X}" for i in (0, 4, 8, 12))
    return f"{words}:{port:04X}"


def _write_proc_tables(root: Path, tcp=(), tcp6=(), udp=(), udp6=()):
    proc_net = root / "proc/net"
    proc_net.mkdir(parents=True, exist_ok=True)
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    for name, rows in (("tcp", tcp), ("tcp6", tcp6), ("udp", udp), ("udp6", udp6)):
        if rows is None:
            continue
        body = "".join(f"   {idx}: {local} {rem} {state} 00000000:00000000 00:00000000 00000000 0 0 100\n"
                       for idx, (local, rem, state) in enumerate(rows))
        (proc_net / name).write_text(header + body, encoding="ascii")


class CheckTests(unittest.TestCase):
    def test_firewall_drop_policy_is_not_a_pass(self):
        data = {"nftables": [{"chain": {"family": "inet", "table": "filter", "name": "input",
                                       "hook": "input", "policy": "drop"}}]}
        result = checks.firewall(lambda _: checks.Command(0, json.dumps(data)))
        self.assertEqual(result.status, "INFO")
        self.assertIn("policy=drop", result.evidence[0])
        self.assertTrue(any(line.startswith("IPv4 input coverage: 1") for line in result.evidence))
        self.assertTrue(any(line.startswith("IPv6 input coverage: 1") for line in result.evidence))

    def test_firewall_warns_on_missing_ipv6_coverage(self):
        data = {"nftables": [{"chain": {"family": "ip", "table": "filter", "name": "input",
                                       "hook": "input", "policy": "drop"}}]}
        result = checks.firewall(lambda _: checks.Command(0, json.dumps(data)))
        self.assertEqual(result.status, "WARN")
        self.assertTrue(any("IPv4 input coverage: 1" in line for line in result.evidence))
        self.assertTrue(any("IPv6 input coverage: none" in line for line in result.evidence))

    def test_firewall_warns_on_accept_or_unspecified_policy(self):
        for policy in ("accept", None):
            chain = {"family": "inet", "table": "filter", "name": "input", "hook": "input"}
            if policy is not None:
                chain["policy"] = policy
            with self.subTest(policy=policy):
                result = checks.firewall(lambda _: checks.Command(0, json.dumps({"nftables": [{"chain": chain}]})))
                self.assertEqual(result.status, "WARN")
                self.assertIn("not parsed", result.explanation)

    def test_firewall_forward_only_does_not_count_as_input(self):
        data = {"nftables": [{"chain": {"family": "inet", "hook": "forward"}}]}
        self.assertEqual(checks.firewall(lambda _: checks.Command(0, json.dumps(data))).status, "WARN")

    def test_firewall_permission_failure_is_unknown(self):
        result = checks.firewall(lambda _: checks.Command(1, error="Operation not permitted"))
        self.assertEqual(result.status, "UNKNOWN")

    def test_firewall_bad_json_is_unknown(self):
        for output in (
            "not json",
            '{"nftables": null}',
            '{"nftables":[{"chain":5}]}',
            '{"nftables":[{"chain":{"family":"inet","hook":"input","policy":"invalid"}}]}',
        ):
            with self.subTest(output=output):
                self.assertEqual(checks.firewall(lambda _: checks.Command(0, output)).status, "UNKNOWN")

    def test_ssh_effective_output_and_mfa_caveat(self):
        output = BASE_SSH_OK.replace("kbdinteractiveauthentication no", "kbdinteractiveauthentication yes")
        result = checks.ssh(lambda _: checks.Command(0, output))
        self.assertEqual(result.status, "WARN")
        self.assertIn("MFA", result.explanation)
        self.assertIn("Match", result.explanation)

    def test_ssh_permitemptypasswords_warns_and_is_required(self):
        risky = BASE_SSH_OK.replace("permitemptypasswords no", "permitemptypasswords yes")
        result = checks.ssh(lambda _: checks.Command(0, risky))
        self.assertEqual(result.status, "WARN")
        self.assertIn("permitemptypasswords=yes", result.evidence)
        missing = "\n".join(line for line in BASE_SSH_OK.splitlines() if "permitemptypasswords" not in line)
        self.assertEqual(checks.ssh(lambda _: checks.Command(0, missing)).status, "UNKNOWN")

    def test_ssh_restrictive_settings_are_not_full_pass(self):
        self.assertEqual(checks.ssh(lambda _: checks.Command(0, BASE_SSH_OK)).status, "INFO")

    def test_ssh_missing_output_is_unknown(self):
        self.assertEqual(checks.ssh(lambda _: checks.Command(0, "")).status, "UNKNOWN")

    def test_ssh_context_validates_and_passes_c_flag(self):
        seen = []

        def fake_runner(argv):
            seen.append(argv)
            return checks.Command(0, BASE_SSH_OK)

        result = checks.ssh(fake_runner, context="user=alice,host=host.example,addr=192.0.2.10")
        self.assertEqual(result.status, "INFO")
        self.assertEqual(seen, [["sshd", "-T", "-C", "user=alice,host=host.example,addr=192.0.2.10"]])
        self.assertEqual(result.evidence[0], "context=user=alice,host=host.example,addr=192.0.2.10")
        self.assertIn("Match", result.title)

        ipv6_res = checks.ssh(fake_runner, context="addr=2001:0db8::0001")
        self.assertEqual(ipv6_res.status, "INFO")
        self.assertEqual(seen[-1], ["sshd", "-T", "-C", "addr=2001:db8::1"])

    def test_ssh_context_rejects_invalid_inputs(self):
        for bad in (
            "",
            "-oProxyCommand=id",
            "user=-alice",
            "user=alice,foo=bar",
            "user=alice,user=bob",
            "user=alice,",
            "user=alice host=a",
            "user=alice\n",
            "addr=not-an-ip",
            "addr=::1%eth0",
            "host=-bad.example",
            "host=bad..example",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    checks.validate_ssh_context(bad)
                self.assertEqual(checks.ssh(lambda _: self.fail("runner called"), context=bad).status, "UNKNOWN")

    def test_updates_default_never_runs_command(self):
        def forbidden(*args, **kwargs):
            self.fail("Offline mode invoked a command")
        self.assertEqual(checks.updates(runner=forbidden).status, "SKIP")

    @patch("arch_security_audit.checks.os.geteuid", return_value=1000)
    def test_checkupdates_exit_codes(self, _):
        for code, output, expected in ((2, "", "PASS"), (0, "linux 1 -> 2\n", "INFO"),
                                       (1, "", "UNKNOWN"), (0, "", "UNKNOWN"),
                                       (2, "linux 1 -> 2", "UNKNOWN")):
            with self.subTest(code=code, output=output):
                result = checks.updates(True, lambda *a, **k: checks.Command(code, output))
                self.assertEqual(result.status, expected)

    @patch("arch_security_audit.checks.os.geteuid", return_value=1000)
    def test_updates_truncates_output_and_keeps_total_count(self, _):
        lines = [f"pkg-{idx} 1.0 -> 2.0" for idx in range(65)]
        seen_kwargs = {}

        def fake_runner(argv, **kwargs):
            seen_kwargs.update(kwargs)
            return checks.Command(0, "\n".join(lines) + "\n")

        result = checks.updates(True, fake_runner)
        self.assertEqual(result.status, "INFO")
        self.assertEqual(result.title, "65 repository package updates available")
        self.assertEqual(len(result.evidence), checks.MAX_UPDATE_LINES + 1)
        self.assertIn("15 more updates", result.evidence[-1])
        self.assertEqual(seen_kwargs.get("extra_env_keys"), ("TMPDIR", "CHECKUPDATES_DB", "HOME"))

    @patch("arch_security_audit.checks.os.geteuid", return_value=0)
    def test_online_as_root_is_skipped(self, _):
        self.assertEqual(checks.updates(True).status, "SKIP")

    def test_privilege_inventory_detects_extra_uid_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\nother:x:0:0::/:/bin/sh\n")
            (root / "etc/group").write_text("wheel:x:998:alice\n")
            result = checks.privileges(root)
            self.assertEqual(result.status, "WARN")
            self.assertTrue(any("Additional UID 0" in line for line in result.evidence))

    def test_privileges_flags_world_writable_and_world_readable_sudoers(self):
        for mode in (0o666, 0o444):
            with self.subTest(mode=oct(mode)), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "etc").mkdir()
                (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
                (root / "etc/group").write_text("")
                sudoers = root / "etc/sudoers"
                sudoers.touch()
                sudoers.chmod(mode)
                self.assertEqual(checks.privileges(root).status, "WARN")

    def test_privileges_does_not_follow_sudoers_d_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n")
            (root / "etc/group").write_text("")
            outside = root / "outside"
            outside.mkdir()
            (outside / "dropin").write_text("fixture")
            (root / "etc/sudoers.d").symlink_to(outside)
            result = checks.privileges(root)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertTrue(any("Symlink not evaluated" in line for line in result.evidence))
            self.assertFalse(any("dropin" in line for line in result.evidence))

    def test_privileges_handles_sudoers_d_permission_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n")
            (root / "etc/group").write_text("wheel:x:998:alice\n")
            sudo_dir = root / "etc/sudoers.d"
            sudo_dir.mkdir()
            original_iterdir = Path.iterdir

            def fake_iterdir(path_self):
                if path_self == sudo_dir:
                    raise PermissionError(13, "Permission denied", str(path_self))
                return original_iterdir(path_self)

            with patch.object(Path, "iterdir", fake_iterdir):
                result = checks.privileges(root)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertIn("Local UID 0 account: root", result.evidence)
            self.assertIn("wheel supplementary members: alice", result.evidence)
            self.assertTrue(any("Permission denied listing" in line for line in result.evidence))

    def test_privileges_incomplete_inventory_takes_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/passwd").write_text("other:x:0:0::/:/bin/sh\n")
            result = checks.privileges(root)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertTrue(any("Additional UID 0" in line for line in result.evidence))

    def test_suid_inventory_does_not_follow_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/local/bin").mkdir(parents=True)
            program = root / "usr/bin/example"
            program.write_text("fixture, never executed")
            program.chmod(0o4755)
            (root / "usr/bin/link").symlink_to(program)
            result = checks.suid(root)
            self.assertEqual(result.status, "INFO")
            self.assertEqual(len(result.evidence), 1)
            self.assertIn("/usr/bin/example", result.evidence[0])
            self.assertEqual(checks.suid(root, limit=0).status, "UNKNOWN")

    def test_suid_missing_usr_local_bin_is_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/bin").mkdir(parents=True)
            result = checks.suid(root)
            self.assertEqual(result.status, "INFO")
            self.assertTrue(any("/usr/local/bin" in line for line in result.evidence))

    def test_suid_missing_paths_are_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(checks.suid(Path(tmp)).status, "UNKNOWN")

    def test_sockets_filters_loopback_and_reports_wildcards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_proc_tables(
                root,
                tcp=[
                    (_proc_ipv4("127.0.0.1", 53), _proc_ipv4("0.0.0.0", 0), "0A"),
                    (_proc_ipv4("0.0.0.0", 22), _proc_ipv4("0.0.0.0", 0), "0A"),
                    (_proc_ipv4("192.0.2.10", 8080), _proc_ipv4("0.0.0.0", 0), "0A"),
                    (_proc_ipv4("192.0.2.10", 443), _proc_ipv4("198.51.100.1", 54321), "01"),
                ],
                tcp6=[
                    (_proc_ipv6("::1", 631), _proc_ipv6("::", 0), "0A"),
                    (_proc_ipv6("::ffff:127.0.0.1", 8000), _proc_ipv6("::", 0), "0A"),
                    (_proc_ipv6("::", 22), _proc_ipv6("::", 0), "0A"),
                    (_proc_ipv6("2001:db8::1", 8443), _proc_ipv6("::", 0), "0A"),
                ],
                udp=[
                    (_proc_ipv4("0.0.0.0", 5353), _proc_ipv4("0.0.0.0", 0), "07"),
                    (_proc_ipv4("127.0.0.53", 53), _proc_ipv4("0.0.0.0", 0), "07"),
                    (_proc_ipv4("192.0.2.10", 55555), _proc_ipv4("198.51.100.1", 53), "07"),
                    (_proc_ipv4("192.0.2.10", 55556), _proc_ipv4("0.0.0.0", 0), "01"),
                ],
                udp6=None,
            )
            result = checks.sockets(root)
            self.assertEqual(result.status, "INFO")
            self.assertIn("tcp 0.0.0.0:22 (wildcard)", result.evidence)
            self.assertIn("tcp 192.0.2.10:8080", result.evidence)
            self.assertIn("tcp6 [::]:22 (wildcard)", result.evidence)
            self.assertIn("tcp6 [2001:db8::1]:8443", result.evidence)
            self.assertIn("udp 0.0.0.0:5353 (wildcard)", result.evidence)
            self.assertFalse(any("127.0.0." in line or "[::1]" in line or ":8000" in line for line in result.evidence))
            self.assertFalse(any(":443" in line or ":55555" in line or ":55556" in line for line in result.evidence))
            self.assertTrue(any("Optional proc file absent: /proc/net/udp6" in line for line in result.evidence))
            if sys.byteorder == "little":
                self.assertEqual(_proc_ipv4("127.0.0.1", 53), "0100007F:0035")
                self.assertEqual(_proc_ipv6("::ffff:127.0.0.1", 8000), "0000000000000000FFFF00000100007F:1F40")

    def test_sockets_missing_required_or_malformed_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(checks.sockets(Path(tmp)).status, "UNKNOWN")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_proc_tables(root, tcp=[("BADHEX", _proc_ipv4("0.0.0.0", 0), "0A")])
            result = checks.sockets(root)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertTrue(any("Malformed entry in /proc/net/tcp" in line for line in result.evidence))

    def test_runner_missing_tool_and_timeout(self):
        with patch("arch_security_audit.checks.shutil.which", return_value=None):
            self.assertIsNone(checks.run(["nft"]).code)
        with patch("arch_security_audit.checks.shutil.which", return_value="/usr/bin/nft"), \
             patch("arch_security_audit.checks.subprocess.run", side_effect=checks.subprocess.TimeoutExpired("nft", 30)):
            self.assertIn("timed out", checks.run(["nft"]).error)

    def test_runner_uses_minimal_allowlisted_env_and_no_shell(self):
        fake_env = {
            "PATH": "/tmp/evil",
            "LC_ALL": "ru_RU.UTF-8",
            "LD_PRELOAD": "/tmp/evil.so",
            "LD_LIBRARY_PATH": "/tmp/evil-lib",
            "PYTHONPATH": "/tmp/evil-py",
            "TMPDIR": "/tmp/custom-tmp",
            "CHECKUPDATES_DB": "/tmp/custom-db",
            "HOME": "/home/alice",
        }
        with patch.dict(os.environ, fake_env, clear=True), \
             patch("arch_security_audit.checks.shutil.which", return_value="/usr/bin/nft") as which, \
             patch("arch_security_audit.checks.subprocess.run", return_value=checks.subprocess.CompletedProcess([], 0, "", "")) as process:
            checks.run(["nft", "-j", "list", "ruleset"])
            self.assertEqual(which.call_args.kwargs["path"], "/usr/sbin:/usr/bin:/sbin:/bin")
            self.assertFalse(process.call_args.kwargs.get("shell", False))
            self.assertEqual(process.call_args.kwargs["env"], {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})

            checks.run(["checkupdates"], extra_env_keys=("TMPDIR", "CHECKUPDATES_DB", "HOME", "LD_PRELOAD", "PYTHONPATH"))
            self.assertEqual(
                process.call_args.kwargs["env"],
                {
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    "LC_ALL": "C",
                    "TMPDIR": "/tmp/custom-tmp",
                    "CHECKUPDATES_DB": "/tmp/custom-db",
                    "HOME": "/home/alice",
                },
            )

    def test_demo_json_does_not_execute_live_checks(self):
        with patch.dict(checks.CHECKS, {name: lambda **kwargs: self.fail("Live check executed") for name in checks.CHECKS}):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(["--demo", "--format", "json"])
            report = json.loads(output.getvalue())
            self.assertTrue(report["demo"])
            self.assertEqual(len(report["findings"]), 6)
            self.assertEqual(code, 0)

    def test_strict_exit_and_check_selection(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--demo", "--strict"]), 1)
            self.assertEqual(main(["--demo", "--only", "updates", "--strict"]), 0)
        with patch.dict(checks.CHECKS, {"ssh": lambda: checks.Finding("ssh", "UNKNOWN", "", [], "", "")}):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--only", "ssh", "--strict"]), 2)

    def test_cli_ssh_context_errors_and_forwarding(self):
        for args in (
            ["--demo", "--ssh-context", "user=alice"],
            ["--compare", "a", "b", "--ssh-context", "user=alice"],
            ["--only", "firewall", "--ssh-context", "user=alice"],
            ["--only", "ssh", "--ssh-context=user=-bad"],
        ):
            with self.subTest(args=args), patch("arch_security_audit.cli.sys.platform", "linux"), \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                main(args)
            self.assertEqual(ctx.exception.code, 2)
        seen = {}

        def fake_ssh(context=None):
            seen["context"] = context
            return checks.Finding("ssh", "INFO", "", [], "", "")

        with patch("arch_security_audit.cli.sys.platform", "linux"), \
             patch.dict(checks.CHECKS, {"ssh": fake_ssh}), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--only", "ssh", "--ssh-context", "user=alice,addr=192.0.2.1"]), 0)
        self.assertEqual(seen["context"], "user=alice,addr=192.0.2.1")

    def test_terminal_escape_characters_are_escaped(self):
        self.assertEqual(terminal_safe("file\x1b[31m\n"), "file\\x1b[31m\\x0a")


if __name__ == "__main__":
    unittest.main()
