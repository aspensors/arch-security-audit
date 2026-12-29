"""Checks report observations, never a universal 'secure system' verdict."""

from dataclasses import asdict, dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess

TRUSTED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SAFE_EXTRA_ENV_KEYS = frozenset({"TMPDIR", "CHECKUPDATES_DB", "HOME"})
MAX_UPDATE_LINES = 50
MAX_ACCOUNT_BYTES = 4 * 1024 * 1024
MAX_PROC_BYTES = 8 * 1024 * 1024
MAX_SOCKET_LINES = 100
MAX_SSH_CONTEXT_LEN = 512
SSH_CONTEXT_KEYS = frozenset({"user", "host", "addr"})
SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
SSH_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
HEX_CHARS = frozenset("0123456789abcdefABCDEF")


@dataclass
class Finding:
    check: str
    status: str
    title: str
    evidence: list[str]
    explanation: str
    suggestion: str

    def to_dict(self):
        return asdict(self)


@dataclass
class Command:
    code: int | None
    out: str = ""
    error: str = ""


def _read_bounded_bytes(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{path} exceeds the {limit} byte limit")
    return raw


def _is_ascii_decimal(value: bytes) -> bool:
    return bool(value) and all(48 <= byte <= 57 for byte in value)


def _is_hex(value: str, length: int) -> bool:
    return len(value) == length and all(char in HEX_CHARS for char in value)


def validate_ssh_context(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError("SSH context must be a nonempty string of user=...,host=...,addr=...")
    if len(raw) > MAX_SSH_CONTEXT_LEN:
        raise ValueError(f"SSH context exceeds {MAX_SSH_CONTEXT_LEN} characters")
    if any(ord(char) < 33 or ord(char) == 127 for char in raw):
        raise ValueError("SSH context must not contain whitespace or control characters")
    if raw.startswith("-"):
        raise ValueError("SSH context must not start with '-'")
    seen = set()
    pairs = []
    for segment in raw.split(","):
        if not segment or "=" not in segment:
            raise ValueError("SSH context entries must use key=value syntax separated by commas")
        key, value = segment.split("=", 1)
        if key not in SSH_CONTEXT_KEYS:
            raise ValueError(f"Unsupported SSH context key: {key}")
        if key in seen:
            raise ValueError(f"Duplicate SSH context key: {key}")
        if not value or value.startswith("-"):
            raise ValueError(f"SSH context value for '{key}' must be nonempty and must not start with '-'")
        if key == "user" and not SSH_USER_RE.fullmatch(value):
            raise ValueError("Invalid SSH context user value")
        elif key == "host" and not SSH_HOST_RE.fullmatch(value):
            raise ValueError("Invalid SSH context host value")
        elif key == "addr":
            if "%" in value:
                raise ValueError("Invalid SSH context addr IP address (zone IDs are not allowed)")
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError as exc:
                raise ValueError("Invalid SSH context addr IP address") from exc
        seen.add(key)
        pairs.append((key, value))
    return ",".join(f"{key}={value}" for key, value in pairs)


def run(argv: list[str], timeout: int = 30, extra_env_keys: tuple[str, ...] = ()) -> Command:
    # Do not execute a lookalike binary from the current directory or user PATH.
    executable = shutil.which(argv[0], path=TRUSTED_PATH)
    if executable is None:
        return Command(None, error=f"{argv[0]} is not installed in a system directory")
    # Pass only a minimal allowlisted environment; drop LD_*, PYTHON*, etc.
    env = {"PATH": TRUSTED_PATH, "LC_ALL": "C"}
    for key in extra_env_keys:
        if key in SAFE_EXTRA_ENV_KEYS and key in os.environ and os.environ[key]:
            env[key] = os.environ[key]
    try:
        result = subprocess.run(
            [executable, *argv[1:]], capture_output=True, text=True,
            errors="replace", timeout=timeout, env=env, check=False,
        )
        return Command(result.returncode, result.stdout, result.stderr)
    except subprocess.TimeoutExpired:
        return Command(None, error=f"Command timed out after {timeout}s")
    except OSError as exc:
        return Command(None, error=str(exc))


def unavailable(check, result, suggestion):
    detail = (result.error or f"Exit status {result.code}").strip()[:1000]
    return Finding(check, "UNKNOWN", "Could not complete this check", [detail],
                   "Missing tools, permissions or command errors are not a successful check.",
                   suggestion)


def firewall(runner=run):
    result = runner(["nft", "-j", "list", "ruleset"])
    if result.code != 0:
        return unavailable("firewall", result,
                           "Inspect nftables with sufficient permissions. Legacy iptables is outside this check.")
    try:
        objects = json.loads(result.out)["nftables"]
        if not isinstance(objects, list):
            raise ValueError("nftables must be an array")
        chains = []
        for item in objects:
            if not isinstance(item, dict):
                raise ValueError("Unexpected nftables object")
            chain = item.get("chain")
            if chain is not None:
                if not isinstance(chain, dict):
                    raise ValueError("Unexpected chain object")
                if chain.get("hook") == "input" and chain.get("family") in {"ip", "ip6", "inet"}:
                    policy = chain.get("policy")
                    if policy is not None and (not isinstance(policy, str) or policy not in {"accept", "drop"}):
                        raise ValueError("Unexpected chain policy")
                    chains.append(chain)
    except (ValueError, KeyError, TypeError) as exc:
        return unavailable("firewall", Command(None, error=f"Invalid nft JSON: {exc}"),
                           "Check the installed nftables version and inspect its ruleset manually.")
    evidence = [
        f"{c.get('family')}/{c.get('table')}/{c.get('name')}: input policy={c.get('policy') or 'unspecified'}"
        for c in chains
    ]
    if not chains:
        return Finding(
            "firewall", "WARN",
            "No IP/IPv6 nftables input base chains found",
            ["nftables ruleset contains no matching input base chains",
             "IPv4 input coverage: none",
             "IPv6 input coverage: none"],
            "A chain policy alone does not prove filtering is effective. Rules inside each chain "
            "(including any final drop/reject rule when policy=accept), earlier accept rules, rule order, "
            "other hooks and network namespaces are not parsed. "
            "This check does not inspect legacy iptables, eBPF or an upstream firewall.",
            "Review: sudo nft list ruleset. Verify both IPv4 and IPv6 input chains and decide which inbound services should be reachable.",
        )
    ipv4_policies = sorted({c.get("policy") or "unspecified" for c in chains if c["family"] in {"ip", "inet"}})
    ipv6_policies = sorted({c.get("policy") or "unspecified" for c in chains if c["family"] in {"ip6", "inet"}})
    ipv4_count = sum(1 for c in chains if c["family"] in {"ip", "inet"})
    ipv6_count = sum(1 for c in chains if c["family"] in {"ip6", "inet"})
    if ipv4_count:
        suffix = " (review; rules inside the chain are not parsed)" if any(p != "drop" for p in ipv4_policies) else ""
        evidence.append(f"IPv4 input coverage: {ipv4_count} chain(s), policies={','.join(ipv4_policies)}{suffix}")
    else:
        evidence.append("IPv4 input coverage: none (no ip or inet input base chain)")
    if ipv6_count:
        suffix = " (review; rules inside the chain are not parsed)" if any(p != "drop" for p in ipv6_policies) else ""
        evidence.append(f"IPv6 input coverage: {ipv6_count} chain(s), policies={','.join(ipv6_policies)}{suffix}")
    else:
        evidence.append("IPv6 input coverage: none (no ip6 or inet input base chain)")
    needs_review = (
        not ipv4_count
        or not ipv6_count
        or any((c.get("policy") or "unspecified") != "drop" for c in chains)
    )
    return Finding(
        "firewall", "WARN" if needs_review else "INFO",
        "Review nftables input chain coverage or policies" if needs_review
        else "Input chains found for IPv4 and IPv6; review their rules",
        evidence,
        "A chain policy alone does not prove filtering is effective. Rules inside each chain "
        "(including any final drop/reject rule when policy=accept), earlier accept rules, rule order, "
        "multiple chains, other hooks and network namespaces are not parsed. "
        "In nftables, an omitted base chain policy defaults to accept. "
        "This check does not inspect legacy iptables, eBPF or an upstream firewall.",
        "Review: sudo nft list ruleset. Verify both IPv4 and IPv6 input chains and decide which inbound services should be reachable.",
    )


def ssh(runner=run, context=None):
    validated_context = None
    argv = ["sshd", "-T"]
    if context is not None:
        try:
            validated_context = validate_ssh_context(context)
        except ValueError as exc:
            return unavailable("ssh", Command(None, error=f"Invalid SSH context: {exc}"),
                               "Provide --ssh-context as user=...,host=...,addr=... with valid values.")
        argv.extend(["-C", validated_context])
    result = runner(argv)
    if result.code != 0:
        return unavailable("ssh", result,
                           "If you use OpenSSH server, inspect sshd -T with sufficient permissions. "
                           "An absent SSH server may be intentional.")
    settings = {}
    for line in result.out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            settings[parts[0].lower()] = parts[1]
    keys = (
        "permitrootlogin",
        "passwordauthentication",
        "kbdinteractiveauthentication",
        "pubkeyauthentication",
        "permitemptypasswords",
    )
    if any(key not in settings for key in keys):
        return unavailable("ssh", Command(None, error="sshd output is missing expected authentication settings"),
                           "Inspect sshd -T manually.")
    allowed = {"permitrootlogin": {"yes", "no", "prohibit-password", "without-password", "forced-commands-only"},
               **{key: {"yes", "no"} for key in keys[1:]}}
    if any(settings[key] not in allowed[key] for key in keys):
        return unavailable("ssh", Command(None, error="sshd output contains unsupported authentication values"),
                           "Validate the configuration and inspect sshd -T manually.")
    risky = (
        settings["permitrootlogin"] == "yes"
        or settings["passwordauthentication"] == "yes"
        or settings["kbdinteractiveauthentication"] == "yes"
        or settings["permitemptypasswords"] == "yes"
    )
    evidence = [f"{key}={settings[key]}" for key in keys]
    if validated_context is not None:
        evidence.insert(0, f"context={validated_context}")
        title = "OpenSSH authentication configuration (with Match context)"
        explanation = (
            "sshd -T -C evaluates the configuration on disk for the specified connection context, "
            "including Include files, defaults and matching Match rules. "
            "It does not establish whether a server is running or reachable, or whether it loaded these settings. "
            "Keyboard-interactive may be used for MFA."
        )
    else:
        title = "OpenSSH base authentication configuration"
        explanation = (
            "sshd -T evaluates the configuration on disk, including Include files and defaults. "
            "It does not establish whether a server is running or reachable, or whether it loaded these settings. "
            "Without -C, connection-specific Match rules are not evaluated. Keyboard-interactive may be used for MFA."
        )
    return Finding(
        "ssh", "WARN" if risky else "INFO", title, evidence, explanation,
        "Review these options for your use case. Test key access before disabling password login; "
        "use --ssh-context or sshd -T -C with your connection details to inspect Match rules.",
    )


def updates(online=False, runner=run):
    if not online:
        return Finding("updates", "SKIP", "Online update check was not requested", [],
                       "A cached pacman database cannot establish that the system is up to date.",
                       "Run as a regular user with --online and pacman-contrib installed.")
    if os.geteuid() == 0:
        return Finding("updates", "SKIP", "Run the online check as a regular user", [],
                       "checkupdates synchronizes a separate temporary package database; avoid doing that as root.",
                       "Run python -m arch_security_audit --only updates --online without sudo.")
    result = runner(["checkupdates"], timeout=120, extra_env_keys=("TMPDIR", "CHECKUPDATES_DB", "HOME"))
    if result.code not in {0, 2}:
        return unavailable("updates", result, "Check connectivity, mirrors and pacman-contrib installation.")
    packages = [line for line in result.out.splitlines() if line.strip()]
    if (result.code == 2 and packages) or (result.code == 0 and not packages):
        return unavailable("updates", Command(None, error="Inconsistent checkupdates exit status and output"),
                           "Run checkupdates manually and inspect its output.")
    evidence = packages[:MAX_UPDATE_LINES]
    if len(packages) > MAX_UPDATE_LINES:
        evidence.append(
            f"... and {len(packages) - MAX_UPDATE_LINES} more updates (output limited to first {MAX_UPDATE_LINES})"
        )
    return Finding(
        "updates", "INFO" if packages else "PASS",
        f"{len(packages)} repository package updates available" if packages else "No repository updates reported",
        evidence,
        "checkupdates uses a separate database. Available updates are not automatically security vulnerabilities. "
        "AUR packages and vulnerability feeds are outside this check.",
        "Review Arch news before a full system upgrade with pacman -Syu." if packages
        else "Repeat periodically; this observation only applies to configured repositories at check time.",
    )


def privileges(root=Path("/")):
    evidence, risks, errors = [], [], []
    try:
        raw_passwd = _read_bounded_bytes(root / "etc/passwd", MAX_ACCOUNT_BYTES)
        for raw_line in raw_passwd.split(b"\n"):
            line = raw_line.rstrip(b"\r")
            if not line.strip() or line.lstrip().startswith(b"#"):
                continue
            parts = line.split(b":")
            if len(parts) != 7 or not parts[0] or not _is_ascii_decimal(parts[2]) or not _is_ascii_decimal(parts[3]):
                errors.append("Malformed /etc/passwd entry")
                continue
            try:
                name = parts[0].decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                errors.append("Malformed /etc/passwd entry")
                continue
            if not name or any(char.isspace() or not char.isprintable() for char in name):
                errors.append("Malformed /etc/passwd entry")
                continue
            # parts[4] (GECOS) is not parsed strictly so non-UTF-8 bytes there do not abort the inventory.
            if int(parts[2]) == 0:
                evidence.append(f"Local UID 0 account: {name}")
                if name != "root":
                    risks.append(f"Additional UID 0 account: {name}")
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    try:
        raw_group = _read_bounded_bytes(root / "etc/group", MAX_ACCOUNT_BYTES)
        for raw_line in raw_group.split(b"\n"):
            line = raw_line.rstrip(b"\r")
            if not line.strip() or line.lstrip().startswith(b"#"):
                continue
            parts = line.split(b":")
            if len(parts) != 4 or not parts[0] or not _is_ascii_decimal(parts[2]):
                errors.append("Malformed /etc/group entry")
                continue
            try:
                group_name = parts[0].decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                errors.append("Malformed /etc/group entry")
                continue
            if not group_name or any(char.isspace() or not char.isprintable() for char in group_name):
                errors.append("Malformed /etc/group entry")
                continue
            if group_name in {"wheel", "sudo"}:
                try:
                    members = parts[3].decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    errors.append("Malformed /etc/group entry")
                    continue
                evidence.append(f"{group_name} supplementary members: {members or '(none)'}")
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    sudoers = root / "etc/sudoers"
    sudo_dir = root / "etc/sudoers.d"
    targets = [sudoers]
    try:
        dir_info = sudo_dir.lstat()
        if stat.S_ISLNK(dir_info.st_mode):
            errors.append(f"Symlink not evaluated: {sudo_dir}")
        elif not stat.S_ISDIR(dir_info.st_mode):
            errors.append(f"Not a directory: {sudo_dir}")
        else:
            targets.append(sudo_dir)
            try:
                targets.extend(sorted(sudo_dir.iterdir()))
            except PermissionError:
                errors.append(f"Permission denied listing {sudo_dir} (run with elevated permissions to inspect drop-in files)")
            except OSError as exc:
                errors.append(str(exc))
    except FileNotFoundError:
        evidence.append("/etc/sudoers.d is absent")
    except OSError as exc:
        errors.append(str(exc))
    for path in targets:
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                errors.append(f"Symlink not evaluated: {path}")
                continue
            # Flag non-root ownership, group/world write bits, and any world access (e.g. 0444 or 0755).
            if info.st_uid != 0 or info.st_mode & 0o027:
                risks.append(f"Review ownership/permissions: {path} uid={info.st_uid} mode={stat.S_IMODE(info.st_mode):04o}")
        except FileNotFoundError:
            if path != sudoers:
                errors.append(f"Disappeared during check: {path}")
            else:
                evidence.append("/etc/sudoers is absent")
        except OSError as exc:
            errors.append(str(exc))
    return Finding(
        "privileges", "UNKNOWN" if errors else ("WARN" if risks else "INFO"),
        "Local privilege inventory and sudoers metadata", evidence + risks + errors,
        "wheel/sudo membership does not prove sudo authorization. This check does not resolve sudoers rules, "
        "external includes, primary group membership, LDAP, polkit, doas or file capabilities. "
        "Metadata is inspected without reading sudoers contents. Containers/user namespaces may remap owner IDs. "
        "UNKNOWN takes priority if any part of this inventory could not be inspected; review all evidence.",
        "Review unexpected UID 0 accounts and writable or world-accessible sudoers paths "
        "(expected 0440/0400 for files, 0750/0700 for /etc/sudoers.d). Use sudo -l for your effective sudo rules.",
    )


def suid(root=Path("/"), limit=20000):
    found, notes, errors, scanned = [], [], [], 0

    def onerror(exc):
        errors.append(str(exc))

    for relative in ("usr/bin", "usr/local/bin"):
        directory = root / relative
        try:
            directory.stat()
        except FileNotFoundError:
            if relative == "usr/bin":
                errors.append(f"Scan directory absent: /{relative}")
            else:
                notes.append(f"Optional scan directory absent: /{relative}")
            continue
        except OSError as exc:
            errors.append(str(exc))
            continue
        for base, _, files in os.walk(directory, followlinks=False, onerror=onerror):
            for name in files:
                scanned += 1
                if scanned > limit:
                    return Finding("suid", "UNKNOWN", "SUID/SGID scan limit reached", found + notes + errors,
                                   f"Stopped after {limit} entries; scan is incomplete.",
                                   "Inspect the selected directories manually.")
                path = Path(base) / name
                try:
                    info = path.lstat()
                    if stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                        shown = "/" + str(path.relative_to(root))
                        found.append(f"{shown} uid={info.st_uid} gid={info.st_gid} mode={stat.S_IMODE(info.st_mode):04o}")
                except OSError as exc:
                    errors.append(str(exc))
    return Finding(
        "suid", "UNKNOWN" if errors else "INFO", f"{len(found)} SUID/SGID files in selected directories",
        sorted(found) + notes + errors,
        f"Inspected {scanned} entries under /usr/bin and /usr/local/bin, without following nested symlinks. "
        "Special permission bits can be legitimate. Other paths, mount options and file capabilities are outside scope.",
        "Review unfamiliar files with pacman -Qo /path/to/file and stat. Unowned files are not automatically malicious.",
    )


def _parse_proc_endpoint(endpoint: str, is_ipv6: bool):
    parts = endpoint.split(":")
    if len(parts) != 2:
        raise ValueError("Expected addr:port")
    addr_hex, port_hex = parts
    if not _is_hex(port_hex, 4):
        raise ValueError("Invalid port hex")
    port = int(port_hex, 16)
    if is_ipv6:
        if not _is_hex(addr_hex, 32):
            raise ValueError("Invalid IPv6 hex")
        # /proc/net/{tcp6,udp6} formats four 32-bit words in native host byte order.
        raw_addr = b"".join(struct.pack("=I", int(addr_hex[idx:idx + 8], 16)) for idx in (0, 8, 16, 24))
        addr = ipaddress.IPv6Address(raw_addr)
    else:
        if not _is_hex(addr_hex, 8):
            raise ValueError("Invalid IPv4 hex")
        # /proc/net/{tcp,udp} formats the IPv4 address as a 32-bit native host byte order integer.
        raw_addr = struct.pack("=I", int(addr_hex, 16))
        addr = ipaddress.IPv4Address(raw_addr)
    return addr, port


def _effective_ip(addr):
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def sockets(root=Path("/")):
    tables = (
        ("tcp", "0A", False, True),
        ("tcp6", "0A", True, False),
        ("udp", "07", False, True),
        ("udp6", "07", True, False),
    )
    found, notes, errors = [], [], []
    read_files = 0
    loopback_count = 0
    for proto, listen_state, is_ipv6, required in tables:
        path = root / "proc/net" / proto
        try:
            text = _read_bounded_bytes(path, MAX_PROC_BYTES).decode("ascii")
        except FileNotFoundError:
            if required:
                errors.append(f"Proc file absent: /proc/net/{proto}")
            else:
                notes.append(f"Optional proc file absent: /proc/net/{proto}")
            continue
        except (OSError, ValueError, UnicodeError) as exc:
            errors.append(f"Cannot read /proc/net/{proto}: {exc}")
            continue
        read_files += 1
        lines = text.splitlines()
        if not lines or "local_address" not in lines[0]:
            errors.append(f"Unexpected header in /proc/net/{proto}")
            continue
        for line in lines[1:]:
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) < 4 or not _is_hex(parts[3], 2):
                errors.append(f"Malformed entry in /proc/net/{proto}")
                continue
            try:
                local_addr, local_port = _parse_proc_endpoint(parts[1], is_ipv6)
                rem_addr, rem_port = _parse_proc_endpoint(parts[2], is_ipv6)
            except ValueError:
                errors.append(f"Malformed entry in /proc/net/{proto}")
                continue
            if parts[3].upper() != listen_state:
                continue
            if not proto.startswith("tcp"):
                if not _effective_ip(rem_addr).is_unspecified or rem_port != 0:
                    continue
            effective_local = _effective_ip(local_addr)
            if effective_local.is_loopback:
                loopback_count += 1
                continue
            formatted = f"[{local_addr}]" if is_ipv6 else str(local_addr)
            suffix = " (wildcard)" if effective_local.is_unspecified else ""
            found.append(f"{proto} {formatted}:{local_port}{suffix}")
    found.sort()
    shown = found[:MAX_SOCKET_LINES]
    if len(found) > MAX_SOCKET_LINES:
        shown.append(
            f"... and {len(found) - MAX_SOCKET_LINES} more sockets (output limited to first {MAX_SOCKET_LINES})"
        )
    evidence = shown + notes + errors
    if not evidence:
        evidence = ["No non-loopback listening sockets observed"]
    label = "socket" if len(found) == 1 else "sockets"
    return Finding(
        "sockets", "UNKNOWN" if errors else "INFO",
        f"{len(found)} non-loopback listening {label}",
        evidence,
        f"Read {read_files} of 4 /proc/net socket tables without root ({loopback_count} loopback entries excluded). "
        "TCP uses state 0A (LISTEN); UDP uses state 07 with an unspecified remote address. "
        "IPv4-mapped loopback addresses (::ffff:127.0.0.1) are treated as loopback. "
        "Wildcard bindings (0.0.0.0, ::) accept connections on all matching interfaces unless filtered. "
        "This inventory does not map sockets to processes/PIDs, inspect Unix/raw sockets, other network namespaces "
        "or firewall reachability.",
        "Confirm each exposed listener is intentional and covered by your firewall. "
        "For process names, run ss -tulnp locally with sufficient permissions.",
    )


CHECKS = {
    "firewall": firewall,
    "ssh": ssh,
    "updates": updates,
    "privileges": privileges,
    "suid": suid,
    "sockets": sockets,
}
