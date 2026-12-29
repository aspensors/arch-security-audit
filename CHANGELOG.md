# Changelog

## 0.3.0

- Report malformed account/group records and invalid SSH authentication values as UNKNOWN.
- Preserve group evidence when passwd cannot be decoded or read.
- Parse `/etc/passwd` and `/etc/group` as bounded raw bytes so non-UTF-8 GECOS/comment bytes do not abort the inventory, while validating names, UIDs and GIDs strictly.
- Separate IPv4 and IPv6 nftables input coverage, warn when coverage is missing or base chain policy is `accept`/unspecified (noting that rules inside chains are not parsed), and reject unexpected policy values as UNKNOWN.
- Check `/etc/sudoers.d` with `lstat()` before descending, report `PermissionError` clearly without discarding other privilege evidence, and flag world-accessible sudoers modes (such as `0444`/`0755`) in addition to group/world write bits and non-root ownership.
- Restrict `run()` to a minimal allowlisted environment (`PATH` and `LC_ALL=C` for `nft`/`sshd`; plus `TMPDIR`, `CHECKUPDATES_DB` and `HOME` only for `checkupdates`), dropping `LD_*`, `PYTHON*` and other inherited variables.
- Treat missing `/usr/local/bin` in `suid` as an informational note instead of UNKNOWN.
- Check `permitemptypasswords` in `ssh` and add validated `--ssh-context user=...,host=...,addr=...` support to pass `-C` to `sshd -T`.
- Truncate `updates` evidence to the first 50 packages while preserving the exact total count in the finding title.
- Add read-only `sockets` inventory check reading `/proc/net/{tcp,tcp6,udp,udp6}` without root (excluding loopback including `::ffff:127.0.0.1` and marking wildcard listeners explicitly).
- Add `coverage_regressed` boolean and duplicate-aware `Counter` evidence comparison in `--compare` output.
- Add an `archlinux:latest` container CI job running unit tests, installation and a live smoke test.

## 0.2.0

- Offline comparison of two saved JSON reports using `--compare BEFORE AFTER`.
- Preserve both findings; distinguish missing checks, status changes and evidence changes without claiming a security improvement.
- Validate report shape, schema, duplicate keys/checks, encoding and size; escape terminal controls.

## 0.1.0

- Initial five read-only security observations and fixture-based test suite.
