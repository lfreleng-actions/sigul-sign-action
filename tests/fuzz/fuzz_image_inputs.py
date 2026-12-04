# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz the image, hosts entry and expected-bridge inputs.

The first byte of each input picks a target; the rest is its NUL
separated arguments, which an environment value cannot hold. Bytes
decode as os.environ decodes them on Linux, as UTF-8 with
surrogateescape, so undecodable bytes arrive as lone surrogates.

- client_image.split_reference(raw) splits "as Docker does: a ':'
  after the last '/' starts the tag". The oracle splits again with
  partition and rpartition and compares the whole tuple.
- client_image.bespoke_image(image, tag, digest) validates "an image
  named exactly, by tag, digest or both", against Docker's reference
  grammar, in which "an image name can never be read as a command-line
  option". The oracle validates with its own patterns, matched whole,
  and expects the same verdict and reference. An accepted reference
  is printable ASCII without spaces, never starts with '-', and splits
  back into the parts it was built from.
- client_image.parse_expected_bridge(raw) validates "DNS_HOST:PORT".
  Its result is idempotent, the port is 1 to 65535 without leading
  zeros, and the host is lower case without a trailing dot.
- client_image.resolve_hosts(mode, address, names, source, messages)
  decides the hosts entries. Every address is canonical, as
  ipaddress prints it, and every name is a hostname.

The only exception allowed is InputError.

Run from the repository root:

    python3 tests/fuzz/fuzz_image_inputs.py [libFuzzer options] [dir ...]
    python3 tests/fuzz/fuzz_image_inputs.py <input file> [...]
"""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
for _path in (REPOSITORY / "scripts", REPOSITORY):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from action_common import InputError, Messages  # noqa: E402
from client_image import (  # noqa: E402
    HostEntry,
    Image,
    bespoke_image,
    parse_expected_bridge,
    resolve_hosts,
    split_reference,
)

from tests.fuzz.fuzz_support import require, start_fuzzing  # noqa: E402

SPLIT, BESPOKE, BRIDGE, HOSTS = range(4)

# Docker's reference grammar, from distribution/reference.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_DOMAIN = re.compile(rf"{_LABEL}(?:\.{_LABEL})*(?::[0-9]+)?")
_COMPONENT = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# One DNS label: 1 to 63 letters, digits or inner hyphens.
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def arguments(body: bytes, count: int) -> list[str]:
    """Split body into count strings at NUL, decoded as os.environ is."""
    fields = body.split(b"\0", count - 1)
    fields += [b""] * (count - len(fields))
    return [field.decode("utf-8", "surrogateescape") for field in fields]


def test_one_input(data: bytes) -> None:
    """Dispatch data to the target its first byte names."""
    if not data:
        return
    target, body = data[0] % 4, data[1:]
    if target == SPLIT:
        (raw,) = arguments(body, 1)
        check_split(raw, split_reference(raw))
    elif target == BESPOKE:
        image, tag, digest = arguments(body, 3)
        try:
            built: Image | None = bespoke_image(image, tag, digest)
        except InputError:
            built = None
        check_bespoke(image, tag, digest, built)
    elif target == BRIDGE:
        (raw,) = arguments(body, 1)
        try:
            bridge: str | None = parse_expected_bridge(raw)
        except InputError:
            bridge = None
        check_bridge(raw, bridge)
    else:
        mode, address, names, source = arguments(body, 4)
        messages = Messages()
        try:
            hosts: tuple[HostEntry, ...] | None = resolve_hosts(
                mode, address, names, source, messages
            )
        except InputError:
            hosts = None
        check_hosts(mode, address, names, source, hosts, messages)


def docker_split(raw: str) -> tuple[str, str, str]:
    """Split raw at the first '@', then at a ':' with no '/' after it."""
    head, _, digest = raw.partition("@")
    name, colon, tag = head.rpartition(":")
    if not colon or "/" in tag:
        return head, "", digest
    return name, tag, digest


def check_split(raw: str, parts: object) -> None:
    """Check split_reference's parts of raw."""
    require(
        type(parts) is tuple and parts == docker_split(raw),
        f"split_reference gave {parts!r} for {raw!r}",
    )


def valid_name(name: str) -> bool:
    """Return whether name is [domain/]component[/component...]."""
    pieces = name.split("/")
    if len(pieces) > 1 and _DOMAIN.fullmatch(pieces[0]):
        pieces = pieces[1:]
    return all(_COMPONENT.fullmatch(piece) for piece in pieces)


def expected_reference(image: str, tag: str, digest: str) -> str | None:
    """Return the reference bespoke_image documents, or None to refuse."""
    if not image:
        return None
    name, own_tag, own_digest = docker_split(image)
    if (own_tag and tag) or (own_digest and digest):
        return None
    tag, digest = own_tag or tag, own_digest or digest
    if (
        not valid_name(name)
        or (tag and not _TAG.fullmatch(tag))
        or (digest and not _DIGEST.fullmatch(digest))
        or not (tag or digest)
    ):
        return None
    return name + (":" + tag if tag else "") + ("@" + digest if digest else "")


def check_bespoke(image: str, tag: str, digest: str, built: object) -> None:
    """Check bespoke_image's Image, None for a refusal."""
    expected = expected_reference(image, tag, digest)
    if built is None:
        require(expected is None, f"bespoke_image refused {image!r}, {tag!r}")
        return
    require(type(built) is Image, "bespoke_image returned something else")
    reference = built.reference if isinstance(built, Image) else ""
    require(reference == expected, f"bespoke_image accepted {reference!r}")
    require(
        all("!" <= character <= "~" for character in reference)
        and not reference.startswith("-"),
        f"bespoke_image accepted an unsafe reference {reference!r}",
    )
    _, _, built_digest = docker_split(reference)
    require(
        isinstance(built, Image)
        and built.source == "bespoke"
        and built.has_digest is bool(built_digest),
        f"bespoke_image described {reference!r} wrongly",
    )


def valid_hostname(host: str) -> bool:
    """Return whether host is a DNS name of up to 253 characters.

    One trailing dot is allowed, and does not count towards the limit.
    """
    bare = host[:-1] if host.endswith(".") else host
    return 0 < len(bare) <= 253 and all(
        _DNS_LABEL.fullmatch(label) for label in bare.split(".")
    )


def expected_bridge(raw: str) -> str | None:
    """Return the canonical HOST:PORT for raw, '' when empty, or None."""
    value = raw.strip()
    if not value:
        return ""
    host, colon, port = value.partition(":")
    digits = port.lstrip("0")
    if (
        not colon
        or not valid_hostname(host)
        or not port
        or not all("0" <= character <= "9" for character in port)
        or len(digits) > 5
        or not 1 <= int(digits or "0") <= 65535
    ):
        return None
    return f"{host.rstrip('.').lower()}:{int(digits)}"


def check_bridge(raw: str, bridge: object) -> None:
    """Check parse_expected_bridge's result, None for a refusal."""
    expected = expected_bridge(raw)
    require(bridge == expected, f"parse_expected_bridge gave {bridge!r} for {raw!r}")
    if not isinstance(bridge, str) or not bridge:
        return
    host, _, port = bridge.rpartition(":")
    require(
        host == host.lower()
        and not host.endswith(".")
        and port == str(int(port))
        and 1 <= int(port) <= 65535,
        f"parse_expected_bridge gave a non-canonical {bridge!r}",
    )
    require(
        parse_expected_bridge(bridge) == bridge,
        f"parse_expected_bridge is not idempotent on {bridge!r}",
    )


def canonical_address(address: str) -> str | None:
    """Return address as ipaddress prints it, or None if it is not one."""
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return None


def expected_hosts(
    mode: str, address: str, names: str, source: str
) -> tuple[tuple[HostEntry, ...] | None, int, int]:
    """Return the entries, or None to refuse, then the notices and warnings.

    'false' never adds an entry, and 'auto' adds one only for the
    legacy container; either notes values it ignores. Otherwise the
    values must make an entry: 'true' refuses values that cannot, and
    'auto' skips them with a warning.
    """
    mode = mode.strip().lower()
    address, names = address.strip(), names.strip()
    supplied = bool(address or names)
    if mode not in ("auto", "true", "false"):
        return None, 0, 0
    if mode == "false" or (mode == "auto" and source != "legacy"):
        return (), int(supplied), 0
    if mode == "auto" and not supplied:
        return (), 0, 0
    canonical = canonical_address(address)
    hostnames = names.split()
    usable = (
        canonical is not None
        and hostnames
        and all(valid_hostname(name) for name in hostnames)
    )
    if not usable:
        return (None, 0, 0) if mode == "true" else ((), 0, 1)
    return tuple(HostEntry(name, canonical or "") for name in hostnames), 0, 0


def check_hosts(
    mode: str,
    address: str,
    names: str,
    source: str,
    hosts: tuple[HostEntry, ...] | None,
    messages: Messages,
) -> None:
    """Check resolve_hosts's entries, None for a refusal, and messages."""
    expected = expected_hosts(mode, address, names, source)
    found = (hosts, len(messages.notices), len(messages.warnings))
    require(found == expected, f"resolve_hosts gave {found!r}, not {expected!r}")
    for entry in hosts or ():
        require(
            canonical_address(entry.address) == entry.address
            and valid_hostname(entry.name),
            f"resolve_hosts gave an unsafe entry {entry!r}",
        )


def _input(target: int, *fields: str) -> bytes:
    """Return an input for target with NUL-separated fields."""
    return bytes([target]) + b"\0".join(
        field.encode("utf-8", "surrogateescape") for field in fields
    )


DIGEST = "sha256:" + "0123456789abcdef" * 4


def seeds() -> list[bytes]:
    """Return inputs for each target, accepted and refused."""
    long_host = ".".join(["a" * 63] * 3 + ["b" * 61])
    return [
        _input(SPLIT, "ghcr.io/org/client:v1@" + DIGEST),
        _input(SPLIT, "localhost:5000/client"),
        _input(SPLIT, "localhost:5000/client:v1"),
        _input(SPLIT, "client@sha256:x@y"),
        _input(SPLIT, "a:b:c/d:e"),
        _input(BESPOKE, "ghcr.io/org/client", "v1", ""),
        _input(BESPOKE, "ghcr.io/org/client", "v1", DIGEST),
        _input(BESPOKE, "localhost:5000/org/client@" + DIGEST, "", ""),
        _input(BESPOKE, "Registry.Example:443/a__b/c--d.e", "_" + "t" * 127, ""),
        _input(BESPOKE, "client", "t" * 129, ""),
        _input(BESPOKE, "--privileged", "v1", ""),
        _input(BESPOKE, "ghcr.io/Org/client", "v1", ""),
        _input(BESPOKE, "ghcr.io/org/client:v1", "v2", ""),
        _input(BESPOKE, "ghcr.io/org/client@" + DIGEST, "", DIGEST),
        _input(BESPOKE, "ghcr.io/org/client", "", DIGEST.upper()),
        _input(BESPOKE, "ghcr.io/org/client", "", ""),
        _input(BESPOKE, "ghcr.io/org/client:v1\n@" + DIGEST, "", ""),
        _input(BESPOKE, "ghcr.io/org/client\n", "v1", ""),
        _input(BESPOKE, "client", "v1\n", ""),
        _input(BESPOKE, "client", "", DIGEST + "\n"),
        _input(BESPOKE, "cli\udcffent", "v1", ""),
        _input(BRIDGE, ""),
        _input(BRIDGE, " Bridge.Example.ORG.:0443 "),
        _input(BRIDGE, "bridge:65535"),
        _input(BRIDGE, "bridge:65536"),
        _input(BRIDGE, "bridge:0"),
        _input(BRIDGE, "bridge:" + "0" * 40 + "1"),
        _input(BRIDGE, "bridge:1" + "0" * 40),
        _input(BRIDGE, "bridge"),
        _input(BRIDGE, "-bridge:44"),
        _input(BRIDGE, "bridge:४४"),
        _input(BRIDGE, long_host + ".:44"),
        _input(BRIDGE, long_host + "b:44"),
        _input(HOSTS, "auto", "10.0.0.1", "bridge server", "legacy"),
        _input(HOSTS, "TRUE", "2001:0db8::0001", "bridge", "modern"),
        _input(HOSTS, "true", "fe80::1%eth0", "bridge", "modern"),
        _input(HOSTS, "true", "10.0.0.1", "bad_name", "modern"),
        _input(HOSTS, "auto", "10.0.0.256", "bridge", "legacy"),
        _input(HOSTS, "auto", "10.0.0.1", "bridge", "bespoke"),
        _input(HOSTS, "false", "10.0.0.1", "bridge", "legacy"),
        _input(HOSTS, "false", "", "", "legacy"),
        _input(HOSTS, "maybe", "", "", "legacy"),
        _input(HOSTS, "true", "", "", "legacy"),
        _input(HOSTS, "true", "10.0.0.1", long_host + ".", "legacy"),
        _input(HOSTS, "true", "10.0.0.1", "\udcff", "legacy"),
    ]


def main() -> None:
    """Fuzz the image, hosts and bridge inputs under Atheris."""
    import atheris  # pyright: ignore[reportMissingModuleSource]

    start_fuzzing(atheris, sys.argv, seeds(), test_one_input)


if __name__ == "__main__":
    main()
