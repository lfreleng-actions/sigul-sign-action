# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz credential_archive.extract_bundle, which unpacks sigul-pki.

The decrypted bundle is a tar, plain or compressed with gzip, bzip2 or
xz, that the caller supplies. extract_bundle documents its contract:

    "Extract into a fresh private tree without applying archive
    metadata. No member can create a link or special file."

and member_path accepts "only relative printable paths with bounded,
unambiguous components". Each input is written to a file in a fresh
temporary directory and extracted into a destination beneath it that
does not exist yet. The only exception allowed is ActionError. During
any run, nothing outside the destination is written, wherever it lies.
After any run, everything under the destination is a private regular
file or directory, the input archive is unchanged and the temporary
directory holds nothing else. After a successful run, the destination
exists and its tree is exactly the archive's files and directories,
read back independently with the standard library's tarfile. Neither
the input nor its decompressed tar exceeds MAX_ARCHIVE_BYTES, and
none of the archive's members is sparse or breaks a documented limit.

extract_bundle also stops at a 60-second time.monotonic() deadline.
No input that finishes within the 10-second budget can reach it, so
the verdict depends on the input alone.

Run from the repository root:

    python3 tests/fuzz/fuzz_credential_archive.py [libFuzzer options] [dir ...]
    python3 tests/fuzz/fuzz_credential_archive.py <input file> [...]
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import stat
import sys
import tarfile
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import cast

REPOSITORY = Path(__file__).resolve().parents[2]
for _path in (REPOSITORY / "scripts", REPOSITORY):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from action_common import ActionError  # noqa: E402
from credential_archive import (  # noqa: E402
    MAX_ARCHIVE_BYTES,
    MAX_FILE_BYTES,
    MAX_MEMBERS,
    MAX_PATH_BYTES,
    MAX_PATH_COMPONENTS,
    MAX_TOTAL_BYTES,
    extract_bundle,
)

from tests.fuzz.fuzz_support import (  # noqa: E402
    ContractViolation,
    require,
    start_fuzzing,
)

ARCHIVE = "archive"
DESTINATION = "destination"
# The tar types extract_bundle documents: regular files and directories.
ALLOWED_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)


def test_one_input(data: bytes) -> None:
    """Extract data as a sigul-pki bundle and check the result."""
    with tempfile.TemporaryDirectory(prefix="sigul-fuzz.") as scratch:
        root = Path(scratch)
        _ = (root / ARCHIVE).write_bytes(data)
        with writes_confined(root / DESTINATION) as escapes:
            try:
                extract_bundle(root / ARCHIVE, root / DESTINATION)
            except ActionError:
                refused = True
            else:
                refused = False
        require(not escapes, "extraction wrote outside its destination")
        check_outcome(data, root, refused)


# Audit events that create, change or remove a file system node, and
# where each names its (path, dir_fd, follows) triples; a dir_fd of -1
# is none, and follows says whether the call may act through a final
# symlink. os.open reports no dir_fd. The os.chmod, os.chown and
# os.utime events omit follow_symlinks, so they count as following.
# os.link names its source too: a hard link to an outside file lets a
# write through it change that file. os.mkfifo and os.mknod raise no
# audit event; writes_confined reports their calls under these names.
_Target = tuple[object, object, bool]
_WRITE_EVENTS: dict[str, Callable[[tuple[object, ...]], list[_Target]]] = {
    "open": lambda args: (
        [(args[0], None, _open_follows(args[2]))]
        if _opens_for_write(*args[1:3])
        else []
    ),
    "os.mkdir": lambda args: [(args[0], args[2], False)],
    "os.mkfifo": lambda args: [(args[0], args[2], False)],
    "os.mknod": lambda args: [(args[0], args[3], False)],
    "os.symlink": lambda args: [(args[1], args[2], False)],
    "os.link": lambda args: [(args[0], args[2], True), (args[1], args[3], False)],
    "os.rename": lambda args: [(args[0], args[2], False), (args[1], args[3], False)],
    "os.replace": lambda args: [
        (args[0], args[2], False),
        (args[1], args[3], False),
    ],
    "os.remove": lambda args: [(args[0], args[1], False)],
    "os.rmdir": lambda args: [(args[0], args[1], False)],
    "os.chmod": lambda args: [(args[0], args[2], True)],
    "os.chown": lambda args: [(args[0], args[3], True)],
    "os.utime": lambda args: [(args[0], args[3], True)],
    "os.truncate": lambda args: [(args[0], None, True)],
}
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# The directory writes are confined to, while a writes_confined block runs.
_confined: list[str] = []
_escapes: list[str] = []
_hooked: list[bool] = []


def _opens_for_write(mode: object, flags: object) -> bool:
    """Return whether an open audit event's mode or flags can write."""
    if isinstance(mode, str):
        return any(letter in mode for letter in "wax+")
    return isinstance(flags, int) and bool(flags & _WRITE_FLAGS)


def _open_follows(flags: object) -> bool:
    """Return whether an open with these flags acts through a final link.

    O_NOFOLLOW refuses a final symlink, and O_CREAT with O_EXCL fails
    on one, so neither writes through it.
    """
    if not isinstance(flags, int):
        return True
    exclusive = os.O_CREAT | os.O_EXCL
    return not flags & os.O_NOFOLLOW and flags & exclusive != exclusive


def _resolve(path: object, dir_fd: object, follows: bool) -> list[str]:
    """Return where an audited path points.

    Links above the last component are always followed. The last is
    left as named, and when follows is set its resolved target is
    returned as well, so a write through a link to an outside file,
    even one removed afterwards, is seen.
    """
    if isinstance(path, int):
        return [os.path.realpath(f"/proc/self/fd/{path}")]
    base = os.getcwd()
    if isinstance(dir_fd, int) and dir_fd >= 0:
        try:
            base = os.readlink(f"/proc/self/fd/{dir_fd}")
        except OSError:
            return [f"<unresolved directory descriptor {dir_fd}>"]
    full = os.path.join(base, os.fsdecode(cast("str | bytes", path)))
    head, tail = os.path.split(full)
    if tail in ("", ".", ".."):
        return [os.path.realpath(full)]
    named = os.path.join(os.path.realpath(head), tail)
    return [named, os.path.realpath(named)] if follows else [named]


def _audit(event: str, args: tuple[object, ...]) -> None:
    """Refuse and record a write outside the confined directory."""
    if not _confined or event not in _WRITE_EVENTS:
        return
    allowed = _confined[-1]
    for path, dir_fd, follows in _WRITE_EVENTS[event](args):
        for target in _resolve(path, dir_fd, follows):
            if not (
                os.path.isabs(target)
                and os.path.commonpath([allowed, target]) == allowed
            ):
                _escapes.append(target)
                raise ContractViolation(
                    f"extraction wrote outside its destination: {event}"
                )


@contextmanager
def writes_confined(directory: Path) -> Generator[list[str]]:
    """Refuse writes outside directory in the block, and list each one.

    A Python audit hook sees every write through the standard library,
    wherever it lands, so a write above the scratch root, or over the
    input archive, is caught even when extraction refuses afterwards.
    The list catches a refusal that code under test swallowed.
    os.mkfifo and os.mknod raise no audit event, so the block replaces
    them, and their posix aliases, with versions that report each call.
    """
    if not _hooked:
        sys.addaudithook(_audit)
        _hooked.append(True)
    _escapes.clear()
    _confined.append(os.path.realpath(directory))
    escapes: list[str] = []
    try:
        with _node_calls_audited():
            yield escapes
    finally:
        _ = _confined.pop()
        escapes.extend(_escapes)
        _escapes.clear()


def _mkfifo(path: object, mode: int = 0o666, *, dir_fd: int | None = None) -> None:
    """Report an os.mkfifo call to _audit, then make the FIFO."""
    _audit("os.mkfifo", (path, mode, dir_fd))
    _ORIGINAL_NODE_CALLS["mkfifo"](path, mode, dir_fd=dir_fd)


def _mknod(
    path: object, mode: int = 0o600, device: int = 0, *, dir_fd: int | None = None
) -> None:
    """Report an os.mknod call to _audit, then make the node."""
    _audit("os.mknod", (path, mode, device, dir_fd))
    _ORIGINAL_NODE_CALLS["mknod"](path, mode, device, dir_fd=dir_fd)


_ORIGINAL_NODE_CALLS: dict[str, Callable[..., None]] = {
    name: getattr(os, name) for name in ("mkfifo", "mknod") if hasattr(os, name)
}
_AUDITED_NODE_CALLS: dict[str, Callable[..., None]] = {
    "mkfifo": _mkfifo,
    "mknod": _mknod,
}


@contextmanager
def _node_calls_audited() -> Generator[None]:
    """Route os.mkfifo and os.mknod through _audit within the block."""
    modules = [os]
    if os.name in sys.modules:
        modules.append(sys.modules[os.name])
    saved: list[tuple[ModuleType, str, Callable[..., None]]] = [
        (module, name, cast("Callable[..., None]", getattr(module, name)))
        for module in modules
        for name in _ORIGINAL_NODE_CALLS
        if hasattr(module, name)
    ]
    for module, name, _ in saved:
        setattr(module, name, _AUDITED_NODE_CALLS[name])
    try:
        yield
    finally:
        for module, name, original in saved:
            setattr(module, name, original)


def check_outcome(data: bytes, root: Path, refused: bool) -> None:
    """Check what extract_bundle left in root, given whether it refused."""
    require(
        set(os.listdir(root)) <= {ARCHIVE, DESTINATION},
        "extraction wrote beside its destination",
    )
    archive = root / ARCHIVE
    require(
        os.path.lexists(archive)
        and stat.S_ISREG(os.lstat(archive).st_mode)
        and archive.read_bytes() == data,
        "extraction replaced or changed its input archive",
    )
    found = walk_tree(root / DESTINATION)
    if refused:
        return
    # walk_tree reports an absent destination as an empty tree.
    require(
        os.path.lexists(root / DESTINATION),
        "a successful extraction created no destination directory",
    )
    expected = expected_tree(data)
    require(expected is not None, "an archive breaking the contract was extracted")
    files, directories = found
    expected_files, expected_directories = expected or ({}, set())
    require(files == expected_files, "extracted files differ from the archive's")
    require(
        directories == expected_directories,
        "extracted directories differ from the archive's",
    )


def walk_tree(
    destination: Path,
) -> tuple[dict[tuple[str, ...], bytes], set[tuple[str, ...]]]:
    """Return the files and directories under destination, checking each.

    Every node must be a regular file with one link, or a directory,
    with no access for group or others, inside the destination.
    """
    files: dict[tuple[str, ...], bytes] = {}
    directories: set[tuple[str, ...]] = set()
    if not os.path.lexists(destination):
        return files, directories
    real = os.path.realpath(destination)
    pending: list[tuple[str, ...]] = [()]
    while pending:
        parts = pending.pop()
        path = destination.joinpath(*parts)
        status = os.lstat(path)
        require(
            not stat.S_IMODE(status.st_mode) & 0o077,
            "an extracted node is not private",
        )
        require(
            os.path.realpath(path) == os.path.join(real, *parts),
            "an extracted node resolves outside the destination",
        )
        if stat.S_ISDIR(status.st_mode):
            require(len(parts) <= MAX_PATH_COMPONENTS, "an extracted path is too deep")
            if parts:
                directories.add(parts)
            pending.extend((*parts, name) for name in os.listdir(path))
            continue
        require(
            stat.S_ISREG(status.st_mode), "extraction created a link or special file"
        )
        require(status.st_nlink == 1, "extraction created a hard link")
        require(0 < len(parts) <= MAX_PATH_COMPONENTS, "an extracted path is too deep")
        require(status.st_size <= MAX_FILE_BYTES, "an extracted file is too large")
        files[parts] = path.read_bytes()
    require(
        sum(len(content) for content in files.values()) <= MAX_TOTAL_BYTES,
        "the extracted files are too large in total",
    )
    return files, directories


def plain_tar(data: bytes) -> bytes:
    """Decompress data as gzip, bzip2 or xz by its magic, if it has one."""
    if data[:6] == b"\xfd7zXZ\0":
        streams: list[bytes] = []
        rest = data
        while rest:
            # As unpack_xz does, detect each stream's format: XZ or LZMA-Alone.
            decoder = lzma.LZMADecompressor(lzma.FORMAT_AUTO)
            streams.append(decoder.decompress(rest))
            require(decoder.eof, "a truncated XZ stream was extracted")
            rest = decoder.unused_data.lstrip(b"\0")
        return b"".join(streams)
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as reader:
            return reader.read()
    if data[:3] == b"BZh":
        with bz2.BZ2File(io.BytesIO(data)) as reader:
            return reader.read()
    return data


def safe_parts(name: str) -> tuple[str, ...] | None:
    """Return a member name's path components, or None if it is unsafe."""
    pieces = name.split("/")
    if (
        name[:1] == "/"
        or "\\" in name
        or ".." in pieces
        or not name.isprintable()
        or len(name.encode("utf-8")) > MAX_PATH_BYTES
    ):
        return None
    parts = tuple(piece for piece in pieces if piece not in ("", "."))
    if len(parts) > MAX_PATH_COMPONENTS or any(
        part.strip() != part or len(part.encode("utf-8")) > 255 for part in parts
    ):
        return None
    return parts


def expected_tree(
    data: bytes,
) -> tuple[dict[tuple[str, ...], bytes], set[tuple[str, ...]]] | None:
    """Read the archive with tarfile alone; None if it breaks the contract."""
    files: dict[tuple[str, ...], bytes] = {}
    directories: set[tuple[str, ...]] = set()
    total = 0
    if len(data) > MAX_ARCHIVE_BYTES:
        return None
    payload = plain_tar(data)
    if len(payload) > MAX_ARCHIVE_BYTES:
        return None
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as tar:
        members = tar.getmembers()
        if len(members) > MAX_MEMBERS:
            return None
        for member in members:
            parts = safe_parts(member.name)
            # A PAX sparse member keeps REGTYPE, so its type alone passes.
            if member.type not in ALLOWED_TYPES or member.issparse() or parts is None:
                return None
            total += member.size
            if member.size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                return None
            if member.type == tarfile.DIRTYPE:
                if member.size:
                    return None
                directories.update(parts[:end] for end in range(1, len(parts) + 1))
                continue
            if not parts or parts in files:
                return None
            directories.update(parts[:end] for end in range(1, len(parts)))
            stream = tar.extractfile(member)
            require(stream is not None, "a regular member has no data")
            files[parts] = stream.read() if stream else b""
    return files, directories


def _tar(entries: list[tuple[tarfile.TarInfo, bytes]], fmt: int) -> bytes:
    """Build a tar holding entries, in the given tarfile format."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=fmt) as tar:
        for info, content in entries:
            info.size = len(content) if info.type != tarfile.DIRTYPE else info.size
            tar.addfile(info, io.BytesIO(content) if content else None)
    return output.getvalue()


def entry(
    name: str, content: bytes = b"", kind: bytes = tarfile.REGTYPE
) -> tuple[tarfile.TarInfo, bytes]:
    """Return a tar entry with fixed metadata."""
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = 0o644 if kind != tarfile.DIRTYPE else 0o755
    if kind == tarfile.SYMTYPE:
        info.linkname = "../outside"
    if kind == tarfile.LNKTYPE:
        info.linkname = "sigul/client.conf"
    return info, content


def tar_of(*entries: tuple[tarfile.TarInfo, bytes]) -> bytes:
    """Build a PAX tar, which carries names of any length."""
    return _tar(list(entries), tarfile.PAX_FORMAT)


def pax_sparse(name: str, content: bytes) -> tuple[tarfile.TarInfo, bytes]:
    """Return a PAX 0.1 sparse entry, which tar records as REGTYPE."""
    info, _ = entry(name, content)
    info.pax_headers = {
        "GNU.sparse.map": f"0,{len(content)}",
        "GNU.sparse.size": str(len(content)),
    }
    return info, content


def padded(data: bytes, size: int) -> bytes:
    """Pad a tar to size with zero bytes, which tarfile reads as its end."""
    return data + bytes(size - len(data))


def _gzip(data: bytes) -> bytes:
    """Compress reproducibly with gzip."""
    return gzip.compress(data, mtime=0)


def truncated_sparse_extension() -> bytes:
    """Return a GNU sparse header that promises a missing extension block."""
    header = bytearray(tarfile.TarInfo("sparse").tobuf(format=tarfile.GNU_FORMAT)[:512])
    header[156:157] = tarfile.GNUTYPE_SPARSE
    header[482] = 1  # isextended
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    return bytes(header)


def seeds() -> list[bytes]:
    """Return seed archives that reach each branch and each limit.

    tar_payload's branches are plain, gzip, bzip2 and xz, including
    concatenated xz streams with zero padding and an LZMA-Alone stream
    after an xz one, which unpack_xz also accepts. The limits are reached
    from both sides: MAX_MEMBERS, MAX_PATH_COMPONENTS, MAX_PATH_BYTES,
    MAX_FILE_BYTES, MAX_TOTAL_BYTES and, on the decompressed tar,
    MAX_ARCHIVE_BYTES. A seed over MAX_ARCHIVE_BYTES itself would make
    libFuzzer generate inputs that long, so the unit tests cover it.
    """
    bundle = tar_of(
        entry("sigul", kind=tarfile.DIRTYPE),
        entry("sigul/client.conf", b"[client]\nbridge-hostname: bridge\n"),
        entry("sigul/nss/cert9.db", b"\x00\x01nss\x02"),
        entry("./sigul/nss/key4.db", b"key"),
        entry("sigul/empty"),
    )
    half = len(bundle) // 2
    xz_streams = lzma.compress(bundle[:half]) + b"\0" * 4 + lzma.compress(bundle[half:])
    xz_then_alone = lzma.compress(bundle[:half]) + lzma.compress(
        bundle[half:], format=lzma.FORMAT_ALONE
    )
    deep = "/".join(["d"] * MAX_PATH_COMPONENTS)
    long_name = "/".join(["n" * 254, *["n" * 255] * 3, "f"])
    members = [entry(f"f{number}") for number in range(MAX_MEMBERS)]
    return [
        bundle,
        _gzip(bundle),
        bz2.compress(bundle),
        lzma.compress(bundle),
        xz_streams,
        xz_then_alone,
        bundle[:700],
        _gzip(bundle)[:-8],
        tar_of(entry("link", kind=tarfile.SYMTYPE)),
        tar_of(entry("sigul/client.conf", b"x"), entry("hard", kind=tarfile.LNKTYPE)),
        tar_of(entry("fifo", kind=tarfile.FIFOTYPE)),
        tar_of(entry("device", kind=tarfile.CHRTYPE)),
        tar_of(entry("sparse", b"s", kind=tarfile.GNUTYPE_SPARSE)),
        truncated_sparse_extension(),
        tar_of(pax_sparse("sparse", b"s")),
        tar_of(entry("contiguous", b"c", kind=tarfile.CONTTYPE)),
        tar_of(entry("../escape", b"x")),
        tar_of(entry("/etc/escape", b"x")),
        tar_of(entry("back\\slash", b"x")),
        tar_of(entry("tab\tname", b"x")),
        tar_of(entry(" padded/file", b"x")),
        tar_of(entry("same", b"1"), entry("./same", b"2")),
        tar_of(entry("clash", b"1"), entry("clash/file", b"2")),
        tar_of(entry("clash", kind=tarfile.DIRTYPE), entry("clash", b"2")),
        tar_of(entry(deep, b"x")),
        tar_of(entry(deep + "/d", b"x")),
        tar_of(entry(long_name, b"x")),
        tar_of(entry(long_name + "x", b"x")),
        tar_of(entry(".", kind=tarfile.DIRTYPE), entry("./", b"x")),
        _gzip(tar_of(*members)),
        _gzip(tar_of(*members, entry("one-too-many"))),
        _gzip(tar_of(entry("big", bytes(MAX_FILE_BYTES)))),
        _gzip(tar_of(entry("big", bytes(MAX_FILE_BYTES + 1)))),
        _gzip(
            tar_of(
                entry("a", bytes(MAX_FILE_BYTES)),
                entry("b", bytes(MAX_FILE_BYTES)),
                entry("c", b"x"),
            )
        ),
        _gzip(padded(tar_of(entry("a", b"a")), MAX_ARCHIVE_BYTES)),
        _gzip(padded(tar_of(entry("a", b"a")), MAX_ARCHIVE_BYTES + 1)),
        b"",
        b"not a tar",
    ]


def main() -> None:
    """Fuzz extract_bundle under Atheris."""
    import atheris  # pyright: ignore[reportMissingModuleSource]

    start_fuzzing(atheris, sys.argv, seeds(), test_one_input)


if __name__ == "__main__":
    main()
