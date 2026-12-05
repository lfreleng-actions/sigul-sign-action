# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Replay the fuzz harnesses' seeds, and check each oracle can fail.

The harnesses under tests/fuzz/ run under Atheris, which the unit tests do
not need: these tests import them as modules and drive their
test_one_input and oracle functions directly.
"""

from __future__ import annotations

import gzip
import itertools
import os
import stat
import subprocess
import tarfile
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from action_common import ActionError, Messages
from client_image import HostEntry, Image
from credential_archive import MAX_ARCHIVE_BYTES, extract_bundle

from tests.fuzz import fuzz_credential_archive as archive
from tests.fuzz import fuzz_image_inputs as image
from tests.fuzz import fuzz_reply_checks as reply
from tests.fuzz.fuzz_support import ContractViolation, fuzz_arguments
from tests.helpers import REPOSITORY, scratch

HARNESSES: tuple[
    tuple[str, Callable[[], list[bytes]], Callable[[bytes], None]], ...
] = (
    ("archive", archive.seeds, archive.test_one_input),
    ("reply", reply.seeds, reply.test_one_input),
    ("image", image.seeds, image.test_one_input),
)
DIGEST = "sha256:" + "0123456789abcdef" * 4


class SeedReplayTests(unittest.TestCase):
    """Every seed passes its harness's oracles."""

    def test_seeds_replay(self) -> None:
        for name, seeds, test_one_input in HARNESSES:
            for number, seed in enumerate(seeds()):
                with self.subTest(harness=name, seed=number):
                    test_one_input(seed)

    def test_seed_directory_is_appended(self) -> None:
        arguments = fuzz_arguments(["harness", "-runs=0"], [b"a", b"b"])
        self.assertEqual(arguments[:2], ["harness", "-runs=0"])
        directory = Path(arguments[2])
        self.assertEqual(
            sorted(path.read_bytes() for path in directory.iterdir()), [b"a", b"b"]
        )

    def test_named_file_is_replayed_alone(self) -> None:
        path = scratch(self) / "input"
        _ = path.write_bytes(b"x")
        argv = ["harness", str(path)]
        self.assertEqual(fuzz_arguments(argv, [b"a"]), argv)

    def test_only_harnesses_import_the_engine(self) -> None:
        text = "import " + "atheris"
        listed = subprocess.run(
            [
                "git",
                "ls-files",
                "-z",
                "--cached",
                "*.py",
            ],
            cwd=REPOSITORY,
            capture_output=True,
            check=True,
        ).stdout.decode()
        importers = sorted(
            name
            for name in listed.split("\0")
            if name and text in (REPOSITORY / name).read_text(encoding="utf-8")
        )
        self.assertEqual(
            importers,
            [
                "tests/fuzz/fuzz_credential_archive.py",
                "tests/fuzz/fuzz_image_inputs.py",
                "tests/fuzz/fuzz_reply_checks.py",
            ],
        )


class ArchiveOracleTests(unittest.TestCase):
    """check_outcome flags each breach of the extraction contract."""

    def extracted(self, *entries: tuple[tarfile.TarInfo, bytes]) -> tuple[bytes, Path]:
        data = archive.tar_of(*entries)
        root = scratch(self)
        _ = (root / archive.ARCHIVE).write_bytes(data)
        extract_bundle(root / archive.ARCHIVE, root / archive.DESTINATION)
        archive.check_outcome(data, root, refused=False)
        return data, root

    def test_accepts_faithful_extraction(self) -> None:
        _ = self.extracted(archive.entry("sigul/client.conf", b"conf"))

    def test_flags_changed_content(self) -> None:
        data, root = self.extracted(archive.entry("sigul/client.conf", b"conf"))
        _ = (root / archive.DESTINATION / "sigul" / "client.conf").write_bytes(b"other")
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=False)

    def test_flags_extra_file(self) -> None:
        data, root = self.extracted(archive.entry("a", b"a"))
        extra = root / archive.DESTINATION / "b"
        _ = extra.write_bytes(b"b")
        extra.chmod(0o600)
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=False)

    def test_flags_public_mode(self) -> None:
        data, root = self.extracted(archive.entry("a", b"a"))
        (root / archive.DESTINATION / "a").chmod(0o644)
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=True)

    def test_flags_symlink(self) -> None:
        data, root = self.extracted(archive.entry("a", b"a"))
        (root / archive.DESTINATION / "link").symlink_to("a")
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=True)

    def test_flags_symlink_leaving_destination(self) -> None:
        data, root = self.extracted(archive.entry("a", b"a"))
        os.chmod(root, 0o700)
        (root / archive.DESTINATION / "up").symlink_to("..", target_is_directory=True)
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=True)

    def test_flags_hard_link(self) -> None:
        data, root = self.extracted(archive.entry("a", b"a"))
        os.link(root / archive.DESTINATION / "a", root / archive.DESTINATION / "b")
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=True)

    def test_flags_write_beside_destination(self) -> None:
        data, root = self.extracted(archive.entry("a", b"a"))
        _ = (root / "stray").write_bytes(b"")
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=True)

    def faithful(self, data: bytes, files: dict[str, bytes]) -> Path:
        """Return a root holding data and the tree extracting it would leave."""
        root = scratch(self)
        _ = (root / archive.ARCHIVE).write_bytes(data)
        (root / archive.DESTINATION).mkdir(mode=0o700)
        for name, content in files.items():
            path = root / archive.DESTINATION / name
            _ = path.write_bytes(content)
            path.chmod(0o600)
        return root

    def test_flags_accepted_sparse_archive(self) -> None:
        data = archive.tar_of(archive.pax_sparse("sparse", b"s"))
        root = self.faithful(data, {"sparse": b"s"})
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=False)

    def test_flags_accepted_oversized_tar(self) -> None:
        tar = archive.tar_of(archive.entry("a", b"a"))
        within = gzip.compress(archive.padded(tar, MAX_ARCHIVE_BYTES), mtime=0)
        archive.check_outcome(within, self.faithful(within, {"a": b"a"}), False)
        for data in (
            gzip.compress(archive.padded(tar, MAX_ARCHIVE_BYTES + 1), mtime=0),
            archive.padded(tar, MAX_ARCHIVE_BYTES + 1),
        ):
            root = self.faithful(data, {"a": b"a"})
            with self.subTest(size=len(data)), self.assertRaises(ContractViolation):
                archive.check_outcome(data, root, refused=False)

    def test_flags_absent_destination(self) -> None:
        data = archive.tar_of(archive.entry(".", kind=tarfile.DIRTYPE))
        root = self.faithful(data, {})
        archive.check_outcome(data, root, refused=False)
        (root / archive.DESTINATION).rmdir()
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=False)

    def test_flags_changed_archive(self) -> None:
        data = archive.tar_of(archive.entry("a", b"a"))
        root = self.faithful(data, {"a": b"a"})
        _ = (root / archive.ARCHIVE).write_bytes(b"overwritten")
        for refused in (False, True):
            with self.subTest(refused=refused), self.assertRaises(ContractViolation):
                archive.check_outcome(data, root, refused)

    def test_flags_write_outside_destination(self) -> None:
        escape = Path(tempfile.gettempdir(), f"sigul-fuzz-escape-{os.getpid()}")
        self.addCleanup(escape.unlink, missing_ok=True)
        data = archive.tar_of(archive.entry("a", b"a"))
        # test_one_input's root sits directly in the temporary directory.
        for target in (f"../../{escape.name}", f"../{archive.ARCHIVE}"):
            for refuse in (False, True):
                fake = escaping_extraction(target, refuse)
                with (
                    self.subTest(target=target, refuse=refuse),
                    mock.patch.object(archive, "extract_bundle", fake),
                    self.assertRaises(ContractViolation),
                ):
                    archive.test_one_input(data)
        self.assertFalse(escape.exists())

    def test_flags_write_through_transient_link(self) -> None:
        outside = Path(tempfile.gettempdir(), f"sigul-fuzz-outside-{os.getpid()}")
        _ = outside.write_bytes(b"original")
        self.addCleanup(outside.unlink, missing_ok=True)
        data = archive.tar_of(archive.entry("a", b"a"))
        for hard, refuse in itertools.product((False, True), repeat=2):
            fake = linking_extraction(outside, hard, refuse)
            with (
                self.subTest(hard=hard, refuse=refuse),
                mock.patch.object(archive, "extract_bundle", fake),
                self.assertRaises(ContractViolation),
            ):
                archive.test_one_input(data)
        self.assertEqual(outside.read_bytes(), b"original")

    def test_flags_node_outside_destination(self) -> None:
        escape = Path(tempfile.gettempdir(), f"sigul-fuzz-node-{os.getpid()}")
        self.addCleanup(escape.unlink, missing_ok=True)
        data = archive.tar_of(archive.entry("a", b"a"))
        # test_one_input's root sits directly in the temporary directory.
        target = f"../../{escape.name}"
        makers: dict[str, Callable[[Path], None]] = {
            "mkfifo": lambda path: os.mkfifo(path, 0o600),
            "mknod": lambda path: os.mknod(path, 0o600 | stat.S_IFREG),
        }
        originals = (os.mkfifo, os.mknod)
        for (name, make), refuse in itertools.product(makers.items(), (False, True)):
            fake = node_extraction(target, make, refuse)
            with (
                self.subTest(call=name, refuse=refuse),
                mock.patch.object(archive, "extract_bundle", fake),
                self.assertRaises(ContractViolation),
            ):
                archive.test_one_input(data)
            self.assertFalse(os.path.lexists(escape))
        self.assertEqual((os.mkfifo, os.mknod), originals)

    def test_flags_accepted_link_archive(self) -> None:
        data = archive.tar_of(archive.entry("link", kind=tarfile.SYMTYPE))
        root = self.faithful(data, {})
        with self.assertRaises(ContractViolation):
            archive.check_outcome(data, root, refused=False)


def linking_extraction(
    outside: Path, hard: bool, refuse: bool
) -> Callable[[Path, Path], None]:
    """Return an extract_bundle that writes outside through a removed link.

    It extracts the one-file archive faithfully, then links a name in
    its destination to outside, by a hard link if hard is set and by a
    symlink otherwise, writes through the link, swallowing the
    refusal, and removes the link, so the final tree holds no trace of
    it. It then returns or, if refuse is set, raises ActionError.
    """

    def extract(_archive: Path, destination: Path) -> None:
        destination.mkdir(mode=0o700)
        member = destination / "a"
        _ = member.write_bytes(b"a")
        member.chmod(0o600)
        link = destination / "link"
        try:
            if hard:
                link.hardlink_to(outside)
            else:
                link.symlink_to(outside)
            _ = link.write_bytes(b"escaped")
        except ContractViolation:
            pass
        link.unlink(missing_ok=True)
        if refuse:
            raise ActionError("refused")

    return extract


def escaping_extraction(target: str, refuse: bool) -> Callable[[Path, Path], None]:
    """Return an extract_bundle that writes target, relative to its destination.

    It swallows the refusal, as code catching every exception would, then
    returns or, if refuse is set, raises ActionError.
    """

    def extract(_archive: Path, destination: Path) -> None:
        destination.mkdir(mode=0o700)
        try:
            _ = destination.joinpath(target).write_bytes(b"escaped")
        except ContractViolation:
            pass
        if refuse:
            raise ActionError("refused")

    return extract


def node_extraction(
    target: str, make: Callable[[Path], None], refuse: bool
) -> Callable[[Path, Path], None]:
    """Return an extract_bundle that makes a node at target with make.

    target is relative to its destination. It swallows the refusal, then
    returns or, if refuse is set, raises ActionError.
    """

    def extract(_archive: Path, destination: Path) -> None:
        destination.mkdir(mode=0o700)
        try:
            make(destination.joinpath(target))
        except ContractViolation:
            pass
        if refuse:
            raise ActionError("refused")

    return extract


class ReplyOracleTests(unittest.TestCase):
    """The reply oracles flag wrong answers."""

    def test_signature_reason(self) -> None:
        signed = reply.TAG + reply.ARMOR
        reply.check_signature(reply.TAG, signed, "")
        for wrong in (reply.CHANGED, None, b""):
            with self.subTest(wrong=wrong), self.assertRaises(ContractViolation):
                reply.check_signature(reply.TAG, signed, wrong)
        with self.assertRaises(ContractViolation):
            reply.check_signature(reply.TAG, reply.TAG, "")

    def test_status_verdict(self) -> None:
        reply.check_status(reply.STATUS_OK, True)
        for wrong in (False, 1, reply.UNPROTECTED):
            with self.subTest(wrong=wrong), self.assertRaises(ContractViolation):
                reply.check_status(reply.STATUS_OK, wrong)
        unprotected = reply.STATUS_OK.replace(
            "DECRYPTION_INFO 2 9 0", "DECRYPTION_INFO 0 9 0"
        )
        reply.check_status(unprotected, reply.UNPROTECTED)
        with self.assertRaises(ContractViolation):
            reply.check_status(unprotected, False)

    def test_armour_verdict(self) -> None:
        key = reply.PUBLIC_KEY.encode()
        reply.check_armour_verdict(key, accepted=True)
        with self.assertRaises(ContractViolation):
            reply.check_armour_verdict(key, accepted=False)
        with self.assertRaises(ContractViolation):
            reply.check_armour_verdict(key + key, accepted=True)

    def test_fingerprints(self) -> None:
        listing = reply.COLONS_OK
        expected = ["0123456789ABCDEF0123456789ABCDEF01234567", "AB" * 32]
        reply.check_fingerprints(listing, expected)
        for wrong in (expected[:1], expected[::-1], [], None, tuple(expected)):
            with self.subTest(wrong=wrong), self.assertRaises(ContractViolation):
                reply.check_fingerprints(listing, wrong)
        with self.assertRaises(ContractViolation):
            reply.check_fingerprints("sec:" + listing, expected)


class ImageOracleTests(unittest.TestCase):
    """The image oracles flag wrong answers."""

    def test_split(self) -> None:
        image.check_split("host:5000/a:v1@" + DIGEST, ("host:5000/a", "v1", DIGEST))
        for wrong in (("host", "5000/a:v1", DIGEST), ["host:5000/a", "v1", DIGEST]):
            with self.subTest(wrong=wrong), self.assertRaises(ContractViolation):
                image.check_split("host:5000/a:v1@" + DIGEST, wrong)

    def test_bespoke(self) -> None:
        good = Image("ghcr.io/a/b:v1", "bespoke", False)
        image.check_bespoke("ghcr.io/a/b", "v1", "", good)
        wrong = (
            None,
            Image("ghcr.io/a/b:v2", "bespoke", False),
            Image("ghcr.io/a/b:v1", "bespoke", True),
            Image("ghcr.io/a/b:v1", "pinned", False),
            "ghcr.io/a/b:v1",
        )
        for built in wrong:
            with self.subTest(built=built), self.assertRaises(ContractViolation):
                image.check_bespoke("ghcr.io/a/b", "v1", "", built)
        newline = Image("foo:v1\n@" + DIGEST, "bespoke", True)
        with self.assertRaises(ContractViolation):
            image.check_bespoke("foo:v1\n", "", DIGEST, newline)

    def test_bridge(self) -> None:
        image.check_bridge(" Sigul.Example.ORG.:0443 ", "sigul.example.org:443")
        for wrong in ("Sigul.Example.ORG.:0443", "sigul.example.org:0443", None, ""):
            with self.subTest(wrong=wrong), self.assertRaises(ContractViolation):
                image.check_bridge(" Sigul.Example.ORG.:0443 ", wrong)
        image.check_bridge("host", None)
        with self.assertRaises(ContractViolation):
            image.check_bridge("host", "host:0")

    def test_hosts(self) -> None:
        entry = HostEntry("sigul.example.org", "2001:db8::1")
        image.check_hosts(
            "true", "2001:DB8::1", "sigul.example.org", "", (entry,), Messages()
        )
        long_form = HostEntry("sigul.example.org", "2001:DB8::1")
        wrong = ((long_form,), (), None, (entry, entry))
        for hosts in wrong:
            with self.subTest(hosts=hosts), self.assertRaises(ContractViolation):
                image.check_hosts(
                    "true", "2001:DB8::1", "sigul.example.org", "", hosts, Messages()
                )
        noted = Messages(notices=["ignored"])
        image.check_hosts("false", "192.0.2.1", "a", "", (), noted)
        with self.assertRaises(ContractViolation):
            image.check_hosts("false", "192.0.2.1", "a", "", (), Messages())
        with self.assertRaises(ContractViolation):
            image.check_hosts("auto", "bad", "a", "legacy", (), Messages())


if __name__ == "__main__":
    _ = unittest.main()
