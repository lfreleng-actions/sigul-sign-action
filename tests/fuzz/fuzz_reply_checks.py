# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz the checks on what the Sigul client, server and gpg return.

The first byte of each input picks a target; the rest is its input.
Text targets decode bytes as capture_text does, as UTF-8 with
replacement, since that is the only way their input reaches them.

- tag_integrity.signature_error(original, signed), re-exported by
  git_tag: "Return '' for an unchanged tag plus one complete, nonempty
  armor block", and otherwise a reason. It never raises. The oracle
  parses the appended armor again, line by line, and expects the very
  reason the code gives.
- gpg_bundle.authenticated_status(status): "Require one authenticated
  plaintext, not just a successful GPG exit". True needs exactly one
  DECRYPTION_INFO naming an MDC or AEAD method, exactly one each of
  BEGIN_DECRYPTION, DECRYPTION_OKAY, END_DECRYPTION and PLAINTEXT, and
  none of the failure codes. A DECRYPTION_INFO naming neither method
  raises UnprotectedBundleError, the only exception allowed.
- public_key.check_armour(data): "Require one armoured public key
  block, and nothing around it". The only exception allowed is
  ActionError.
- public_key.fingerprints_from_colons(listing): "Return the primary
  key's fingerprint, then each subkey's, from gpg --with-colons output
  describing exactly one public key". The only exception allowed is
  ActionError; a listing with a sec or ssb record is refused.

Run from the repository root:

    python3 tests/fuzz/fuzz_reply_checks.py [libFuzzer options] [dir ...]
    python3 tests/fuzz/fuzz_reply_checks.py <input file> [...]
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING

REPOSITORY = Path(__file__).resolve().parents[2]
for _path in (REPOSITORY / "scripts", REPOSITORY):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from action_common import ActionError  # noqa: E402
from gpg_bundle import UnprotectedBundleError, authenticated_status  # noqa: E402
from public_key import check_armour, fingerprints_from_colons  # noqa: E402

from tests.fuzz.fuzz_support import require, start_fuzzing  # noqa: E402

if TYPE_CHECKING:
    # As in git_tag: the type checkers know the shared container helper
    # by this name, so it is not loaded twice under two names.
    from tag_integrity import signature_error
else:
    from container.tag_integrity import signature_error

SIGNATURE, STATUS, ARMOUR, COLONS = range(4)
# A SIGNATURE input with this bit set appends its second part to the
# first, so that the signed tag starts with the original.
APPEND = 0x80

BEGIN_SIGNATURE = b"-----BEGIN PGP SIGNATURE-----"
END_SIGNATURE = b"-----END PGP SIGNATURE-----"
NO_NEWLINE = "the original tag must end with a newline before signing"
CHANGED = "the signed tag changed the original payload"
INCOMPLETE = "the tag carries no complete appended PGP signature"
MALFORMED = "the appended PGP signature is empty or malformed"
_ARMOR_HEADER = re.compile(rb"[A-Za-z0-9-]+:[^\r\n]*")

UNPROTECTED = "unprotected"
REQUIRED_CODES = ("BEGIN_DECRYPTION", "DECRYPTION_OKAY", "END_DECRYPTION", "PLAINTEXT")
FAILURE_CODES = (
    "BADMDC",
    "ERRMDC",
    "DECRYPTION_FAILED",
    "FAILURE",
    "ERROR",
    "NODATA",
    "UNEXPECTED",
)

PUBLIC_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
PUBLIC_END = "-----END PGP PUBLIC KEY BLOCK-----"
# v4 fingerprints are 40 upper-case hex digits, v5 and v6 are 64.
_FINGERPRINT = re.compile(r"(?:[0-9A-F]{40}|[0-9A-F]{64})\Z")


def test_one_input(data: bytes) -> None:
    """Dispatch data to the target its first byte names."""
    if not data:
        return
    target, body = data[0] % 4, data[1:]
    if target == SIGNATURE:
        original, _, rest = body.partition(b"\0")
        signed = original + rest if data[0] & APPEND else rest
        check_signature(original, signed, signature_error(original, signed))
    elif target == STATUS:
        status = body.decode("utf-8", "replace")
        try:
            verdict: bool | str = authenticated_status(status)
        except UnprotectedBundleError:
            verdict = UNPROTECTED
        check_status(status, verdict)
    elif target == ARMOUR:
        try:
            check_armour(body)
        except ActionError:
            check_armour_verdict(body, accepted=False)
        else:
            check_armour_verdict(body, accepted=True)
    else:
        listing = body.decode("utf-8", "replace")
        try:
            result: list[str] | None = fingerprints_from_colons(listing)
        except ActionError:
            result = None
        check_fingerprints(listing, result)


def armor_payload(block: bytes) -> bytes | None:
    """Return the payload of block if it is exactly one armor block.

    The block is the BEGIN line, header lines, a blank line, a payload
    of at least one byte and the END line, each line ending in LF or
    CRLF, with only the final line break optional.
    """
    if block.endswith(b"\n"):
        block = block[:-2] if block.endswith(b"\r\n") else block[:-1]
    if not block.endswith(b"\n" + END_SIGNATURE):
        return None
    inner = block[: -len(END_SIGNATURE) - 1]
    for opening in (BEGIN_SIGNATURE + b"\n", BEGIN_SIGNATURE + b"\r\n"):
        if inner.startswith(opening):
            position = len(opening)
            break
    else:
        return None
    while True:
        newline = inner.find(b"\n", position)
        if newline < 0:
            return None
        line = inner[position:newline]
        line = line[:-1] if line.endswith(b"\r") else line
        position = newline + 1
        if not line:
            break
        if not _ARMOR_HEADER.fullmatch(line):
            return None
    payload = inner[position:]
    # The shortest payload wins, so a final CR belongs to the line break.
    if len(payload) > 1 and payload.endswith(b"\r"):
        payload = payload[:-1]
    return payload or None


def expected_signature_reason(original: bytes, signed: bytes) -> str:
    """Return the reason signature_error documents for these bytes."""
    if original[-1:] != b"\n":
        return NO_NEWLINE
    if signed[: len(original)] != original:
        return CHANGED
    payload = armor_payload(signed[len(original) :])
    if payload is None:
        return INCOMPLETE
    blank = all(byte in b" \t\n\r\x0b\x0c" for byte in payload)
    if blank or BEGIN_SIGNATURE in payload or END_SIGNATURE in payload:
        return MALFORMED
    return ""


def check_signature(original: bytes, signed: bytes, reason: object) -> None:
    """Check signature_error's reason for original and signed."""
    require(type(reason) is str, "signature_error did not return a str")
    require(
        reason == expected_signature_reason(original, signed),
        f"signature_error returned {reason!r} for {original!r}, {signed!r}",
    )


def expected_status(status: str) -> bool | str:
    """Return True, False or UNPROTECTED, as gpg's status lines require."""
    records = [
        line[len("[GNUPG:] ") :].split()
        for line in status.splitlines()
        if line[: len("[GNUPG:] ")] == "[GNUPG:] "
    ]
    codes = Counter(record[0] for record in records if record)
    info = [record[1:] for record in records if record[:1] == ["DECRYPTION_INFO"]]
    if codes["DECRYPTION_INFO"] != 1 or len(info[0]) not in (2, 3, 4):
        return False
    try:
        values = [int(field) for field in info[0]]
    except ValueError:
        return False
    aead = values[2] if len(values) > 2 else 0
    if values[0] == 0 and aead == 0:
        return UNPROTECTED
    if any(value < 0 for value in values) or values[3:] not in ([], [0]):
        return False
    if any(codes[code] for code in FAILURE_CODES):
        return False
    return all(codes[code] == 1 for code in REQUIRED_CODES)


def check_status(status: str, verdict: object) -> None:
    """Check authenticated_status's verdict on status."""
    expected = expected_status(status)
    require(
        type(verdict) is type(expected) and verdict == expected,
        f"authenticated_status gave {verdict!r}, not {expected!r}, for {status!r}",
    )


def armour_holds(data: bytes) -> bool:
    """Return whether data is one armoured public key block alone.

    Whitespace may surround it and end its lines; a line inside it
    may not start a new armour line.
    """
    if not data.isascii():
        return False
    lines = data.decode("ascii").splitlines()
    start = next((i for i, line in enumerate(lines) if line.strip()), len(lines))
    end = len(lines)
    while end > start and not lines[end - 1].strip():
        end -= 1
    lines = lines[start:end]
    return (
        len(lines) >= 3
        and lines[0].strip() == PUBLIC_BEGIN
        and lines[-1].rstrip() == PUBLIC_END
        and not any(line.startswith("-----") for line in lines[1:-1])
    )


def check_armour_verdict(data: bytes, accepted: bool) -> None:
    """Check that check_armour accepted data exactly when it holds."""
    require(
        accepted == armour_holds(data),
        f"check_armour {'accepted' if accepted else 'refused'} {data!r}",
    )


def expected_fingerprints(listing: str) -> list[str] | None:
    """Return the fingerprints for one public key, or None to refuse.

    Each pub or sub record starts a key, the first a pub and the rest
    subs. A key's fingerprint is field 10 of the first fpr record after
    it and before the next key.
    """
    records = [line.split(":") for line in listing.splitlines()]
    if any(record[0] in ("sec", "ssb") for record in records):
        return None
    starts = [
        index for index, record in enumerate(records) if record[0] in ("pub", "sub")
    ]
    kinds = [records[index][0] for index in starts]
    if not kinds or kinds != ["pub"] + ["sub"] * (len(kinds) - 1):
        return None
    fingerprints: list[str] = []
    for start, end in zip(starts, [*starts[1:], len(records)], strict=True):
        fpr = next(
            (record for record in records[start:end] if record[0] == "fpr"), None
        )
        if fpr is None:
            return None
        value = fpr[9].upper() if len(fpr) > 9 else ""
        if not _FINGERPRINT.match(value):
            return None
        fingerprints.append(value)
    return fingerprints


def check_fingerprints(listing: str, result: object) -> None:
    """Check fingerprints_from_colons's result, None for a refusal."""
    require(
        result is None or (type(result) is list and len(result) > 0),
        "fingerprints_from_colons returned no fingerprints",
    )
    require(
        result == expected_fingerprints(listing),
        f"fingerprints_from_colons gave {result!r} for {listing!r}",
    )


def _signed(original: bytes, armor: bytes) -> bytes:
    """Return a SIGNATURE input whose signed tag appends armor."""
    return bytes([SIGNATURE | APPEND]) + original + b"\0" + armor


TAG = b"object 0123\ntype commit\ntag v1\ntagger T <t@example.org> 0 +0000\n\nv1\n"
ARMOR = b"-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEE\n=abcd\n-----END PGP SIGNATURE-----\n"
STATUS_OK = (
    "[GNUPG:] NEWSIG\n[GNUPG:] DECRYPTION_INFO 2 9 0\n[GNUPG:] BEGIN_DECRYPTION\n"
    "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n[GNUPG:] PLAINTEXT 62 0 \n"
    "[GNUPG:] END_DECRYPTION\n"
)
PUBLIC_KEY = f"{PUBLIC_BEGIN}\n\nmQENBGF\n=abcd\n{PUBLIC_END}\n"
COLONS_OK = (
    "pub:-:3072:1:0123456789ABCDEF:0:::-:::scESC::::::23::0:\n"
    "fpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\n"
    "uid:-::::0::ABCD::Test <t@example.org>::::::::::0:\n"
    "sub:-:3072:1:FEDCBA9876543210:0:::::e::::::23:\n"
    f"fpr:::::::::{'ab' * 32}:\n"
)


def seeds() -> list[bytes]:
    """Return inputs for each target, accepted and refused."""
    status = bytes([STATUS])
    armour = bytes([ARMOUR])
    colons = bytes([COLONS])
    return [
        _signed(TAG, ARMOR),
        _signed(TAG, ARMOR.replace(b"\n", b"\r\n")),
        _signed(
            TAG,
            ARMOR.replace(
                b"-----BEGIN PGP SIGNATURE-----\n",
                b"-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG v2\nComment: x\n",
            ),
        ),
        _signed(TAG, ARMOR[:-1]),
        _signed(TAG, ARMOR + ARMOR),
        _signed(
            TAG, b"-----BEGIN PGP SIGNATURE-----\n\n \n-----END PGP SIGNATURE-----\n"
        ),
        _signed(
            TAG, b"-----BEGIN PGP SIGNATURE-----\n\n\r\n-----END PGP SIGNATURE-----"
        ),
        _signed(TAG, ARMOR[:40]),
        _signed(TAG.rstrip(b"\n"), ARMOR),
        bytes([SIGNATURE]) + TAG + b"\0" + TAG.replace(b"v1", b"v2") + ARMOR,
        status + STATUS_OK.encode(),
        status + STATUS_OK.replace("2 9 0", "0 9 0").encode(),
        status + STATUS_OK.replace("2 9 0", "0 9 2").encode(),
        status + STATUS_OK.replace("2 9 0", "2 9 0 0").encode(),
        status + STATUS_OK.replace("2 9 0", "2 9 0 1").encode(),
        status + STATUS_OK.replace("2 9 0", "2 x").encode(),
        status + (STATUS_OK + "[GNUPG:] PLAINTEXT 62 0\n").encode(),
        status + (STATUS_OK + "[GNUPG:] BADMDC\n").encode(),
        status + STATUS_OK.replace("[GNUPG:] DECRYPTION_OKAY\n", "").encode(),
        armour + PUBLIC_KEY.encode(),
        armour + b"  \r\n" + PUBLIC_KEY.encode() + b"\t\n",
        armour + (PUBLIC_KEY + PUBLIC_KEY).encode(),
        armour
        + PUBLIC_KEY.replace(
            "mQENBGF", "-----BEGIN PGP PRIVATE KEY BLOCK-----"
        ).encode(),
        armour + b"\xff" + PUBLIC_KEY.encode(),
        armour + f"{PUBLIC_BEGIN}\n{PUBLIC_END}\n".encode(),
        colons + COLONS_OK.encode(),
        colons + COLONS_OK.replace("ab" * 32, "AB" * 20).encode(),
        colons + COLONS_OK.replace("ab" * 32, "AB" * 21).encode(),
        colons + COLONS_OK.replace("pub:", "sec:").encode(),
        colons + COLONS_OK.replace("sub:", "ssb:").encode(),
        colons + (COLONS_OK + COLONS_OK).encode(),
        colons + COLONS_OK.split("sub:")[0].replace("fpr:", "uat:").encode(),
        colons + b"sub:-:3072:1\nfpr:::::::::" + b"AB" * 20 + b":\n",
    ]


def main() -> None:
    """Fuzz the reply checks under Atheris."""
    import atheris  # pyright: ignore[reportMissingModuleSource]

    start_fuzzing(atheris, sys.argv, seeds(), test_one_input)


if __name__ == "__main__":
    main()
