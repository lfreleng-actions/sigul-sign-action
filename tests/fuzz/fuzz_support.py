# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Command-line handling and checks shared by the fuzz harnesses here.

Each harness imports Atheris itself, inside its own main(), so this
module and the harnesses import on any platform without it.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Protocol, cast


class Engine(Protocol):
    """The part of Atheris's interface the harnesses use."""

    def instrument_all(self) -> None:
        """Instrument every Python function loaded so far."""

    def Setup(  # noqa: N802
        self, args: list[str], test_one_input: Callable[[bytes], None]
    ) -> list[str]:
        """Parse libFuzzer's arguments and register the target."""
        return args

    def Fuzz(self) -> None:  # noqa: N802
        """Run libFuzzer; it exits the process when done."""


class ContractViolation(AssertionError):
    """The code under test broke the contract a harness checks."""


def require(condition: bool, message: str) -> None:
    """Raise ContractViolation unless condition holds, even under -O."""
    if not condition:
        raise ContractViolation(message)


def fuzz_arguments(argv: Sequence[str], seeds: Sequence[bytes]) -> list[str]:
    """Return argv for atheris.Setup, with a seed directory appended.

    A run that names an existing file replays the named files only. Any
    other run fuzzes, and the seeds go in a temporary directory after
    the directories given, so libFuzzer keeps new inputs in the first
    directory named, or in the seed directory when none is.
    """
    arguments = list(argv)
    if any(os.path.isfile(argument) for argument in arguments[1:]):
        return arguments
    directory = tempfile.mkdtemp(prefix="sigul-fuzz-seeds.")
    _ = atexit.register(shutil.rmtree, directory, True)
    for number, seed in enumerate(seeds):
        _ = Path(directory, f"seed-{number:03d}").write_bytes(seed)
    return [*arguments, directory]


def start_fuzzing(
    module: object,
    argv: Sequence[str],
    seeds: Sequence[bytes],
    test_one_input: Callable[[bytes], None],
) -> None:
    """Fuzz test_one_input with module, the harness's own Atheris import."""
    engine = cast(Engine, module)
    engine.instrument_all()
    _ = engine.Setup(fuzz_arguments(argv, seeds), test_one_input)
    engine.Fuzz()
