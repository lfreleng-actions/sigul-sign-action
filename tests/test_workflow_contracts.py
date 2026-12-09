# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Run workflow assertion steps in isolation, never the credentialed action."""

from __future__ import annotations

import base64
import json
import re
import socket
import subprocess
import textwrap
import unittest
from collections.abc import Callable
from functools import cached_property
from pathlib import Path
from typing import cast

from tests.helpers import REPOSITORY, scratch


def workflow_steps(filename: str, job: str | None = None) -> list[str]:
    """Read the workflows' six-space-indented steps without a YAML dependency.

    Given a job, read only that job's steps, so jobs may share step names.
    """
    source = (REPOSITORY / ".github" / "workflows" / filename).read_text()
    if job is not None:
        found = re.search(rf"(?ms)^  {re.escape(job)}:\n(.*?)(?=^  \S|\Z)", source)
        if found is None:
            raise ValueError(f"Expected a job named {job!r} in {filename}")
        source = found[1]
    return re.split(r"(?m)^      - ", source)[1:]


def named_step(steps: list[str], name: str) -> str:
    """Require a unique named step, so a renamed/missing assertion fails loudly."""
    matches = [
        step
        for step in steps
        if step.splitlines()[0].removeprefix("name: ").strip("\"'") == name
    ]
    if len(matches) != 1:
        raise ValueError(f"Expected one workflow step named {name!r}")
    return matches[0]


def shell_body(step: str) -> str:
    """Extract only a literal run block, leaving GitHub expressions unevaluated."""
    found = re.search(r"(?m)^        run: \|\n((?:          .*\n|\n)+)", step)
    if found is None or "${{" in found[1]:
        raise ValueError("Expected a literal shell step with inputs passed via env")
    return textwrap.dedent(found[1])


def step_condition(step: str) -> str:
    """A step's if: expression, folded onto one line as YAML reads it."""
    found = re.search(r"(?m)^        if: (>-\n(?:          .*\n)+|.*\n)", step)
    if found is None:
        return ""
    return " ".join(found[1].removeprefix(">-").split())


# Extract at collection time so a broken harness cannot become an expected failure.
LIVE_STEPS = workflow_steps("live-signing.yaml", "live")
VERIFY_STEP = named_step(LIVE_STEPS, "Verify the signature")
VERIFY_SCRIPT = shell_body(VERIFY_STEP)
VALIDATION_STEP = named_step(
    workflow_steps("testing.yaml"), "Assert it failed during validation"
)
VALIDATION_SCRIPT = shell_body(VALIDATION_STEP)

# The readiness guard every live step after the readiness check carries.
READY = "steps.ready.outputs.ready == 'true'"
# What sets a project's later steps on the 1Password path.
OP_SOURCE = "vars.SIGUL_OP_VAULT != ''"

# Modern-stack bridges named after the project they serve.
PROJECT_BRIDGES = (
    "sigul-bridge.onap.org",
    "sigul-bridge.opendaylight.org",
    "sigul-bridge.o-ran-sc.org",
)

# Functions intercept every external-service/credential command in these steps.
# No real Docker, Git or GPG is invoked, and mktemp stays inside the test fixture.
STUBS = r"""
docker() {
    [ "$*" = 'image ls -q --no-trunc' ] || return 99
    printf '%s\n' 'sha256:cached-image'
}
gpg() {
    printf 'gpg %s\n' "$*" >> "$COMMAND_LOG"
    case " $* " in
        *' --import '*) cat >/dev/null; return "$IMPORT_STATUS" ;;
        *' --verify '*) return "$VERIFY_STATUS" ;;
        *' --list-keys '*) printf '%s' "$KEY_LISTING" ;;
        *) return 99 ;;
    esac
}
git() {
    printf 'git %s\n' "$*" >> "$COMMAND_LOG"
    case "$1" in
        cat-file) printf '%s\n' '-----BEGIN PGP SIGNATURE-----' ;;
        verify-tag) return "$VERIFY_STATUS" ;;
        *) return 99 ;;
    esac
}
mktemp() { printf '%s\n' "$HOME/gnupg"; }
"""


class WorkflowShellTests(unittest.TestCase):
    @cached_property
    def root(self) -> Path:
        root = scratch(self)
        (root / "gnupg").mkdir()
        return root

    def shell(self, script: str, **env: str) -> subprocess.CompletedProcess[str]:
        """Use a clean environment; never inherit credentials or BASH_ENV."""
        done = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-c", STUBS + script],
            cwd=self.root,
            env={
                "PATH": "/usr/bin:/bin",
                "HOME": str(self.root),
                "RUNNER_TEMP": str(self.root),
                "GITHUB_STEP_SUMMARY": str(self.root / "summary"),
                "COMMAND_LOG": str(self.root / "commands"),
                "IMPORT_STATUS": "0",
                "VERIFY_STATUS": "0",
                "KEY_LISTING": "",
                **env,
            },
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        # Cleanup failures are outside expectedFailure: a broken stub or missing
        # command must not masquerade as a reproduced workflow bug.
        self.addCleanup(
            self.assertNotIn, done.returncode, (99, 126, 127), done.stdout + done.stderr
        )
        return done


class LiveVerificationTests(WorkflowShellTests):
    def verify(
        self,
        operation: str,
        signature: str = "not a PGP signature\n",
        **env: str,
    ) -> subprocess.CompletedProcess[str]:
        _ = (self.root / "payload.txt").write_text("synthetic payload\n")
        _ = (self.root / "payload.txt.asc").write_text(signature)
        return self.shell(
            VERIFY_SCRIPT,
            OPERATION=operation,
            OBJECT="payload.txt",
            **{"PUBLIC_KEY": "synthetic expected public key", **env},
        )

    def test_data_verification_requires_an_expected_key(self) -> None:
        done = self.verify("sign-data", PUBLIC_KEY="")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)

    def test_tag_verification_requires_an_expected_key(self) -> None:
        done = self.verify("sign-git-tag", PUBLIC_KEY="")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)

    def test_expected_key_is_required_before_credentials_are_used(self) -> None:
        unpack = LIVE_STEPS.index(named_step(LIVE_STEPS, "Unpack Sigul credentials"))
        gates = [
            step
            for step in LIVE_STEPS[:unpack]
            if re.search(r"(?m)^          PUBLIC_KEY:.*vars\.SIGUL_PUBLIC_KEY", step)
        ]
        self.assertTrue(gates, "No expected-public-key gate precedes the credentials")
        for step in gates:
            self.assertEqual(
                step_condition(step), f"${{{{ {READY} && env.MODE != 'dry-run' }}}}"
            )
            self.assertNotIn("secrets.", step)
            for mode in ("connection-test", "signing"):
                with self.subTest(mode=mode):
                    done = self.shell(shell_body(step), PUBLIC_KEY="", MODE=mode)
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    done = self.shell(
                        shell_body(step),
                        PUBLIC_KEY="synthetic expected public key",
                        MODE=mode,
                    )
                    self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_dry_runs_do_not_require_verification(self) -> None:
        self.assertEqual(
            step_condition(VERIFY_STEP), f"${{{{ {READY} && env.MODE == 'signing' }}}}"
        )

    def test_expected_key_is_imported_and_both_operations_are_verified(self) -> None:
        for operation, command in (
            ("sign-data", "gpg --batch --verify payload.txt.asc payload.txt"),
            ("sign-git-tag", "git verify-tag payload.txt"),
        ):
            with self.subTest(operation=operation):
                _ = (self.root / "commands").write_text("")
                done = self.verify(operation)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                calls = (self.root / "commands").read_text()
                self.assertIn("gpg --batch --quiet --import\n", calls)
                self.assertIn(command + "\n", calls)

    def test_signature_verification_failure_fails_the_step(self) -> None:
        for operation in ("sign-data", "sign-git-tag"):
            with self.subTest(operation=operation):
                done = self.verify(operation, VERIFY_STATUS="7")
                self.assertEqual(done.returncode, 7, done.stdout + done.stderr)
                self.assertNotIn("Signature verified", done.stdout)

    def test_public_key_import_failure_fails_the_step(self) -> None:
        for operation in ("sign-data", "sign-git-tag"):
            with self.subTest(operation=operation):
                done = self.verify(operation, IMPORT_STATUS="8")
                self.assertEqual(done.returncode, 8, done.stdout + done.stderr)
                self.assertNotIn("Signature verified", done.stdout)

    def test_unverified_signature_never_reaches_the_summary(self) -> None:
        done = self.verify("sign-data", VERIFY_STATUS="7")
        self.assertEqual(done.returncode, 7, done.stdout + done.stderr)
        summary = self.root / "summary"
        text = summary.read_text() if summary.exists() else ""
        self.assertNotIn("not a PGP signature", text)

    def test_signature_cannot_escape_its_summary_block(self) -> None:
        # Armour headers are not covered by the signature, so even a
        # verified file can carry text that closes a fixed fence.
        hostile = (
            "-----BEGIN PGP SIGNATURE-----\n"
            "Comment: ```\n"
            "Comment: x\r# Injected after a bare carriage return\n"
            "```\n"
            "# Injected heading\n"
            '<img src="https://example.invalid/x">\n'
            "-----END PGP SIGNATURE-----\n"
        )
        done = self.verify("sign-data", signature=hostile)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        summary = (self.root / "summary").read_text()
        self.assertIn("# Injected heading", summary)
        for line in summary.splitlines():
            if any(mark in line for mark in ("Injected", "<img", "```", "PGP")):
                with self.subTest(line=line):
                    self.assertTrue(line.startswith("    "), line)


class ExpectedBridgeContractTests(unittest.TestCase):
    def test_expected_bridge_is_optional_and_defaults_to_empty(self) -> None:
        source = (REPOSITORY / "action.yaml").read_text()
        field = re.search(r"(?m)^  expected-bridge:\n(?:    .*\n|\n)+", source)
        self.assertIsNotNone(field, "The optional expected-bridge input is missing")
        if field is not None:
            self.assertRegex(field[0], r"(?m)^    required: false$")
            self.assertRegex(field[0], r"(?m)^    default: (\"\"|'')$")

    def test_both_action_steps_receive_the_expected_bridge_input(self) -> None:
        source = (REPOSITORY / "action.yaml").read_text()
        steps = re.split(r"(?m)^    - ", source)[1:]
        for name in ("Validate inputs", "Sign with Sigul"):
            with self.subTest(step=name):
                step = named_step(steps, name)
                self.assertIn("EXPECTED_BRIDGE: ${{ inputs.expected-bridge }}", step)

    def test_live_signing_passes_the_approved_host_and_port_as_an_expectation(
        self,
    ) -> None:
        step = named_step(LIVE_STEPS, "Sign with Sigul")
        self.assertIn(
            "expected-bridge: ${{ format('{0}:44334', env.BRIDGE_HOST) }}", step
        )


def harden_runner_allowlist() -> str:
    """The live workflow's allowed-endpoints value, as written in YAML."""
    step = named_step(LIVE_STEPS, "Harden runner (block)")
    found = re.search(
        r"(?m)^          allowed-endpoints: >-\n((?:            .*\n)+)", step
    )
    if found is None:
        raise ValueError("Expected a folded allowed-endpoints block")
    return found[1]


def allowlist_arguments() -> list[str]:
    """The allow list's format() arguments, each folded onto one line."""
    text = " ".join(harden_runner_allowlist().split())
    found = re.fullmatch(r"\$\{\{ format\((.*)\) \}\}", text)
    if found is None:
        raise ValueError(f"Expected one format() expression: {text}")
    arguments: list[str] = []
    depth, quoted, start = 0, False, 0
    body = found[1]
    for index, char in enumerate(body):
        if char == "'":
            quoted = not quoted
        elif not quoted and char == "(":
            depth += 1
        elif not quoted and char == ")":
            depth -= 1
        elif not quoted and depth == 0 and char == ",":
            arguments.append(body[start:index].strip())
            start = index + 1
    arguments.append(body[start:].strip())
    # Expression literals hold no escaped quotes, so these must balance.
    if depth or quoted:
        raise ValueError(f"Unbalanced allow list expression: {text}")
    return arguments


class LiveAllowlistTests(unittest.TestCase):
    def test_allowlist_is_one_expression(self) -> None:
        # harden-runner's agent splits allowed-endpoints on spaces only. A
        # folded block keeps the line breaks around its indented
        # continuation lines, so separate lines reach the agent joined by
        # newlines and fuse into one entry: the bridge was blocked and
        # resolved to a sinkhole address. A single expression yields one
        # line, whatever its source layout.
        block = harden_runner_allowlist().strip()
        self.assertTrue(
            block.startswith("${{")
            and block.endswith("}}")
            and block.count("${{") == 1,
            block,
        )

    def test_allowlist_names_every_endpoint(self) -> None:
        block = harden_runner_allowlist()
        for endpoint in (
            "github.com:443",
            "ghcr.io:443",
            "pkg-containers.githubusercontent.com:443",
            "auth.docker.io:443",
            "registry-1.docker.io:443",
            "production.cloudflare.docker.com:443",
            "production.cloudfront.docker.com:443",
            "sigul-bridge-yul.linuxfoundation.org",
            "sigul-bridge-us-west-2.linuxfoundation.org",
            "sigul-bridge.opensearch.org:44334",
        ):
            with self.subTest(endpoint=endpoint):
                self.assertIn(endpoint, block)

    def test_allowlist_names_every_project_bridge(self) -> None:
        block = harden_runner_allowlist()
        for host in PROJECT_BRIDGES:
            with self.subTest(host=host):
                self.assertIn(f"'{host}'", block)

    def test_every_format_argument_has_a_placeholder(self) -> None:
        template, *values = allowlist_arguments()
        placeholders = re.findall(r"\{(\d+)\}", template.strip("'"))
        self.assertEqual(
            placeholders, [str(number) for number in range(len(values))], template
        )

    @unittest.expectedFailure
    def test_1password_endpoints_open_only_for_a_1password_project(self) -> None:
        _, *values = allowlist_arguments()
        guarded = f"{OP_SOURCE} &&"
        found = [
            value
            for value in values
            if re.search(r"SIGUL_OP|1password|agilebits", value, re.IGNORECASE)
        ]
        self.assertTrue(found, values)
        for value in found:
            with self.subTest(value=value):
                self.assertTrue(value.startswith(guarded), value)
                self.assertTrue(value.endswith("|| ''"), value)
                # Each operand of the conjunction must be the guard or a
                # condition on the host; a top-level || would bypass it.
                self.assertEqual(value.count(" || ''"), 1, value)
        joined = "\n".join(found)
        self.assertIn("'cache.agilebits.com:443'", joined)
        host = next(value for value in found if "vars.SIGUL_OP_HOST" in value)
        self.assertIn("format('{0}:443', vars.SIGUL_OP_HOST)", host)
        for check in (
            "endsWith(vars.SIGUL_OP_HOST, '.1password.com')",
            "endsWith(vars.SIGUL_OP_HOST, '.1password.eu')",
            "endsWith(vars.SIGUL_OP_HOST, '.1password.ca')",
            "!contains(vars.SIGUL_OP_HOST, ' ')",
            "!contains(vars.SIGUL_OP_HOST, ':')",
            "!contains(vars.SIGUL_OP_HOST, '/')",
        ):
            with self.subTest(check=check):
                self.assertIn(check, host)
        # A project using SIGUL_CREDENTIALS keeps today's endpoints exactly.
        for value in values:
            if value not in found:
                with self.subTest(value=value):
                    self.assertNotIn("vars.", value)

    @unittest.expectedFailure
    def test_1password_host_guard_refuses_what_could_widen_the_list(self) -> None:
        guard = op_host_guard()
        for host in (
            "example.1password.com",
            "example.1password.eu",
            "example.1password.ca",
            "a-b.c9.1password.com",
        ):
            with self.subTest(host=host):
                self.assertTrue(guard(host))
        for host in (
            "",
            "1password.com",
            ".1password.com",
            "xyzzy..1password.com",
            "*.1password.com",
            "xyzzy.*.1password.com",
            "xyzzy.1password.com:443",
            "evil.example:443.1password.com",
            "evil.example xyzzy.1password.com",
            "evil.example/xyzzy.1password.com",
            "evil.example\nxyzzy.1password.com",
            "evil.example\txyzzy.1password.com",
            "evil.example\rxyzzy.1password.com",
            'evil"xyzzy.1password.com',
            "xyzzy.1password.com.example.invalid",
            "xyzzy.example.invalid",
        ):
            with self.subTest(host=host):
                self.assertFalse(guard(host))


def op_host_guard() -> Callable[[str], bool]:
    """Evaluate the allow list's conditions on SIGUL_OP_HOST, as GitHub does.

    Expression string functions ignore case, and toJSON escapes control
    characters, quotes and backslashes. An unknown clause raises, so a
    changed guard needs this model changed with it.
    """
    _, *values = allowlist_arguments()
    value = next(value for value in values if "vars.SIGUL_OP_HOST" in value)
    head, tail = f"{OP_SOURCE} && ", " && format('{0}:443', vars.SIGUL_OP_HOST) || ''"
    if not (value.startswith(head) and value.endswith(tail)):
        raise ValueError(f"Unexpected host guard: {value}")
    clause = re.compile(
        r"(!?)(endsWith|startsWith|contains)\("
        + r"(toJSON\(vars\.SIGUL_OP_HOST\)|vars\.SIGUL_OP_HOST), '([^']*)'\)"
    )

    def term(text: str) -> Callable[[str], bool]:
        found = clause.fullmatch(text)
        if found is None:
            raise ValueError(f"Unexpected host condition: {text}")
        negate, function, subject, literal = found.groups()

        def check(host: str) -> bool:
            if subject.startswith("toJSON"):
                host = json.dumps(host, ensure_ascii=False)
            host, needle = host.lower(), literal.lower()
            result = {
                "endsWith": host.endswith,
                "startsWith": host.startswith,
                "contains": host.__contains__,
            }[function](needle)
            return result != bool(negate)

        return check

    def either(options: list[Callable[[str], bool]]) -> Callable[[str], bool]:
        return lambda host: any(option(host) for option in options)

    checks: list[Callable[[str], bool]] = []
    for part in value[len(head) : -len(tail)].split(" && "):
        if part.startswith("(") and part.endswith(")"):
            checks.append(either([term(option) for option in part[1:-1].split(" || ")]))
        else:
            checks.append(term(part))
    return lambda host: all(check(host) for check in checks)


class LiveBridgeSelectionTests(WorkflowShellTests):
    def test_existing_allowlist_accepts_only_the_selected_infrastructure(self) -> None:
        script = shell_body(named_step(LIVE_STEPS, "Check the selected bridge"))
        for container, host, status in (
            ("legacy", "sigul-bridge-yul.linuxfoundation.org", 0),
            ("legacy", "sigul-bridge-us-west-2.linuxfoundation.org", 0),
            ("modern", "sigul-bridge.opensearch.org", 0),
            ("modern", "sigul-bridge-yul.linuxfoundation.org", 1),
            ("legacy", "sigul-bridge.opensearch.org", 1),
            ("modern", "unapproved-bridge.invalid", 1),
            ("modern", "", 1),
        ):
            with self.subTest(container=container, host=host):
                done = self.shell(script, CONTAINER=container, BRIDGE_HOST=host)
                self.assertEqual(done.returncode, status, done.stdout + done.stderr)

    def test_project_bridges_accept_only_the_modern_client(self) -> None:
        script = shell_body(named_step(LIVE_STEPS, "Check the selected bridge"))
        for host in PROJECT_BRIDGES:
            for container, status in (("modern", 0), ("legacy", 1)):
                with self.subTest(container=container, host=host):
                    done = self.shell(script, CONTAINER=container, BRIDGE_HOST=host)
                    self.assertEqual(done.returncode, status, done.stdout + done.stderr)


def live_script(name: str) -> str:
    """Look a new step up per test, so its absence is the expected failure."""
    return shell_body(named_step(LIVE_STEPS, name))


def credentials(**fields: object) -> str:
    """Encode a SIGUL_CREDENTIALS document the way maintainers store it."""
    document = {"version": 1, **fields}
    return base64.b64encode(json.dumps(document).encode()).decode()


# Synthetic values, each distinctive enough to spot if an error leaks it.
CONFIG = base64.b64encode(b"[client]\nbridge-hostname: bridge.invalid\n").decode()
PHRASE = "synthetic phrase"
PKI = base64.b64encode(b"-----BEGIN PGP MESSAGE-----\nsynthetic\n").decode()
VALID = {"config": CONFIG, "password": PHRASE, "pki": PKI}


class LiveCredentialTests(WorkflowShellTests):
    def unpack(self, value: str) -> subprocess.CompletedProcess[str]:
        done = self.shell(
            live_script("Unpack Sigul credentials"),
            SIGUL_CREDENTIALS=value,
            GITHUB_OUTPUT=str(self.root / "output"),
        )
        self.addCleanup(self.assertNotIn, "Traceback", done.stdout + done.stderr)
        return done

    def assert_refused(self, value: str, *secrets: str) -> None:
        done = self.unpack(value)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("::error::", done.stdout + done.stderr)
        self.assertFalse((self.root / "output").exists())
        for secret in (PHRASE, CONFIG, PKI, *secrets):
            self.assertNotIn(secret, done.stdout + done.stderr)

    def test_valid_document_writes_every_field(self) -> None:
        done = self.unpack(credentials(**VALID))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            (self.root / "output").read_text(),
            f"config={CONFIG}\npassword={PHRASE}\npki={PKI}\n",
        )
        for value in VALID.values():
            self.assertIn(f"::add-mask::{value}\n", done.stdout)

    def test_line_wrapped_base64_is_accepted(self) -> None:
        wrapped = "\n".join(textwrap.wrap(credentials(**VALID), 76))
        done = self.unpack(wrapped)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_every_field_is_masked_before_any_output_is_written(self) -> None:
        # An unwritable output file fails at the write; the masks must be out.
        done = self.shell(
            live_script("Unpack Sigul credentials"),
            SIGUL_CREDENTIALS=credentials(**VALID),
            GITHUB_OUTPUT=str(self.root / "missing" / "output"),
        )
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        for value in VALID.values():
            self.assertIn(f"::add-mask::{value}\n", done.stdout)

    def test_non_base64_is_refused(self) -> None:
        self.assert_refused(f"!{PHRASE}!")

    def test_non_json_is_refused(self) -> None:
        text = base64.b64encode(f"not json {PHRASE}".encode()).decode()
        self.assert_refused(text)

    def test_unsupported_versions_are_refused(self) -> None:
        for version in (None, 0, 2, "1"):
            with self.subTest(version=version):
                self.assert_refused(credentials(**{**VALID, "version": version}))

    def test_missing_empty_or_multi_line_fields_are_refused(self) -> None:
        for key in VALID:
            for value in (None, "", 7, f"{PHRASE}\nsecond", f"{PHRASE}\rsecond"):
                with self.subTest(key=key, value=value):
                    fields: dict[str, object] = {**VALID, key: value}
                    if value is None:
                        del fields[key]
                    done = self.unpack(credentials(**fields))
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertIn(f"SIGUL_CREDENTIALS.{key}", done.stderr)
                    self.assertFalse((self.root / "output").exists())
                    for secret in VALID.values():
                        self.assertNotIn(secret, done.stderr)

    def test_percent_escapes_are_masked_literally(self) -> None:
        # The runner percent-decodes command data, so "%25" in the mask
        # must arrive as "%2525" to register the value itself.
        phrase = "prefix:%25suffix"
        done = self.unpack(credentials(**{**VALID, "password": phrase}))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("::add-mask::prefix:%2525suffix\n", done.stdout)
        self.assertNotIn(f"::add-mask::{phrase}\n", done.stdout)
        self.assertEqual(
            (self.root / "output").read_text(),
            f"config={CONFIG}\npassword={phrase}\npki={PKI}\n",
        )

    def unpack_loaded(self, **values: str) -> subprocess.CompletedProcess[str]:
        """Run the step as a 1Password project does, with no document."""
        loaded = {**VALID, **values}
        done = self.shell(
            live_script("Unpack Sigul credentials"),
            CREDENTIAL_SOURCE="1password",
            SIGUL_CREDENTIALS="",
            LOADED_CONFIG=loaded["config"],
            LOADED_PASSWORD=loaded["password"],
            LOADED_PKI=loaded["pki"],
            GITHUB_OUTPUT=str(self.root / "output"),
        )
        self.addCleanup(self.assertNotIn, "Traceback", done.stdout + done.stderr)
        return done

    @unittest.expectedFailure
    def test_1password_values_write_every_field(self) -> None:
        phrase = "prefix:%25suffix"
        done = self.unpack_loaded(password=phrase)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            (self.root / "output").read_text(),
            f"config={CONFIG}\npassword={phrase}\npki={PKI}\n",
        )
        for value in (CONFIG, "prefix:%2525suffix", PKI):
            self.assertIn(f"::add-mask::{value}\n", done.stdout)

    @unittest.expectedFailure
    def test_1password_values_are_masked_before_any_output(self) -> None:
        done = self.shell(
            live_script("Unpack Sigul credentials"),
            CREDENTIAL_SOURCE="1password",
            SIGUL_CREDENTIALS="",
            LOADED_CONFIG=CONFIG,
            LOADED_PASSWORD=PHRASE,
            LOADED_PKI=PKI,
            GITHUB_OUTPUT=str(self.root / "missing" / "output"),
        )
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        for value in VALID.values():
            self.assertIn(f"::add-mask::{value}\n", done.stdout)

    @unittest.expectedFailure
    def test_empty_or_multi_line_1password_values_are_refused(self) -> None:
        for key in VALID:
            for value in ("", f"{PHRASE}\nsecond", f"{PHRASE}\rsecond", "\n"):
                with self.subTest(key=key, value=value):
                    (self.root / "output").unlink(missing_ok=True)
                    done = self.unpack_loaded(**{key: value})
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertIn(
                        f"::error::1Password field {key} must be one non-empty line",
                        done.stdout + done.stderr,
                    )
                    self.assertFalse((self.root / "output").exists())
                    for secret in (*VALID.values(), "second"):
                        self.assertNotIn(secret, done.stdout + done.stderr)


# Valid 1Password settings, as a project's environment variables.
OP_SETTINGS = {
    "SIGUL_OP_VAULT": "synthetic-vault",
    "SIGUL_OP_ITEM": "",
    "SIGUL_OP_HOST": "example.1password.com",
    "OWNER": "lfreleng-actions",
}


class LiveOnePasswordSettingsTests(WorkflowShellTests):
    def settle(self, **env: str) -> tuple[subprocess.CompletedProcess[str], str]:
        output = self.root / "output"
        output.unlink(missing_ok=True)
        done = self.shell(
            live_script("Check the 1Password settings"),
            GITHUB_OUTPUT=str(output),
            **{**OP_SETTINGS, **env},
        )
        self.addCleanup(self.assertNotIn, "Traceback", done.stdout + done.stderr)
        return done, output.read_text() if output.exists() else ""

    def assert_refused(self, variable: str, value: str) -> None:
        done, output = self.settle(**{variable: value})
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(f"::error::{variable} ", done.stdout + done.stderr)
        self.assertEqual(output, "")
        # Each refused value worth spotting carries this marker.
        self.assertNotIn("xyzzy", done.stdout + done.stderr)

    @unittest.expectedFailure
    def test_valid_settings_write_the_mapping_and_the_item(self) -> None:
        for item, expected in (("", "sigul"), ("Sigul_2.release-x", None)):
            with self.subTest(item=item):
                done, output = self.settle(SIGUL_OP_ITEM=item)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                outputs = dict(line.split("=", 1) for line in output.splitlines())
                self.assertEqual(set(outputs), {"vault_mapping", "item"})
                self.assertEqual(outputs["item"], expected or item)
                self.assertEqual(
                    json.loads(base64.b64decode(outputs["vault_mapping"])),
                    [{"key": "lfreleng-actions", "value": "synthetic-vault"}],
                )

    @unittest.expectedFailure
    def test_each_project_names_its_item_in_a_shared_vault(self) -> None:
        vault = "y2ve7o25jvgpb2zhxqtkjopefi"
        for item in ("sigul-onap", "sigul-opendaylight", "sigul-o-ran-sc"):
            with self.subTest(item=item):
                done, output = self.settle(SIGUL_OP_VAULT=vault, SIGUL_OP_ITEM=item)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                outputs = dict(line.split("=", 1) for line in output.splitlines())
                self.assertEqual(outputs["item"], item)
                self.assertEqual(
                    json.loads(base64.b64decode(outputs["vault_mapping"])),
                    [{"key": "lfreleng-actions", "value": vault}],
                )

    @unittest.expectedFailure
    def test_every_accepted_host_suffix(self) -> None:
        for host in (
            "example.1password.com",
            "example.1password.eu",
            "example.1password.ca",
            "a-b.c9.1password.com",
        ):
            with self.subTest(host=host):
                done, _ = self.settle(SIGUL_OP_HOST=host)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    @unittest.expectedFailure
    def test_a_bad_vault_or_item_is_refused_unprinted(self) -> None:
        for variable in ("SIGUL_OP_VAULT", "SIGUL_OP_ITEM"):
            for value in (
                "bad/name-xyzzy",
                "bad name-xyzzy",
                "bad-xyzzy\n",
                "bad\nname-xyzzy",
                "bad:name-xyzzy",
                "bad\u00e9name-xyzzy",
                "::warning::xyzzy",
                " ",
            ):
                with self.subTest(variable=variable, value=value):
                    self.assert_refused(variable, value)
        self.assert_refused("SIGUL_OP_VAULT", "")

    @unittest.expectedFailure
    def test_a_bad_host_is_refused_unprinted(self) -> None:
        for host in (
            "",
            "xyzzy.1password.com:443",
            "example.1password.com/xyzzy",
            "Xyzzy.1password.com",
            "xyzzy.1password.com ",
            "xyzzy.example.1password.com\n",
            "1password.com",
            ".1password.com",
            "-xyzzy.1password.com",
            "xyzzy.1password.com.example.invalid",
            "xyzzy.example.invalid",
            "xyzzy example.1password.com",
            "https://xyzzy.1password.com",
            "xyzzy..1password.com",
        ):
            with self.subTest(host=host):
                self.assert_refused("SIGUL_OP_HOST", host)

    @unittest.expectedFailure
    def test_settings_reach_the_step_through_env(self) -> None:
        step = named_step(LIVE_STEPS, "Check the 1Password settings")
        self.assertRegex(step, r"(?m)^        id: opvars$")
        for line in (
            "SIGUL_OP_VAULT: ${{ vars.SIGUL_OP_VAULT }}",
            "SIGUL_OP_ITEM: ${{ vars.SIGUL_OP_ITEM }}",
            "SIGUL_OP_HOST: ${{ vars.SIGUL_OP_HOST }}",
            "OWNER: ${{ github.repository_owner }}",
        ):
            with self.subTest(line=line):
                self.assertIn(line, step)
        self.assertNotIn("secrets.", step)
        self.assertEqual(step_condition(step), f"${{{{ {READY} && {OP_SOURCE} }}}}")


def bound_port(sock: socket.socket) -> int:
    """Return the port an IPv4 socket is bound to."""
    _, port = cast(tuple[str, int], sock.getsockname())
    return port


class LiveBridgePinTests(WorkflowShellTests):
    def pin(self, host: str, port: int) -> subprocess.CompletedProcess[str]:
        done = self.shell(
            live_script("Pin the bridge address"),
            BRIDGE_HOST=host,
            BRIDGE_PORT=str(port),
            GITHUB_OUTPUT=str(self.root / "output"),
        )
        self.addCleanup(self.assertNotIn, "Traceback", done.stdout + done.stderr)
        return done

    def closed_port(self) -> int:
        """Return a loopback port nothing listens on."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            return bound_port(probe)

    def test_first_accepting_address_is_pinned(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            done = self.pin("localhost", bound_port(listener))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual((self.root / "output").read_text(), "address=127.0.0.1\n")
        self.assertIn("::notice::Pinned localhost to 127.0.0.1", done.stdout)

    def test_no_accepting_address_fails(self) -> None:
        done = self.pin("localhost", self.closed_port())
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("::error::", done.stdout + done.stderr)
        self.assertIn("127.0.0.1", done.stdout + done.stderr)
        self.assertFalse((self.root / "output").exists())

    def test_a_name_the_resolver_rejects_fails(self) -> None:
        # glibc refuses a name with a space before any lookup, so this
        # stays off the network on every runner.
        done = self.pin("bad name.invalid", self.closed_port())
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("::error::", done.stdout + done.stderr)
        self.assertIn("bad name.invalid", done.stdout + done.stderr)
        self.assertFalse((self.root / "output").exists())


# The readiness check's environment when the project is fully set up.
COMPLETE_PROJECT = {
    "PROJECT": "synthetic-project",
    "HAVE_CREDENTIALS": "true",
    "HAVE_OP_TOKEN": "false",
    "SIGUL_OP_VAULT": "",
    "SIGUL_OP_HOST": "",
    "SIGUL_KEY": "synthetic-key",
    "SIGUL_URI": "sigul-bridge.opensearch.org",
    "SIGUL_PUBLIC_KEY": "synthetic expected public key",
}
# The same project, with its credentials in 1Password instead.
OP_PROJECT = {
    **COMPLETE_PROJECT,
    "HAVE_CREDENTIALS": "false",
    "HAVE_OP_TOKEN": "true",
    "SIGUL_OP_VAULT": "synthetic-vault",
    "SIGUL_OP_HOST": "example.1password.com",
}


class LiveReadinessTests(WorkflowShellTests):
    def check(self, **env: str) -> tuple[subprocess.CompletedProcess[str], str]:
        output = self.root / "output"
        done = self.shell(
            live_script("Check environment readiness"),
            GITHUB_OUTPUT=str(output),
            **{**COMPLETE_PROJECT, **env},
        )
        return done, output.read_text() if output.exists() else ""

    def test_complete_configuration_is_ready(self) -> None:
        done, output = self.check()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(output, "ready=true\n")
        self.assertNotIn("::notice::", done.stdout)

    def test_each_missing_item_skips_cleanly_and_is_named(self) -> None:
        for variable, value, item in (
            ("HAVE_CREDENTIALS", "false", "secret SIGUL_CREDENTIALS"),
            ("SIGUL_KEY", "", "variable SIGUL_KEY"),
            ("SIGUL_KEY", " ", "variable SIGUL_KEY"),
            ("SIGUL_URI", "", "variable SIGUL_URI"),
            ("SIGUL_PUBLIC_KEY", "\n", "variable SIGUL_PUBLIC_KEY"),
        ):
            with self.subTest(variable=variable, value=value):
                (self.root / "output").unlink(missing_ok=True)
                done, output = self.check(**{variable: value})
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(output, "ready=false\n")
                self.assertIn(
                    f"::notice::synthetic-project: not configured, missing {item};"
                    + " skipping\n",
                    done.stdout,
                )

    def test_every_missing_item_is_named_in_one_notice(self) -> None:
        done, output = self.check(
            HAVE_CREDENTIALS="false", SIGUL_KEY="", SIGUL_URI="", SIGUL_PUBLIC_KEY=""
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(output, "ready=false\n")
        notices = [line for line in done.stdout.splitlines() if "::notice::" in line]
        self.assertEqual(len(notices), 1, done.stdout)
        for item in ("SIGUL_CREDENTIALS", "SIGUL_KEY", "SIGUL_URI", "SIGUL_PUBLIC_KEY"):
            self.assertIn(item, notices[0])

    @unittest.expectedFailure
    def test_readiness_reads_no_secret_value(self) -> None:
        step = named_step(LIVE_STEPS, "Check environment readiness")
        self.assertRegex(step, r"(?m)^        id: ready$")
        self.assertIn("HAVE_CREDENTIALS: ${{ secrets.SIGUL_CREDENTIALS != '' }}", step)
        self.assertIn("HAVE_OP_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT != '' }}", step)
        self.assertEqual(
            re.findall(r"secrets\.\w+(?: != '')?", step),
            [
                "secrets.SIGUL_CREDENTIALS != ''",
                "secrets.OP_SERVICE_ACCOUNT != ''",
            ],
        )

    @unittest.expectedFailure
    def test_a_1password_project_is_ready(self) -> None:
        for item in ("", "sigul-other"):
            with self.subTest(item=item):
                (self.root / "output").unlink(missing_ok=True)
                done, output = self.check(**{**OP_PROJECT, "SIGUL_OP_ITEM": item})
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(output, "ready=true\n")
                self.assertNotIn("::notice::", done.stdout)

    def test_a_secret_project_ignores_a_visible_token(self) -> None:
        # A repository-level token reaches every environment.
        for env in (
            {"HAVE_OP_TOKEN": "true"},
            {"HAVE_OP_TOKEN": "true", "SIGUL_OP_HOST": "example.1password.com"},
        ):
            with self.subTest(env=env):
                (self.root / "output").unlink(missing_ok=True)
                done, output = self.check(**env)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(output, "ready=true\n")
                self.assertNotIn("::error::", done.stdout + done.stderr)
                self.assertNotIn("::notice::", done.stdout)

    def test_a_token_without_a_vault_is_a_secret_project(self) -> None:
        done, output = self.check(**{**OP_PROJECT, "SIGUL_OP_VAULT": ""})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(output, "ready=false\n")
        self.assertIn(
            "::notice::synthetic-project: not configured, missing"
            + " secret SIGUL_CREDENTIALS; skipping\n",
            done.stdout,
        )

    def test_neither_source_is_not_configured(self) -> None:
        done, output = self.check(HAVE_CREDENTIALS="false", HAVE_OP_TOKEN="false")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(output, "ready=false\n")
        self.assertIn("::notice::synthetic-project: not configured", done.stdout)
        self.assertIn("SIGUL_CREDENTIALS", done.stdout)

    @unittest.expectedFailure
    def test_both_sources_are_a_configuration_error(self) -> None:
        for env in (
            {**OP_PROJECT, "HAVE_CREDENTIALS": "true"},
            # A stray vault would open the 1Password path and its endpoints.
            {"SIGUL_OP_VAULT": "synthetic-vault"},
            {"SIGUL_OP_VAULT": "synthetic-vault", "HAVE_OP_TOKEN": "true"},
        ):
            with self.subTest(env=env):
                (self.root / "output").unlink(missing_ok=True)
                done, output = self.check(**env)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertEqual(output, "")
                errors = [
                    line for line in done.stdout.splitlines() if "::error::" in line
                ]
                self.assertEqual(len(errors), 1, done.stdout)
                self.assertIn("synthetic-project", errors[0])
                self.assertIn("SIGUL_CREDENTIALS", errors[0])
                self.assertIn("SIGUL_OP_VAULT", errors[0])
                self.assertIn("keep one", errors[0])
                self.assertNotIn("synthetic-vault", done.stdout + done.stderr)

    @unittest.expectedFailure
    def test_a_1password_project_names_each_missing_variable(self) -> None:
        for env, items in (
            ({"HAVE_OP_TOKEN": "false"}, ("secret OP_SERVICE_ACCOUNT",)),
            ({"SIGUL_OP_HOST": " "}, ("variable SIGUL_OP_HOST",)),
            (
                {"HAVE_OP_TOKEN": "false", "SIGUL_OP_HOST": "", "SIGUL_KEY": ""},
                (
                    "secret OP_SERVICE_ACCOUNT",
                    "variable SIGUL_OP_HOST",
                    "variable SIGUL_KEY",
                ),
            ),
        ):
            with self.subTest(env=env):
                (self.root / "output").unlink(missing_ok=True)
                done, output = self.check(**{**OP_PROJECT, **env})
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(output, "ready=false\n")
                notices = [
                    line for line in done.stdout.splitlines() if "::notice::" in line
                ]
                self.assertEqual(len(notices), 1, done.stdout)
                self.assertIn(f"missing {', '.join(items)}; skipping", notices[0])

    def test_every_later_step_is_guarded_by_readiness(self) -> None:
        ready = LIVE_STEPS.index(named_step(LIVE_STEPS, "Check environment readiness"))
        for step in LIVE_STEPS[ready + 1 :]:
            with self.subTest(step=step.splitlines()[0]):
                condition = step_condition(step)
                self.assertTrue(condition.startswith(f"${{{{ {READY}"), condition)


# gpg --with-colons output for a primary key and one subkey.
PRIMARY = "A" * 40
SUBKEY = "B" * 40
OTHER = "C" * 40


def key_listing(primary: str = PRIMARY, *subkeys: str) -> str:
    """Colon listing as gpg --with-subkey-fingerprint --list-keys prints it."""
    lines = [
        "pub:-:4096:1:0000:0:::-:::scESC::::::23::0:",
        f"fpr:::::::::{primary}:",
    ]
    for subkey in subkeys:
        lines += ["sub:-:4096:1:0001:0:::::e::::::23:", f"fpr:::::::::{subkey}:"]
    lines.append("uid:-::::0::0000::Synthetic <synthetic@example.invalid>::::::::::0:")
    return "\n".join(lines) + "\n"


class LiveKeyComparisonTests(WorkflowShellTests):
    def compare(
        self, fingerprints: str, listing: str
    ) -> subprocess.CompletedProcess[str]:
        _ = (self.root / "commands").write_text("")
        return self.shell(
            live_script("Compare the server's key"),
            FINGERPRINTS=fingerprints,
            PUBLIC_KEY="synthetic expected public key",
            KEY_LISTING=listing,
        )

    def test_matching_keys_pass(self) -> None:
        done = self.compare(f"{PRIMARY} {SUBKEY}", key_listing(PRIMARY, SUBKEY))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("::warning::", done.stdout)
        self.assertIn(PRIMARY, (self.root / "summary").read_text())
        calls = (self.root / "commands").read_text()
        self.assertIn("gpg --batch --quiet --import\n", calls)

    def test_case_differences_are_not_a_mismatch(self) -> None:
        done = self.compare(PRIMARY.lower(), key_listing(PRIMARY))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_different_primary_key_fails(self) -> None:
        done = self.compare(f"{OTHER} {SUBKEY}", key_listing(PRIMARY, SUBKEY))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("::error::", done.stdout)
        self.assertIn(OTHER, done.stdout)

    def test_no_returned_fingerprint_fails(self) -> None:
        done = self.compare("", key_listing(PRIMARY))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("::error::", done.stdout)

    def test_an_expected_key_without_one_primary_fails(self) -> None:
        for listing in ("", key_listing(PRIMARY) + key_listing(OTHER)):
            with self.subTest(listing=listing):
                done = self.compare(PRIMARY, listing)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("exactly one primary key", done.stdout)

    def test_a_subkey_difference_only_warns(self) -> None:
        for returned, expected in (
            (f"{PRIMARY} {OTHER}", (SUBKEY,)),
            (PRIMARY, (SUBKEY,)),
            (f"{PRIMARY} {SUBKEY} {OTHER}", (SUBKEY,)),
        ):
            with self.subTest(returned=returned):
                done = self.compare(returned, key_listing(PRIMARY, *expected))
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                warnings = [
                    line for line in done.stdout.splitlines() if "::warning::" in line
                ]
                self.assertEqual(len(warnings), 1, done.stdout)
                self.assertTrue(OTHER in warnings[0] or SUBKEY in warnings[0])

    def test_comparison_reads_the_connection_test_output(self) -> None:
        step = named_step(LIVE_STEPS, "Compare the server's key")
        self.assertIn(
            "FINGERPRINTS: ${{ steps.connect.outputs.public_key_fingerprints }}", step
        )
        self.assertEqual(
            step_condition(step),
            f"${{{{ {READY} && env.MODE == 'connection-test' }}}}",
        )


def job_step(job: str, name: str) -> str:
    """Look a step of another live-signing job up per test, like live_script."""
    return named_step(workflow_steps("live-signing.yaml", job), name)


HOME_REPOSITORY = "lfreleng-actions/sigul-sign-action"
# Any release of the list splitter, pinned to a full commit SHA with its tag.
LIST_SPLITTER_PIN = re.compile(
    r"(?m)^ +uses: lfreleng-actions/list-splitter-action@[0-9a-f]{40}  # v\d+(\.\d+)*$"
)
PROJECTS = {
    "alpha": {"container": "legacy", "enabled": True},
    "beta": {"container": "modern", "enabled": True},
    "gamma": {"container": "legacy", "enabled": False},
}
# Adds projects that run only when a manual run names them.
MANUAL_PROJECTS = {
    **PROJECTS,
    "release": {"container": "modern", "enabled": True, "manual": True},
    "dormant": {"container": "modern", "enabled": False, "manual": True},
}


class ResolveTests(WorkflowShellTests):
    def resolve(
        self,
        names: list[str] | None = None,
        projects: object = PROJECTS,
        **env: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
        output = self.root / "output"
        output.unlink(missing_ok=True)
        done = self.shell(
            shell_body(job_step("resolve", "Select the projects")),
            **{
                "NAMES": json.dumps(names or []),
                "SIGUL_LIVE_PROJECTS": (
                    projects if isinstance(projects, str) else json.dumps(projects)
                ),
                "EVENT_NAME": "workflow_dispatch",
                "MODE_INPUT": "dry-run",
                "OPERATION_INPUT": "sign-data",
                "PAYLOAD_BYTES_INPUT": "",
                "REF": "refs/heads/main",
                "REPOSITORY": HOME_REPOSITORY,
                "GITHUB_OUTPUT": str(output),
                **env,
            },
        )
        self.addCleanup(self.assertNotIn, "Traceback", done.stdout + done.stderr)
        lines = output.read_text().splitlines() if output.exists() else []
        return done, dict(line.split("=", 1) for line in lines)

    def assert_selected(
        self, outputs: dict[str, str], *projects: tuple[str, str]
    ) -> None:
        self.assertEqual(
            json.loads(outputs["matrix"]),
            [{"project": name, "container": kind} for name, kind in projects],
        )
        self.assertEqual(outputs["count"], str(len(projects)))

    def test_blank_input_selects_every_enabled_project(self) -> None:
        cases: tuple[list[str] | None, ...] = (None, [])
        for names in cases:
            with self.subTest(names=names):
                done, outputs = self.resolve(names)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assert_selected(outputs, ("alpha", "legacy"), ("beta", "modern"))
                self.assertEqual(outputs["mode"], "dry-run")
                self.assertNotIn("::warning::", done.stdout)

    def test_named_projects_are_selected_in_order(self) -> None:
        done, outputs = self.resolve(["beta", "alpha"], MODE_INPUT="signing")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("beta", "modern"), ("alpha", "legacy"))
        self.assertEqual(outputs["mode"], "signing")
        summary = (self.root / "summary").read_text()
        self.assertIn("`beta` (modern)", summary)

    def test_every_unknown_name_is_reported(self) -> None:
        done, outputs = self.resolve(["delta", "beta", "zeta"])
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        errors = [line for line in done.stdout.splitlines() if "::error::" in line]
        self.assertEqual(len(errors), 2, done.stdout)
        self.assertIn("delta", errors[0])
        self.assertIn("zeta", errors[1])
        self.assertEqual(outputs, {})

    def test_a_disabled_name_is_skipped_with_a_warning(self) -> None:
        done, outputs = self.resolve(["gamma", "beta"])
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("beta", "modern"))
        self.assertIn(
            "::warning::Skipping gamma: disabled in SIGUL_LIVE_PROJECTS\n", done.stdout
        )
        self.assertIn("`gamma`", (self.root / "summary").read_text())

    def test_only_disabled_names_select_nothing(self) -> None:
        done, outputs = self.resolve(["gamma"])
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs)

    def test_names_ignore_case_and_duplicates(self) -> None:
        done, outputs = self.resolve(["BETA", "alpha", "beta", "Alpha"])
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("beta", "modern"), ("alpha", "legacy"))

    def test_a_schedule_tests_the_connection_of_every_enabled_project(self) -> None:
        done, outputs = self.resolve(EVENT_NAME="schedule", MODE_INPUT="")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(outputs["mode"], "connection-test")
        self.assert_selected(outputs, ("alpha", "legacy"), ("beta", "modern"))

    def test_bad_configuration_fails(self) -> None:
        for projects in (
            "",
            "{not json",
            "[]",
            "{}",
            {"alpha": "legacy"},
            {"alpha": {"container": "bespoke", "enabled": True}},
            {"alpha": {"enabled": True}},
            {"alpha": {"container": "legacy", "enabled": "true"}},
            {"alpha": {"container": "legacy"}},
            {
                "alpha": {"container": "legacy", "enabled": True},
                "ALPHA": {"container": "legacy", "enabled": True},
            },
        ):
            with self.subTest(projects=projects):
                done, outputs = self.resolve(projects=projects)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("::error::", done.stdout)
                self.assertIn("SIGUL_LIVE_PROJECTS", done.stdout)
                self.assertEqual(outputs, {})

    def test_every_configuration_error_is_reported(self) -> None:
        done, _ = self.resolve(
            projects={
                "alpha": {"container": "bespoke", "enabled": True},
                "beta": {"container": "modern", "enabled": 1},
            }
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("alpha.container", done.stdout)
        self.assertIn("beta.enabled", done.stdout)

    def test_off_main_selects_nothing_with_a_notice(self) -> None:
        for env in (
            {"REF": "refs/heads/feature"},
            {"REF": "refs/pull/7/merge"},
            {"REPOSITORY": "someone/sigul-sign-action"},
        ):
            with self.subTest(env=env):
                # Even a missing configuration ends cleanly off main.
                done, outputs = self.resolve(["zeta"], projects="", **env)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("::notice::", done.stdout)
                self.assertIn("only the main branch", done.stdout)
                self.assert_selected(outputs)

    def test_configuration_reaches_the_script_through_env(self) -> None:
        step = job_step("resolve", "Select the projects")
        self.assertIn("SIGUL_LIVE_PROJECTS: ${{ vars.SIGUL_LIVE_PROJECTS }}", step)
        self.assertNotIn("secrets.", LIVE_SOURCE.split("\n  live:\n")[0])

    def test_the_input_is_split_by_the_pinned_list_splitter(self) -> None:
        step = job_step("resolve", "Split the projects input")
        self.assertRegex(step, LIST_SPLITTER_PIN)
        self.assertIn("validate: 'none'", step)
        self.assertIn(
            "NAMES: ${{ steps.split.outputs.json }}",
            job_step("resolve", "Select the projects"),
        )

    def test_the_list_splitter_pin_rejects_a_movable_reference(self) -> None:
        sha = "7bf2f3ab24d636464db599ce349bf345910c08d6"
        for ref in ("v0  # v0", "main  # v0.1.1", f"{sha[:7]}  # v0.1.1", sha):
            with self.subTest(ref=ref):
                line = f"        uses: lfreleng-actions/list-splitter-action@{ref}\n"
                self.assertNotRegex(line, LIST_SPLITTER_PIN)

    @unittest.expectedFailure
    def test_a_manual_project_stays_out_of_a_schedule(self) -> None:
        done, outputs = self.resolve(
            projects=MANUAL_PROJECTS, EVENT_NAME="schedule", MODE_INPUT=""
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("alpha", "legacy"), ("beta", "modern"))

    @unittest.expectedFailure
    def test_a_manual_project_stays_out_of_a_blank_manual_run(self) -> None:
        done, outputs = self.resolve([], MANUAL_PROJECTS)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("alpha", "legacy"), ("beta", "modern"))
        self.assertNotIn("::warning::", done.stdout)

    def test_a_manual_project_is_selected_when_named(self) -> None:
        done, outputs = self.resolve(["Release", "beta"], MANUAL_PROJECTS)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("release", "modern"), ("beta", "modern"))

    def test_a_disabled_manual_project_named_is_skipped(self) -> None:
        done, outputs = self.resolve(["dormant", "beta"], MANUAL_PROJECTS)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("beta", "modern"))
        self.assertIn(
            "::warning::Skipping dormant: disabled in SIGUL_LIVE_PROJECTS\n",
            done.stdout,
        )

    @unittest.expectedFailure
    def test_a_manual_flag_must_be_true_or_false(self) -> None:
        manuals: tuple[object, ...] = ("true", 1, 0, None, [])
        for manual in manuals:
            with self.subTest(manual=manual):
                done, outputs = self.resolve(
                    projects={
                        **PROJECTS,
                        "beta": {
                            "container": "modern",
                            "enabled": True,
                            "manual": manual,
                        },
                    }
                )
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(
                    "::error::SIGUL_LIVE_PROJECTS.beta.manual must be true or false\n",
                    done.stdout,
                )
                self.assertEqual(outputs, {})

    def test_an_explicit_false_manual_flag_selects_as_before(self) -> None:
        projects = {
            name: {**entry, "manual": False} for name, entry in PROJECTS.items()
        }
        done, outputs = self.resolve(projects=projects)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assert_selected(outputs, ("alpha", "legacy"), ("beta", "modern"))

    @unittest.expectedFailure
    def test_the_summary_lists_manual_projects_left_out(self) -> None:
        for env in ({}, {"EVENT_NAME": "schedule", "MODE_INPUT": ""}):
            with self.subTest(env=env):
                _ = (self.root / "summary").write_text("")
                done, _ = self.resolve([], MANUAL_PROJECTS, **env)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                summary = (self.root / "summary").read_text()
                self.assertIn("Not selected, run only when named:", summary)
                self.assertIn("- `release`", summary)
                # Disabled projects are out for that reason, not this one.
                self.assertNotIn("`dormant`", summary)
        _ = (self.root / "summary").write_text("")
        done, _ = self.resolve(["release"], MANUAL_PROJECTS)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("run only when named", (self.root / "summary").read_text())

    def sized(
        self, payload: str, names: list[str] | None = None, **env: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
        """Resolve a signing run with a sized payload, modern projects only."""
        return self.resolve(
            names or ["beta"],
            **{"MODE_INPUT": "signing", "PAYLOAD_BYTES_INPUT": payload, **env},
        )

    def test_no_payload_keeps_the_small_file_run(self) -> None:
        defaults = (
            ("max_retries", action_default("max-retries")),
            ("attempt_timeout", action_default("attempt-timeout")),
            ("timeout_minutes", "20"),
            ("payload_bytes", ""),
        )
        for env in (
            {"MODE_INPUT": "signing"},
            {"MODE_INPUT": "dry-run", "PAYLOAD_BYTES_INPUT": " "},
            {"EVENT_NAME": "schedule", "MODE_INPUT": "", "PAYLOAD_BYTES_INPUT": "9"},
        ):
            with self.subTest(env=env):
                done, outputs = self.resolve(None, PROJECTS, **env)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assert_selected(outputs, ("alpha", "legacy"), ("beta", "modern"))
                for key, value in defaults:
                    self.assertEqual(outputs[key], value, key)

    def test_a_sized_payload_gets_one_attempt_scaled_to_its_size(self) -> None:
        # 600 s plus the payload at 1 MiB/s; the job gets its usual 20
        # minutes plus that attempt, and the ceiling fits GitHub's 6 hours.
        for size, attempt, minutes in (
            ("1", "601", "31"),
            ("1048576", "601", "31"),
            ("1048577", "602", "31"),
            ("01073741824", "1624", "48"),
            ("17179869184", "16984", "304"),
        ):
            with self.subTest(size=size):
                done, outputs = self.sized(size)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assert_selected(outputs, ("beta", "modern"))
                self.assertEqual(outputs["payload_bytes"], str(int(size)))
                self.assertEqual(outputs["max_retries"], "1")
                self.assertEqual(outputs["attempt_timeout"], attempt)
                self.assertEqual(outputs["timeout_minutes"], minutes)
                self.assertLessEqual(int(attempt), 86400)
                self.assertLessEqual(int(minutes), 360)

    def test_a_bad_payload_size_is_refused(self) -> None:
        for size in (
            "abc",
            "1e9",
            "-1",
            "+1",
            "1 024",
            "0x10",
            "\uff11\uff12",
            "0",
            "000",
            "17179869185",
            "9" * 5000,
        ):
            with self.subTest(size=size[:20]):
                done, outputs = self.sized(size)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("::error::payload_bytes", done.stdout)
                self.assertEqual(outputs, {})

    def test_a_sized_payload_needs_signing_with_sign_data(self) -> None:
        for env in (
            {"MODE_INPUT": "dry-run"},
            {"MODE_INPUT": "connection-test"},
            {"OPERATION_INPUT": "sign-git-tag"},
        ):
            with self.subTest(env=env):
                done, outputs = self.sized("1024", None, **env)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("::error::payload_bytes", done.stdout)
                self.assertIn("sign-data", done.stdout)
                self.assertEqual(outputs, {})

    def test_a_sized_payload_refuses_a_legacy_project(self) -> None:
        for names in ([], ["alpha"], ["beta", "alpha"]):
            with self.subTest(names=names):
                done, outputs = self.resolve(
                    names, MODE_INPUT="signing", PAYLOAD_BYTES_INPUT="1024"
                )
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                errors = [
                    line for line in done.stdout.splitlines() if "::error::" in line
                ]
                self.assertEqual(len(errors), 1, done.stdout)
                self.assertIn("alpha", errors[0])
                self.assertIn("legacy", errors[0])
                self.assertEqual(outputs, {})

    def test_the_payload_input_reaches_resolve_only_through_env(self) -> None:
        step = job_step("resolve", "Select the projects")
        self.assertIn("PAYLOAD_BYTES_INPUT: ${{ inputs.payload_bytes }}", step)
        self.assertIn("OPERATION_INPUT: ${{ inputs.operation }}", step)
        self.assertEqual(LIVE_SOURCE.count("inputs.payload_bytes"), 1)
        resolve = LIVE_SOURCE.split("\n  resolve:\n", 1)[1].split("\n  live:\n")[0]
        for output in (
            "payload_bytes",
            "max_retries",
            "attempt_timeout",
            "timeout_minutes",
        ):
            with self.subTest(output=output):
                self.assertIn(
                    f"      {output}: ${{{{ steps.select.outputs.{output} }}}}\n",
                    resolve,
                )


def action_default(name: str) -> str:
    """An action input's default, as action.yaml declares it."""
    source = (REPOSITORY / "action.yaml").read_text()
    found = re.search(
        rf'(?m)^  {re.escape(name)}:\n(?:    .*\n)*?    default: "([^"]*)"$', source
    )
    if found is None:
        raise ValueError(f"Expected a quoted default for {name!r} in action.yaml")
    return found[1]


LIVE_SOURCE = (REPOSITORY / ".github" / "workflows" / "live-signing.yaml").read_text()

CREDENTIAL_LOAD = "uses: lfreleng-actions/credential-load-action@"
# Any release of credential-load-action, pinned to a full commit SHA with its tag.
CREDENTIAL_LOAD_PIN = re.compile(
    r"(?m)^ +uses: lfreleng-actions/credential-load-action@[0-9a-f]{40}"
    + r"  # v\d+(\.\d+)*$"
)

# Each mode's action call, and the inputs only it passes.
ACTION_CALLS = {
    "Dry run with Sigul": (
        "dry-run",
        ("sign-type: sign-data", 'dry-run: "true"'),
    ),
    "Check the connection with Sigul": (
        "connection-test",
        ("sign-type: check-connection",),
    ),
    "Sign with Sigul": (
        "signing",
        ("sign-type: ${{ inputs.operation }}", 'push-tag: "false"'),
    ),
}


class LiveSigningWiringTests(unittest.TestCase):
    def test_each_mode_uses_the_unpacked_credentials_and_the_pin(self) -> None:
        for name, (mode, extra) in ACTION_CALLS.items():
            step = named_step(LIVE_STEPS, name)
            self.assertEqual(
                step_condition(step), f"${{{{ {READY} && env.MODE == '{mode}' }}}}"
            )
            for line in (
                "uses: $/",
                "container: ${{ matrix.container }}",
                "allow-legacy: ${{ matrix.container == 'legacy' }}",
                "sigul-key-name: ${{ vars.SIGUL_KEY }}",
                "sigul-conf: ${{ steps.creds.outputs.config }}",
                "sigul-pass: ${{ steps.creds.outputs.password }}",
                "sigul-pki: ${{ steps.creds.outputs.pki }}",
                "sigul-ip: ${{ steps.pin.outputs.address }}",
                "sigul-uri: ${{ env.BRIDGE_HOST }}",
                'sigul-hosts-entry: "true"',
                "expected-bridge: ${{ format('{0}:44334', env.BRIDGE_HOST) }}",
                *extra,
            ):
                with self.subTest(step=name, line=line):
                    self.assertIn(" " + line + "\n", " " + step.strip() + "\n")
        connect = named_step(LIVE_STEPS, "Check the connection with Sigul")
        self.assertNotIn("sign-object:", connect)
        self.assertRegex(connect, r"(?m)^        id: connect$")

    def test_retired_secrets_and_inputs_are_gone(self) -> None:
        for retired in (
            "secrets.SIGUL_CONF",
            "secrets.SIGUL_PASS",
            "secrets.SIGUL_PKI",
            "secrets.SIGUL_IP",
            "secrets.SIGUL_URI",
            "secrets.SIGUL_KEY",
            "inputs.container",
            "inputs.allow-legacy",
            "inputs.dry-run",
            "inputs.project ",
            "inputs.project }",
            "env.CONTAINER",
            "sigul-${{",
        ):
            with self.subTest(retired=retired):
                self.assertNotIn(retired, LIVE_SOURCE)

    def test_no_project_is_named_in_the_workflow(self) -> None:
        # A bridge's host name carries its project's name; set aside only
        # whole approved host names, so the name anywhere else still fails.
        source = LIVE_SOURCE.lower()
        for host in PROJECT_BRIDGES:
            source = re.sub(rf"(?<![\w.-]){re.escape(host)}(?![\w.-])", "", source)
        for project in ("onap", "opendaylight", "o-ran-sc", 'opensearch"'):
            with self.subTest(project=project):
                self.assertNotIn(project, source)

    def test_job_runs_in_each_selected_project_environment(self) -> None:
        live = LIVE_SOURCE.split("\n  live:\n", 1)[1].split("\n  notify-slack:\n")[0]
        for line in (
            "    environment: ${{ matrix.project }}",
            "    needs: resolve",
            "    if: ${{ needs.resolve.outputs.count != '0' }}",
            "      fail-fast: false",
            "        include: ${{ fromJSON(needs.resolve.outputs.matrix) }}",
            "      BRIDGE_HOST: ${{ vars.SIGUL_URI }}",
        ):
            with self.subTest(line=line):
                self.assertIn(line + "\n", live)

    def test_triggers_and_inputs(self) -> None:
        self.assertIn("    - cron: '17 */6 * * *'\n", LIVE_SOURCE)
        self.assertRegex(
            LIVE_SOURCE,
            r"(?m)^      mode:\n(?:        .*\n)*?"
            + r'        options: \["dry-run", "connection-test", "signing"\]\n'
            + r'        default: "dry-run"$',
        )
        self.assertRegex(
            LIVE_SOURCE,
            r"(?m)^      projects:\n(?:        .*\n)*?        type: string$",
        )
        self.assertRegex(
            LIVE_SOURCE,
            r"(?m)^      operation:\n(?:        .*\n)*?"
            + r'        options: \["sign-data", "sign-git-tag"\]$',
        )
        self.assertIn("  GH_TELEMETRY: 'false'\n", LIVE_SOURCE)

    def test_payload_input_is_optional_and_blank_by_default(self) -> None:
        self.assertRegex(
            LIVE_SOURCE,
            r"(?m)^      payload_bytes:\n(?:        .*\n)*?"
            + r"        type: string\n"
            + r"        required: false\n"
            + r'        default: ""$',
        )

    def test_the_resolved_timings_reach_the_job_and_the_signing_step(self) -> None:
        live = LIVE_SOURCE.split("\n  live:\n", 1)[1].split("\n  notify-slack:\n")[0]
        for line in (
            "    timeout-minutes: "
            + "${{ fromJSON(needs.resolve.outputs.timeout_minutes) }}",
            "      PAYLOAD_BYTES: ${{ needs.resolve.outputs.payload_bytes }}",
        ):
            with self.subTest(line=line):
                self.assertIn(line + "\n", live)
        timings = (
            "max-retries: ${{ needs.resolve.outputs.max_retries }}",
            "attempt-timeout: ${{ needs.resolve.outputs.attempt_timeout }}",
        )
        sign = named_step(LIVE_STEPS, "Sign with Sigul")
        for line in timings:
            with self.subTest(line=line):
                self.assertIn(" " + line + "\n", " " + sign.strip() + "\n")
        for name in ("Dry run with Sigul", "Check the connection with Sigul"):
            with self.subTest(step=name):
                step = named_step(LIVE_STEPS, name)
                self.assertNotIn("max-retries:", step)
                self.assertNotIn("attempt-timeout:", step)

    @unittest.expectedFailure
    def test_the_1password_loads_are_pinned_and_wired(self) -> None:
        loads = [step for step in LIVE_STEPS if CREDENTIAL_LOAD in step]
        self.assertEqual(len(loads), 3)
        fields: list[str] = []
        for step in loads:
            with self.subTest(step=step.splitlines()[0]):
                self.assertRegex(step, CREDENTIAL_LOAD_PIN)
                self.assertEqual(
                    step_condition(step), f"${{{{ {READY} && {OP_SOURCE} }}}}"
                )
                for line in (
                    "op_service_account_token: ${{ secrets.OP_SERVICE_ACCOUNT }}",
                    "vault_mapping_json: ${{ steps.opvars.outputs.vault_mapping }}",
                    "credential_name: ${{ steps.opvars.outputs.item }}",
                    "credential_grants_json: ${{ vars.CREDENTIAL_LOAD_GRANTS }}",
                ):
                    self.assertIn(" " + line + "\n", " " + step.strip() + "\n")
                self.assertNotIn("export_env", step)
                self.assertNotIn("checkout:", step)
                field = re.search(r"(?m)^          field: '?(\w+)'?$", step)
                self.assertIsNotNone(field, step)
                if field is not None:
                    fields.append(field[1])
                    self.assertRegex(step, rf"(?m)^        id: op-{field[1]}$")
        self.assertEqual(sorted(fields), ["config", "password", "pki"])

    @unittest.expectedFailure
    def test_the_token_reaches_the_loads_alone(self) -> None:
        token = "secrets.OP_SERVICE_ACCOUNT"
        # The token may be a repository secret, visible to every project's
        # job, so only steps that run for a 1Password project may read it.
        for step in LIVE_STEPS:
            with self.subTest(step=step.splitlines()[0]):
                if CREDENTIAL_LOAD in step:
                    self.assertEqual(re.findall(r"secrets\.\w+", step), [token], step)
                    self.assertEqual(
                        step_condition(step), f"${{{{ {READY} && {OP_SOURCE} }}}}"
                    )
                elif step == named_step(LIVE_STEPS, "Check environment readiness"):
                    # A presence flag, never the value.
                    self.assertEqual(step.count(token), 1, step)
                    self.assertIn(f"{token} != ''", step)
                else:
                    self.assertNotIn(token, step)
        live = LIVE_SOURCE.split("\n  live:\n", 1)[1].split("\n    steps:\n")[0]
        self.assertNotIn("secrets.", live)
        self.assertEqual(len(re.findall(rf"{re.escape(token)}\b", LIVE_SOURCE)), 4)
        self.assertNotIn("OP_SERVICE_ACCOUNT_TOKEN", LIVE_SOURCE)

    @unittest.expectedFailure
    def test_the_loads_follow_every_configuration_check(self) -> None:
        names = [step.splitlines()[0] for step in LIVE_STEPS]
        loads = [
            index for index, step in enumerate(LIVE_STEPS) if CREDENTIAL_LOAD in step
        ]
        self.assertEqual(len(loads), 3)
        for name in (
            "Check environment readiness",
            "Check the 1Password settings",
            "Check the selected bridge",
            "Require the expected public key",
            "Pin the bridge address",
        ):
            with self.subTest(name=name):
                self.assertLess(names.index(f'name: "{name}"'), min(loads))
        unpack = names.index('name: "Unpack Sigul credentials"')
        self.assertEqual(loads, list(range(unpack - 3, unpack)))

    @unittest.expectedFailure
    def test_unpacking_takes_the_project_source(self) -> None:
        step = named_step(LIVE_STEPS, "Unpack Sigul credentials")
        self.assertRegex(step, r"(?m)^        id: creds$")
        for line in (
            "SIGUL_CREDENTIALS: ${{ secrets.SIGUL_CREDENTIALS }}",
            f"CREDENTIAL_SOURCE: ${{{{ {OP_SOURCE} && '1password' || 'secret' }}}}",
            "LOADED_CONFIG: ${{ steps.op-config.outputs.credential }}",
            "LOADED_PASSWORD: ${{ steps.op-password.outputs.credential }}",
            "LOADED_PKI: ${{ steps.op-pki.outputs.credential }}",
        ):
            with self.subTest(line=line):
                self.assertIn(line + "\n", step)
        self.assertEqual(step_condition(step), f"${{{{ {READY} }}}}")


# Replaces df, so a test controls the free space the step sees.
DF_STUB = r"""
df() {
    printf 'df %s\n' "$*" >> "$COMMAND_LOG"
    printf '%s\n' '    Avail' "$DF_AVAIL"
}
"""


class LivePayloadTests(WorkflowShellTests):
    def make(
        self, payload: str = "", avail: str = ""
    ) -> subprocess.CompletedProcess[str]:
        done = self.shell(
            DF_STUB + live_script("Make something to sign"),
            OPERATION="sign-data",
            RUN_ID="4242",
            SHA="f" * 40,
            PAYLOAD_BYTES=payload,
            DF_AVAIL=avail,
            GITHUB_OUTPUT=str(self.root / "output"),
        )
        self.addCleanup(self.assertNotIn, "Traceback", done.stdout + done.stderr)
        return done

    def test_without_a_payload_the_small_file_is_signed(self) -> None:
        done = self.make()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            (self.root / "output").read_text(), "object=live-signing/payload.txt\n"
        )
        self.assertEqual(
            (self.root / "live-signing" / "payload.txt").read_text(),
            f"sigul-sign-action live test\nrun 4242\ncommit {'f' * 40}\n",
        )

    def test_a_sized_payload_is_written_at_that_size(self) -> None:
        done = self.make("70000", str(2**40))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            (self.root / "output").read_text(), "object=live-signing/payload.bin\n"
        )
        payload = (self.root / "live-signing" / "payload.bin").read_bytes()
        self.assertEqual(len(payload), 70000)
        # Pseudo-random rather than a run of one byte.
        self.assertGreater(len(set(payload)), 200)
        self.assertFalse((self.root / "live-signing" / "payload.txt").exists())

    def test_a_payload_without_room_fails_before_writing(self) -> None:
        margin = 2**30
        for avail in ("0", str(70000 + margin - 1)):
            with self.subTest(avail=avail):
                done = self.make("70000", avail)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(
                    f"::error::Not enough free disk for the payload: {avail} "
                    + f"bytes free, {70000 + margin} needed",
                    done.stdout,
                )
                self.assertFalse((self.root / "live-signing" / "payload.bin").exists())
                self.assertFalse((self.root / "output").exists())
        done = self.make("70000", str(70000 + margin))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_the_payload_size_reaches_the_step_through_env(self) -> None:
        step = named_step(LIVE_STEPS, "Make something to sign")
        self.assertIn("${PAYLOAD_BYTES", shell_body(step))
        self.assertNotIn("payload_bytes", step)


# Replaces date, so the elapsed time is fixed.
DATE_STUB = r"""
date() {
    [ "$*" = '+%s%N' ] || return 99
    printf '%s\n' "$NOW_NS"
}
"""

STARTED_NS = 1_800_000_000_000_000_000


class LiveTimingTests(WorkflowShellTests):
    def report(
        self, outcome: str, size: str = "80000000"
    ) -> subprocess.CompletedProcess[str]:
        done = self.shell(
            DATE_STUB + live_script("Report the signing time"),
            PAYLOAD_BYTES=size,
            STARTED=str(STARTED_NS),
            NOW_NS=str(STARTED_NS + 8_000_000_000),
            OUTCOME=outcome,
        )
        self.addCleanup(self.assertNotIn, "Traceback", done.stdout + done.stderr)
        return done

    def test_a_signed_payload_reports_size_time_and_rate(self) -> None:
        done = self.report("success")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        notice = (
            "::notice::Sized payload: 80000000 bytes (0.07 GiB) signed in 8.0 s, "
            + "10.00 MB/s; first attempt succeeded: yes\n"
        )
        self.assertIn(notice, done.stdout)
        summary = (self.root / "summary").read_text()
        for item in (
            "80000000",
            "8.0 s",
            "10.00 MB/s",
            "| First attempt succeeded | yes |",
        ):
            with self.subTest(item=item):
                self.assertIn(item, summary)

    def test_a_failed_attempt_is_reported(self) -> None:
        done = self.report("failure")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("first attempt succeeded: no\n", done.stdout)
        self.assertIn(
            "| First attempt succeeded | no |", (self.root / "summary").read_text()
        )

    def test_the_clock_brackets_the_signing_step(self) -> None:
        names = [step.splitlines()[0] for step in LIVE_STEPS]
        start = names.index('name: "Start the signing clock"')
        self.assertEqual(names[start + 1], 'name: "Sign with Sigul"')
        self.assertEqual(names[start + 2], 'name: "Report the signing time"')
        clock = named_step(LIVE_STEPS, "Start the signing clock")
        self.assertRegex(clock, r"(?m)^        id: clock$")
        self.assertIn("date +%s%N", shell_body(clock))
        sized = f"{READY} && env.MODE == 'signing' && env.PAYLOAD_BYTES != ''"
        self.assertEqual(step_condition(clock), f"${{{{ {sized} }}}}")
        report = named_step(LIVE_STEPS, "Report the signing time")
        # A failure before the clock leaves no start time to report from.
        started = "steps.clock.outputs.started != ''"
        self.assertEqual(
            step_condition(report),
            f"${{{{ {sized} && !cancelled() && {started} }}}}",
        )
        for line in (
            "STARTED: ${{ steps.clock.outputs.started }}",
            "OUTCOME: ${{ steps.sign.outcome }}",
        ):
            with self.subTest(line=line):
                self.assertIn(line, report)

    def test_the_report_names_no_path_host_or_credential(self) -> None:
        report = named_step(LIVE_STEPS, "Report the signing time")
        for item in ("secrets.", "vars.", "BRIDGE_HOST", "steps.pin", "steps.target"):
            with self.subTest(item=item):
                self.assertNotIn(item, report)


GH_STUB = r"""
gh() {
    printf 'gh %s\n' "$*" >> "$COMMAND_LOG"
    [ "$1" = api ] || return 99
    [ -e "$HOME/api-fails" ] && { echo partial; return 1; }
    cat "$HOME/api-response"
}
"""


class NotifySlackTests(WorkflowShellTests):
    def summarise(self, *jobs: object) -> tuple[subprocess.CompletedProcess[str], str]:
        _ = (self.root / "api-response").write_text(
            "".join(json.dumps(job) + "\n" for job in jobs)
        )
        output = self.root / "output"
        done = self.shell(
            GH_STUB + shell_body(job_step("notify-slack", "List the failed jobs")),
            REPOSITORY=HOME_REPOSITORY,
            RUN_ID="42",
            RUN_ATTEMPT="1",
            GITHUB_OUTPUT=str(output),
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        name, value = output.read_text().strip().split("=", 1)
        self.assertEqual(name, "summary")
        return done, cast(str, json.loads(value))

    def test_failed_and_cancelled_jobs_name_their_first_failed_step(self) -> None:
        def step(name: str, conclusion: str) -> dict[str, str]:
            return {"name": name, "conclusion": conclusion}

        _, summary = self.summarise(
            {"name": "Select projects", "conclusion": "success", "steps": []},
            {
                "name": "connection-test: alpha",
                "conclusion": "failure",
                "steps": [
                    step("Check environment readiness", "success"),
                    step("Check the selected bridge", "failure"),
                    step("Compare the server's key", "skipped"),
                ],
            },
            {
                "name": "connection-test: beta",
                "conclusion": "cancelled",
                "steps": [step("Check the connection with Sigul", "cancelled")],
            },
            {"name": "connection-test: <b>", "conclusion": "success", "steps": []},
            {"name": "Notify Slack on failure", "conclusion": None, "steps": []},
        )
        self.assertEqual(
            summary.splitlines(),
            [
                "• *connection-test: alpha* (failure): Check the selected bridge",
                "• *connection-test: beta* (cancelled): "
                + "Check the connection with Sigul",
            ],
        )
        calls = (self.root / "commands").read_text()
        self.assertIn(
            "repos/lfreleng-actions/sigul-sign-action/actions/runs/42/attempts/1/jobs",
            calls,
        )

    def test_timed_out_job_is_named(self) -> None:
        _, summary = self.summarise(
            {
                "name": "connection-test: gamma",
                "conclusion": "timed_out",
                "steps": [
                    {"name": "Check environment readiness", "conclusion": "success"},
                    {"name": "Sign with Sigul", "conclusion": "cancelled"},
                ],
            }
        )
        self.assertEqual(
            summary, "• *connection-test: gamma* (timed_out): Sign with Sigul"
        )

    def test_slack_markup_in_names_is_escaped(self) -> None:
        _, summary = self.summarise(
            {"name": "x <!channel> & y", "conclusion": "failure", "steps": []}
        )
        self.assertIn("x &lt;!channel&gt; &amp; y", summary)
        self.assertIn("no failed step recorded", summary)

    def test_failed_job_lookup_still_produces_the_generic_alert(self) -> None:
        _ = (self.root / "api-fails").write_text("")
        done, summary = self.summarise()
        self.assertIn("::warning::Could not list this run's jobs", done.stdout)
        self.assertEqual(summary, "No failed job was found; see the run.")

    def test_notification_is_scheduled_failures_only(self) -> None:
        notify = LIVE_SOURCE.split("\n  notify-slack:\n", 1)[1]
        condition = " ".join(
            notify.split("    if: >-\n", 1)[1].split("\n    runs-on")[0].split()
        )
        self.assertEqual(
            condition,
            "${{ always() && github.event_name == 'schedule' && "
            + "(contains(needs.*.result, 'failure') || "
            + "contains(needs.*.result, 'cancelled')) }}",
        )
        for line in (
            "    needs: [resolve, live]",
            "    environment: notifications",
            "      actions: read  #",
            "            api.github.com:443 slack.com:443",
            '          token: "${{ secrets.SLACK_BOT_TOKEN }}"',
            "          method: 'chat.postMessage'",
            "          errors: 'true'",
        ):
            with self.subTest(line=line):
                self.assertIn(line, notify)


class ValidationAssertionTests(WorkflowShellTests):
    def assertion(
        self, outcome: str = "failure", status: str = "rejected"
    ) -> subprocess.CompletedProcess[str]:
        # Both cached-image and failed-pull paths can leave this list unchanged.
        _ = (self.root / "images-before").write_text("sha256:cached-image\n")
        return self.shell(
            VALIDATION_SCRIPT,
            CASE="invalid input",
            OUTCOME=outcome,
            VALIDATION_STATUS=status,
        )

    def assert_not_rejected(
        self, outcome: str = "failure", status: str = "rejected"
    ) -> None:
        done = self.assertion(outcome, status)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertNotIn("Rejected during validation", done.stdout)

    def test_failure_with_rejected_status_is_accepted(self) -> None:
        done = self.assertion()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Rejected during validation", done.stdout)

    def test_success_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(outcome="success")

    def test_validation_status_is_wired_to_the_action_output(self) -> None:
        self.assertRegex(
            VALIDATION_STEP,
            r"(?m)^          VALIDATION_STATUS: [\"']?"
            + r"\$\{\{ steps\.invalid\.outputs\.validation_status \}\}[\"']?$",
        )

    def test_empty_outcome_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(outcome="")

    def test_cancelled_outcome_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(outcome="cancelled")

    def test_skipped_outcome_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(outcome="skipped")

    def test_unknown_outcome_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(outcome="unknown")

    def test_failure_without_validation_status_is_not_a_rejection(self) -> None:
        self.assert_not_rejected(status="")

    def test_failure_after_validation_passed_is_not_a_rejection(self) -> None:
        self.assert_not_rejected(status="passed")

    def test_bootstrap_failure_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(status="bootstrap")

    def test_unknown_status_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(status="unknown")

    def test_success_status_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(status="success")

    def test_cancelled_status_is_not_a_validation_rejection(self) -> None:
        self.assert_not_rejected(status="cancelled")


TESTING_STEPS = workflow_steps("testing.yaml")


def step_inputs(name: str) -> dict[str, str]:
    """The with: block of a named step, as written, unevaluated."""
    step = named_step(TESTING_STEPS, name)
    found = re.search(r"(?m)^        with:\n((?:          .*\n)+)", step)
    if found is None:
        raise ValueError(f"Expected a with: block in {name!r}")
    pairs = (
        line.strip().split(": ", 1)
        for line in found[1].splitlines()
        # Keys only: deeper lines continue a block scalar's value.
        if not line.startswith(" " * 11) and ": " in line
    )
    return {key: value.strip("\"'") for key, value in pairs}


WRONG_CHECK = "Check the connection with a wrong passphrase (should fail)"
ALTERNATE_DRY_RUN = "Dry run with the alternate bundle"


class WrongPassphraseWiringTests(unittest.TestCase):
    """The wrong-passphrase check must fail at the server, not on the runner.

    The action decrypts sigul-pki with sigul-pass before the client
    runs. With the main bundle and any other passphrase, decryption
    fails first, and the check passes without exercising the server's
    passphrase check at all.
    """

    def test_the_bundle_decrypts_with_the_wrong_passphrase(self) -> None:
        inputs = step_inputs(WRONG_CHECK)
        self.assertEqual(
            inputs["sigul-pki"], "${{ steps.setup.outputs.alternate_pki }}"
        )
        self.assertEqual(
            inputs["sigul-pass"], "${{ steps.setup.outputs.alternate_passphrase }}"
        )

    def test_a_dry_run_shows_the_alternate_bundle_decrypts(self) -> None:
        # A dry run decrypts the bundle and opens the NSS database, but
        # never sends the passphrase to the client, so it passes with
        # any passphrase that decrypts the bundle.
        inputs = step_inputs(ALTERNATE_DRY_RUN)
        self.assertEqual(inputs["dry-run"], "true")
        self.assertEqual(
            inputs["sigul-pki"], "${{ steps.setup.outputs.alternate_pki }}"
        )
        self.assertEqual(
            inputs["sigul-pass"], "${{ steps.setup.outputs.alternate_passphrase }}"
        )
        check = named_step(TESTING_STEPS, "Assert the connection checks")
        self.assertIn("steps.alternate_dry_run.outcome", check)

    def test_both_bundles_hold_the_same_archive(self) -> None:
        # So the only difference between the passing check and the
        # failing one is the passphrase the server receives.
        source = (REPOSITORY / "tests" / "make-test-credentials.sh").read_text()
        self.assertIn("alternate-pki.asc", source)
        self.assertIn("cmp ", source)


if __name__ == "__main__":
    _ = unittest.main()
