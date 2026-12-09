<!--
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# 🔏 Sigul Sign Action

<!-- markdownlint-disable MD013 -->

[![Linux Foundation](https://img.shields.io/badge/Linux-Foundation-blue)](https://linuxfoundation.org/)
[![Source Code](https://img.shields.io/badge/GitHub-Source-blue?logo=github&logoColor=white)](https://github.com/lfreleng-actions/sigul-sign-action)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![REUSE status](https://api.reuse.software/badge/github.com/lfreleng-actions/sigul-sign-action)](https://api.reuse.software/info/github.com/lfreleng-actions/sigul-sign-action)
[![Latest Release](https://img.shields.io/github/v/release/lfreleng-actions/sigul-sign-action?label=Release&include_prereleases&sort=semver)](https://github.com/lfreleng-actions/sigul-sign-action/releases)

[![Release](https://github.com/lfreleng-actions/sigul-sign-action/actions/workflows/release.yaml/badge.svg)](https://github.com/lfreleng-actions/sigul-sign-action/actions/workflows/release.yaml)
[![Tests](https://github.com/lfreleng-actions/sigul-sign-action/actions/workflows/testing.yaml/badge.svg?branch=main)](https://github.com/lfreleng-actions/sigul-sign-action/actions/workflows/testing.yaml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/lfreleng-actions/sigul-sign-action/badge)](https://scorecard.dev/viewer/?uri=github.com/lfreleng-actions/sigul-sign-action)

<!-- markdownlint-enable MD013 -->

Signs artefacts or a git tag using a [Sigul][sigul] signing server.

Sigul keeps the artefact-signing private key on the server. The client sends
data through a bridge and receives a signature. **The action does hold the
NSS client-authentication private key locally.** That credential and the key
passphrase can authorise signing requests; protect them even though the
artefact-signing private key never leaves the server.

## Migrating from `lfit/sigul-sign-action`

The input names from [`lfit/sigul-sign-action`][legacy] remain, but this is
**not an unconditional drop-in replacement**. The default client selection
is still `legacy`, but `allow-legacy` defaults to `false`. Every built-in
legacy run, including a dry run, requires `allow-legacy: "true"`.

Before opting in, get an approved, time-bounded risk exception with a
named owner and a retirement or migration date, and use an isolated signing
runner. The opt-in accepts the unsupported CentOS 7/Python 2 client's risk;
it does not make that client supported or secure.

For an approved legacy exception, the migrated call looks like this:

```yaml
- uses: lfreleng-actions/sigul-sign-action@<commit-sha> # vX.Y.Z
  with:
    container: legacy
    allow-legacy: "true" # Requires an approved risk exception
    sign-type: "sign-data"
    sign-object: artifacts/mypackage.tar.gz
    sigul-key-name: ${{ secrets.SIGUL_KEY }}
    sigul-ip: ${{ secrets.SIGUL_IP }}
    sigul-uri: ${{ secrets.SIGUL_URI }}
    sigul-conf: ${{ secrets.SIGUL_CONF }}
    sigul-pass: ${{ secrets.SIGUL_PASS }}
    sigul-pki: ${{ secrets.SIGUL_PKI }}
```

Migration also requires a patched, supported host runtime, authenticated
credential encryption, and bundles and checkouts that meet the stricter
validation rules below. Review [Credentials](#credentials) and
[Requirements](#requirements) before use. Jenkins jobs need no change:
`global-jjb` signs with its own scripts and never calls either action.

## Choosing the Sigul client

The Linux Foundation runs two generations of Sigul, whose protocols differ.
The client must match the infrastructure holding the key, so the action
chooses it explicitly:

<!-- markdownlint-disable MD013 -->

| `container` | Client image                                                  | Sigul | Platforms              |
| ----------- | ------------------------------------------------------------- | ----- | ---------------------- |
| `legacy`    | `docker.io/lfreleng/sigul`, from [`releng-sigul-docker`][rsd] | 0.207 | `linux/amd64`          |
| `modern`    | `ghcr.io/lfreleng-actions/sigul-docker-k8s/client`            | 1.4   | `linux/amd64`, `arm64` |

<!-- markdownlint-enable MD013 -->

- **Nothing set** selects `legacy`, but validation rejects it unless
  `allow-legacy: "true"`. Once a project's keys move to the containerised
  stack, its workflows can select `container: modern`. A modern client is
  not a protocol-compatible substitute for legacy infrastructure.
- **A bespoke image** goes in `container-image`, with `container-tag`,
  `container-digest` or both, in place of `container`. The action refuses an
  image with neither tag nor digest, rather than assume `latest`.
- **`container` with any `container-*` input** stops the action. Use one or
  the other, never both.

Every `PATH` entry in a bespoke image must name a nonempty absolute
location. `SIGULPATH` must also be absolute if the image sets it. The entrypoint
refuses relative tool lookup before starting any interpreter or Sigul subprocess.
It preserves image-specific absolute directories and uses the same resolved
interpreter for probing and execution.

`containers/legacy/Dockerfile` and `containers/modern/Dockerfile` pin both
built-in images by tag and digest. The action reads the `FROM` line and never
builds them. Dependabot proposes release updates after a seven-day cooldown;
the test workflow exercises the proposed images, not real-server signing.
Neither pinning nor a passing smoke test certifies their dependencies.

As of **30 October 2026**, the modern pin is `v2.6.7`, with digest
`sha256:c1e513281090b5b2d1db8ed3ea03ac3f76850f0b68aa1217d54f89e0fde08610`.
That release ships `openssl-libs` 3.5.9 and Python 3.14.8, and no pip, whose
vendored `urllib3` no pip release had fixed. Its client also connects to a
bridge name with more than one address
([sigul-docker-k8s#102](https://github.com/lfreleng-actions/sigul-docker-k8s/issues/102)).
Its build provenance verifies against that index digest, which fixes both the
`linux/amd64` and `linux/arm64` images. Grype and Trivy rescans of each
reported no finding, and neither image had a Fedora security update pending.
A clean scan proves nothing beyond the day it ran, so every later digest update
needs the same review and rescan.

A bespoke image needs its own dependency and protocol review. The legacy image
remains an unsupported exception with an owner and retirement plan, not a
security-maintained fallback.

## Usage

Replace `<commit-sha>` with a reviewed full commit SHA. The legacy examples
assume the approved risk exception above; all production use also needs the
[production prerequisites](#production-prerequisites).

### Sign a Maven repository

A directory signs every file beneath it, less `exclude-globs`:

```yaml
- uses: lfreleng-actions/sigul-sign-action@<commit-sha> # vX.Y.Z
  id: sign
  with:
    container: legacy
    allow-legacy: "true"
    sign-object: m2repo
    sigul-key-name: ${{ secrets.SIGUL_KEY }}
    sigul-conf: ${{ secrets.SIGUL_CONF }}
    sigul-pass: ${{ secrets.SIGUL_PASS }}
    sigul-pki: ${{ secrets.SIGUL_PKI }}

- run: echo "Signed ${{ steps.sign.outputs.signed_count }} files"
```

### Sign a git tag for publication

Keep automatic pushing off so a later step can verify the signature against
the expected public key before publishing:

```yaml
- uses: lfreleng-actions/sigul-sign-action@<commit-sha> # vX.Y.Z
  with:
    container: legacy
    allow-legacy: "true"
    sign-type: "sign-git-tag"
    sign-object: "v1.2.3"
    push-tag: "false"
    sigul-key-name: ${{ secrets.SIGUL_KEY }}
    sigul-conf: ${{ secrets.SIGUL_CONF }}
    sigul-pass: ${{ secrets.SIGUL_PASS }}
    sigul-pki: ${{ secrets.SIGUL_PKI }}
```

Use an annotated tag whose original payload ends with a newline.
The action fetches it first, without credentials, from the repository URL
it would push to; a fetched tag takes precedence over the workspace copy.
The structural check requires the original tag bytes followed by one
complete, nonempty ASCII-armoured PGP signature block. It preserves payload bytes,
including line endings and any earlier signature. These are structural
checks, not cryptographic verification.

The action records the signed tag in the workspace. Its default,
`push-tag: true`, also pushes it: this requires `gh-key` and an explicit
expected-object-ID lease for `refs/tags/<tag>`. The lease requires a
successful anonymous fetch of that tag from the same URL in this run. A
concurrent remote replacement or deletion causes the push to fail. A failed
fetch permits signing the workspace tag without a push, but never
authorises publication; a run requesting a push fails without that lease.
A failed push can leave the signed local tag in place.

For production, use `push-tag: "false"`, verify the result, then publish in a
separate step that retains the same remote-observation and expected-ID lease
requirements. Automatic pushing does not provide that verification gate.

The workspace must be a standard checkout, as `actions/checkout` makes one:
`.git` a directory with its own object store, refs kept as files, and SHA-1
object names. Linked worktrees, submodule checkouts, symlinked `.git` or
`.git/objects`, borrowed object stores, configuration includes, reftables,
SHA-256 object names, and unknown ref-storage or object-format settings are
not supported.

For automatic pushing, `gh-key` needs write access to the repository's
contents: `contents: write` for the job's `GITHUB_TOKEN`, or a personal access
token or GitHub App token
that grants the same. A tag pushed with `GITHUB_TOKEN` starts no other
workflow, by GitHub's rule against recursive runs, so a release workflow that
should run on the signed tag needs a token of its own, as with the legacy
action.

### Sign against the containerised infrastructure

```yaml
- uses: lfreleng-actions/sigul-sign-action@<commit-sha> # vX.Y.Z
  with:
    container: modern
    sign-object: dist
    sigul-key-name: ${{ secrets.SIGUL_KEY }}
    sigul-conf: ${{ secrets.SIGUL_CONF }}
    sigul-pass: ${{ secrets.SIGUL_PASS }}
    sigul-pki: ${{ secrets.SIGUL_PKI }}
```

### Load the credentials from 1Password

`lfreleng-actions/credential-load-action` v2.1.0 and later can read one field
of a 1Password item, so one `sigul` item can hold all three Sigul secrets:

| Item `sigul` field | Action input |
| ------------------ | ------------ |
| `config`           | `sigul-conf` |
| `password`         | `sigul-pass` |
| `pki`              | `sigul-pki`  |

Store `config` and `pki` base64 encoded, as
[Credentials](#credentials) explains. The item name differs from the
repository's, so it needs a grant in `CREDENTIAL_LOAD_GRANTS`:

<!-- markdownlint-disable MD013 -->

```yaml
- name: "Load Sigul configuration"
  id: sigul-conf
  uses: lfreleng-actions/credential-load-action@2748d6e79cd70f8d3b7befee38468bd851eab51d # v2.1.0
  with:
    op_service_account_token: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}
    vault_mapping_json: ${{ secrets.VAULT_MAPPING_JSON }}
    credential_name: "sigul"
    credential_grants_json: ${{ vars.CREDENTIAL_LOAD_GRANTS }}
    field: "config"

- name: "Load Sigul key passphrase"
  id: sigul-pass
  uses: lfreleng-actions/credential-load-action@2748d6e79cd70f8d3b7befee38468bd851eab51d # v2.1.0
  with:
    op_service_account_token: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}
    vault_mapping_json: ${{ secrets.VAULT_MAPPING_JSON }}
    credential_name: "sigul"
    credential_grants_json: ${{ vars.CREDENTIAL_LOAD_GRANTS }}
    field: "password"

- name: "Load Sigul PKI bundle"
  id: sigul-pki
  uses: lfreleng-actions/credential-load-action@2748d6e79cd70f8d3b7befee38468bd851eab51d # v2.1.0
  with:
    op_service_account_token: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}
    vault_mapping_json: ${{ secrets.VAULT_MAPPING_JSON }}
    credential_name: "sigul"
    credential_grants_json: ${{ vars.CREDENTIAL_LOAD_GRANTS }}
    field: "pki"

- uses: lfreleng-actions/sigul-sign-action@<commit-sha> # vX.Y.Z
  with:
    container: modern
    sign-object: dist
    sigul-key-name: ${{ vars.SIGUL_KEY }}
    sigul-conf: ${{ steps.sigul-conf.outputs.credential }}
    sigul-pass: ${{ steps.sigul-pass.outputs.credential }}
    sigul-pki: ${{ steps.sigul-pki.outputs.credential }}
```

<!-- markdownlint-enable MD013 -->

Signing credentials belong in a vault of their own, read by a service account
whose token reaches the signing job alone, for example as a protected
environment's secret; `credential-load-action` documents the arrangement.

### Check a configuration without signing

```yaml
- uses: lfreleng-actions/sigul-sign-action@<commit-sha> # vX.Y.Z
  with:
    container: modern
    dry-run: "true"
    sign-object: dist
    # ... credentials as above
```

For legacy infrastructure, select `container: legacy` and set
`allow-legacy: "true"` under the approved exception even for a dry run.

A dry run:

1. validates public input structure and credential presence, plans file
   targets, or checks the tag name and checkout layout;
2. checks data-output directory permissions on the host and pulls the image;
3. decrypts and validates the credential archive, and resolves an annotated
   tag in a private repository when signing a tag;
4. loads the configuration through Sigul's own code and checks the effective
   endpoint against `expected-bridge` when supplied;
5. opens the NSS database with its password, finds the client certificate
   and key, and checks the certificate's validity dates;
6. resolves the bridge's hostname, honouring any hosts entry;
7. checks file readability and output-directory presence inside the client,
   or that the tag resolves there.

A data dry run uses a `readonly` workspace bind mount. The probe opens source
files for reading; it does not test writes. The host permission preflight is not
proof of container write access: UID mapping, supplementary groups and ACLs
can differ. A tag dry run uses a private object store and reads the workspace
store without writing to it, even when fetching the tag.

A dry run signs nothing, pushes nothing, and changes no workspace files. It
still decrypts real credentials and runs the selected image, so it requires
the same trust and isolation as signing. It does **not** contact the bridge:
a Sigul bridge serves clients through a serial accept loop, and a bare
connection disturbs it. To prove the bridge, the server and the key's
authorisation without signing, use `check-connection` below. A non-dry live
run with independent signature verification must establish a valid returned
signature.

### Check the connection

```yaml
- uses: lfreleng-actions/sigul-sign-action@<commit-sha> # vX.Y.Z
  id: canary
  with:
    container: modern
    sign-type: check-connection
    # ... credentials as above, and no sign-object
- run: echo "Server returned ${{ steps.canary.outputs.public_key_fingerprints }}"
```

`check-connection` asks the server for the signing key's public key with
`sigul get-public-key`, and signs nothing. It sends the key passphrase, as
signing does, never the account password, and the server checks that
passphrase against the CI user's access to the key. Success proves the
client reached the bridge, the double-TLS session reached the server, and
the passphrase still authorises the user's access to the key. That suits a
scheduled canary, where a real signature with a release key on every run
would not.

Success does not prove the server can sign. The server answers from the
key's public half, never touching the secret one, so a missing, expired or
unusable secret key goes unnoticed. To prove that, sign for real, with a
key kept for the purpose rather than a release key.

The reply must be a single ASCII-armoured `PGP PUBLIC KEY BLOCK` of at most
1 MiB. The container stops a longer reply as it streams, and fails at once
without a retry. The action reads the reply with `gpg --show-keys` in its own
private GnuPG home, never the runner's keyring, and reports the primary key's
fingerprint, then each subkey's, as `public_key_fingerprints`. It does not
compare them with any expected key; a calling workflow that needs to do so
compares that output.

The container cannot write to the workspace. Retries follow `max-retries`,
`retry-delay` and `attempt-timeout`, and `expected-bridge` applies as it does
to signing. `sign-object` must be empty, and validation rejects
`dry-run: "true"` with `validation_status: rejected`, since a dry run never
connects. `push-tag: "false"`, `gh-key` and a changed
`exclude-globs` have no effect, and each draws a notice.

## Inputs

<!-- markdownlint-disable MD013 -->

| Name                | Default             | Description                                                                                                  |
| ------------------- | ------------------- | ------------------------------------------------------------------------------------------------------------ |
| `sign-type`         | `sign-data`         | `sign-data`, `sign-git-tag`, or `check-connection` to check the bridge, server and key access                |
| `sign-object`       |                     | Files to sign, one per line, or a directory; or the tag to sign. Must be empty for `check-connection`        |
| `sigul-key-name`    |                     | **Required.** Name of the signing key on the server                                                          |
| `sigul-conf`        |                     | **Required.** Body of the client configuration, `client.conf`, raw or base64                                 |
| `sigul-pass`        |                     | **Required.** Key passphrase, which also decrypts `sigul-pki`; Sigul gets its first line                     |
| `sigul-pki`         |                     | **Required.** GPG-encrypted `tar.xz` of the NSS database, ASCII-armoured or base64                           |
| `sigul-ip`          |                     | Bridge IP address, for the hosts entry                                                                       |
| `sigul-uri`         |                     | Bridge hostname, for the hosts entry                                                                         |
| `gh-user`           | `github.actor`      | User to push a signed tag as                                                                                 |
| `gh-key`            |                     | Token to push a signed tag, with `contents: write`. Required for `sign-git-tag` unless `push-tag` is `false` |
| `container`         | `legacy` when unset | Built-in client: `legacy` or `modern`; legacy requires explicit opt-in                                       |
| `allow-legacy`      | `false`             | Accept the unsupported legacy client under an approved, time-bounded exception; required even for dry runs   |
| `container-image`   |                     | Bespoke client image, in place of `container`                                                                |
| `container-tag`     |                     | Tag for `container-image`                                                                                    |
| `container-digest`  |                     | Digest for `container-image`, as `sha256:<64 hex digits>`                                                    |
| `sigul-hosts-entry` | `auto`              | `auto` adds the hosts entry for `legacy`; `true` for any container; `false` never                            |
| `expected-bridge`   | empty               | Require the effective Sigul bridge to match `DNS_HOST:PORT` before connection; empty disables the check      |
| `push-tag`          | `true`              | Push a signed tag back to the repository                                                                     |
| `dry-run`           | `false`             | Check local prerequisites without signing or contacting the bridge; refused for `check-connection`           |
| `exclude-globs`     | `global-jjb`'s list | File name patterns skipped inside a directory                                                                |
| `max-retries`       | `5`                 | Attempts per signing operation, from 1 to 86400                                                              |
| `retry-delay`       | `15`                | Seconds between attempts, from 0 to 86400                                                                    |
| `attempt-timeout`   | `600`               | Seconds one attempt may take before the action stops and retries it, at most 86400; `0` for no limit         |

<!-- markdownlint-enable MD013 -->

The default `exclude-globs` is `global-jjb`'s:

```text
*.asc  *.md5  *.sha1
_maven.repositories  _remote.repositories
*.lastUpdated  maven-metadata.xml  maven-metadata-local.xml
```

It does not exclude `*.sha256` or `*.sha512`: `global-jjb` signs those, and
omitting them would change what a migrated release publishes.

## Outputs

<!-- markdownlint-disable MD013 -->

| Name                      | Description                                                                         |
| ------------------------- | ----------------------------------------------------------------------------------- |
| `validation_status`       | Structural validation: `passed`, `rejected`, or empty if validation could not start |
| `signed_count`            | Files signed on success; `0` for `sign-git-tag`, `check-connection` and dry runs    |
| `public_key_fingerprints` | For `check-connection`, the returned key's fingerprints; empty otherwise            |
| `container_image`         | The client image used, by digest                                                    |

<!-- markdownlint-enable MD013 -->

`validation_status` reports public input structure and credential presence,
not valid credentials, a resolved tag, or successful signing.
Credential-content checks and actual tag resolution happen later in the
signing step, including a dry run. A bootstrap or runtime failure before
validation leaves it empty; a later signing failure can still have
`validation_status: passed`.

## What `sign-object` signs

For `sign-data`, one entry per line, with blank lines ignored:

- **A line containing `*`** splits into words, and each word expands as a
  shell wildcard. Every regular file it matches gets a signature, a symlink to
  one included; a line matching nothing produces a warning.
- **A file** gets a signature.
- **A directory** signs every regular file beneath it, less `exclude-globs`,
  as `global-jjb`'s `sigul-sign-dir.sh` did, passing over symlinks and special
  files. The legacy action could not sign a directory.

Each signature lands beside its file, with `.asc` appended: beside a symlink,
not its target. Every path must resolve inside the workspace, as with the
legacy action, whose container could reach nothing else. A path the legacy
container saw as `/github/workspace/...` still works.

The action deduplicates targets by output path. It skips sources that are
also planned signature outputs, including symlink chains through those
outputs. The step fails on an invalid file or directory entry, when no
targets remain, or when any target fails to sign.

For a real run, after validation and host output-permission checks, the
action attempts to remove every planned stale signature. It tries all
outputs even if one removal fails, then aborts on any removal failure.
Validation or preflight failures can leave old signatures untouched.
Signing is sequential: successful outputs remain if a later file fails.
**This is not an atomic batch or a rollback guarantee.** Require whole-step
success and independent verification of every signature before publication.

The action allows at most `max-retries` attempts per signing operation,
`retry-delay` seconds apart, and stops an attempt after `attempt-timeout`
seconds. The Sigul client can wait forever on a silent bridge; `0` disables
the per-attempt timeout, so also set a job timeout.

## Credentials

Three inputs carry Sigul credentials: `sigul-conf`, `sigul-pass` and
`sigul-pki`. `gh-key` is a secret too, a GitHub token that `sign-git-tag`
needs to push. `sigul-key-name` names a key rather than containing one.

- **Store `sigul-conf` and `sigul-pki` base64 encoded.** The runner masks a
  secret's whole value and also each of its lines, so a raw `client.conf`
  masks short, common lines such as `[client]` or `[nss]` wherever they
  appear in the job log. Base64 makes each one a single opaque line with one
  mask, which is also easier to enter and check in a 1Password concealed
  field. Encode with `base64 -w0 client.conf` (GNU) or `base64 -i client.conf`
  (macOS).
- **Both inputs accept either form, detected rather than declared.** The
  action decodes `sigul-conf` when strict base64 decoding yields UTF-8 text,
  and takes it as given otherwise. A working configuration always holds a
  `[section]` header or a comment, and none of `[`, `#` or `;` is base64, so
  a raw configuration copied from Jenkins never decodes by mistake.
  `sigul-pki` decodes the same way unless ASCII-armoured. Every check below
  applies to the decoded configuration.
- **Reuse existing Jenkins configuration values.** The action locates one
  NSS database in the unpacked bundle by its file names (`cert8.db`,
  `cert9.db`, `key3.db`, `key4.db`, `secmod.db` or `pkcs11.txt`), and rewrites
  `nss-dir` to match. ONAP's `/home/jenkins/sigul` needs no path editing;
  more than one database directory causes rejection.
- **INI rewriting preserves effective values, not source text.** A raw INI
  parser handles continuations and literal percent signs, replaces the full
  `nss-dir` value, and retains the last value of duplicate options. Comments
  and formatting do not survive serialization. Malformed configurations or
  values that cannot round-trip cause rejection.
- **Fill in Jenkins' placeholders first.** Jenkins' managed `sigul-config` is a
  template: `$SIGUL_CONFIG_USR` and `$SIGUL_CONFIG_PSW` come from the
  `sigul-config-credentials` credential when Jenkins provides the file. A copy
  taken from the managed-files page still holds them, and the action refuses
  it with an explanation.
- **A bundle's own `.sigul/client.conf` still applies.** As with the legacy
  action, it overrides `sigul-conf` wherever both set a value.
  `sigul_setup_client` keeps `nss-password` there.
- **Decryption and Sigul both use the first line of `sigul-pass`**, so a
  secret stored with a trailing newline works as before.
- **Decryption happens on the runner, with its own GnuPG.** The action
  requires machine-readable status confirming one authenticated plaintext,
  with MDC or AEAD protection, as well as a successful GPG exit. It rejects
  unprotected encryption and unencrypted `gpg --store` packets; a zero exit
  status alone is not enough. Re-encrypt old bundles with a current GnuPG
  (`gpg --symmetric --cipher-algo AES256 --armor sigul.tar.xz`) and store
  the result. The action never passes `--ignore-mdc-error`.

### Bundle format and limits

`scripts/credential_archive.py` validates the archive before creating its
contents in a fresh private directory. It copies validated regular files
and creates directories; it rejects symlinks, hardlinks, sparse files and
special files. It does not use `tarfile.extractall` or rely on extraction
filters, and it does not apply archive ownership or permission metadata.

The limits apply to dry runs too:

- Each INI configuration is at most **1 MiB**. `sigul-conf` and `sigul-pki`
  each accept at most **2,097,152 input characters**, and `sigul-pki` at most
  **1 MiB of ciphertext** after any outer base64 decoding.
- An archive has at most **256 file/directory members**, **16 MiB per file**
  and **32 MiB total expanded file contents**.
- Paths must be relative and printable, with no parent traversal,
  backslashes or leading/trailing component whitespace. Limits are
  **16 components**, **255 UTF-8 bytes per component** and **1,024 UTF-8
  bytes per path**. Duplicate normalized file paths cause rejection.
- The decrypted archive and the decompressed tar stream each have a
  **64 MiB** limit, including tar metadata. XZ decoding has a **128 MiB**
  memory limit.
- GPG decryption has a **60-second total deadline**, including compatibility
  retries. Archive processing has its own **60-second deadline**, checked
  between local I/O operations. Neither deadline can interrupt blocked
  kernel I/O.

### The hosts entry

The legacy action wrote `sigul-ip` and `sigul-uri` into the container's
`/etc/hosts`. Once legacy use has explicit approval, `auto` still adds that
entry for the built-in `legacy` client. Any other container gets it with
`sigul-hosts-entry: true`: the containerised infrastructure has public DNS.

The action warns when `sigul-ip` differs from what DNS gives for `sigul-uri`.
The `SIGUL_BRIDGE_IP` values some projects keep in their Jenkins
configuration now name addresses the bridges no longer use, and a hosts entry
built from one would send signing nowhere.

### Expected bridge endpoint

Set `expected-bridge`, for example
`sigul-bridge.opensearch.org:44334`, to require a specific endpoint.
The host validates the DNS hostname and port range 1–65535, normalizing
hostname case, one trailing dot and the decimal port. This input does not
change the configuration, DNS, or `sigul-uri` hosts-entry behavior.

After decryption, the client image's own `ClientConfiguration` loader combines
`sigul-conf` with the bundle's `.sigul/client.conf`. Both signing modes check
that effective hostname and port before invoking Sigul. Dry runs check it
before reporting configuration values, opening NSS or resolving the bridge.
A mismatch fails without printing the unexpected configuration values.

Empty or omitted expectations add no configuration preflight to real signing,
preserving bespoke clients without importable Sigul modules. Opting into this
check requires those modules. The live workflow supplies the approved
`SIGUL_URI` and port 44334 as its expectation; the firewall remains a separate
protection. This is a pre-connection check after credentials exist, not
validation of encrypted configuration before materialization.

### Handling

- The validation step receives credential-presence flags, not the secret
  values. It rejects structural input errors before materializing
  credentials; it does not check credential content or certify signing.
- **The trust boundary is the job, not the step.** Every step of a job runs
  as one user, who on GitHub-hosted runners has passwordless `sudo` and the
  Docker socket, so an earlier step that means harm can always reach a later
  step's secrets. What the action does guard against is an earlier step
  redirecting it by accident, which `setup-*` actions and tool shims do: it
  ignores the job's `PATH`, `BASH_ENV`, `ENV` and the dynamic loader's
  variables, runs `/bin/bash -p` by absolute path, and finds tools in fixed
  system directories. It checks executable files, parents and intermediate
  symlinks for root ownership and protected permissions before use (see
  Requirements). Put nothing you distrust in a job that signs.
- Credentials use mode-0700 directories and mode-0600 files. The action
  prefers a writable tmpfs mount at `/dev/shm`. Otherwise its work
  directory uses `RUNNER_TEMP`, or the system temporary directory if unset;
  the private GPG home falls back to `/tmp` to keep agent socket paths short.
- Cleanup attempts to overwrite secret files before removing them. The
  parent defers `SIGTERM`, `SIGINT` and `SIGHUP` during final cleanup and
  attempts each stage independently: credential-tree erasure, private Git
  home erasure, GPG-agent shutdown and GPG-home erasure, then container
  removal. One failed stage does not skip the others; incomplete cleanup
  produces an error or warning. A composite action has no post step.
- Captured runner commands and the streaming Docker CLI start in dedicated
  process groups. Cancellation or timeout kills the whole group, including
  helpers whose parent has exited, then polls for at most 0.2 seconds without
  a blocking reap. Detached daemons have separate cleanup: the private GPG
  agent has its own shutdown, and the caller removes the signing container.
  Uninterruptible kernel I/O (D state) remains the runner operator's
  responsibility. Cancellation cannot undo a remote operation already accepted.
- **No unconditional erasure or no-disk guarantee applies.** Tmpfs can swap;
  overwriting cannot erase copies in swap, copy-on-write storage, journals,
  snapshots or crash dumps. Crashes, `SIGKILL`, runner loss and blocked I/O
  can prevent cleanup. Use isolated, disposable runners and suitable
  storage, swap and crash-dump controls.
- The signing step receives secrets in its startup environment, then hands
  them through an anonymous in-memory file and re-executes without those
  environment values before starting child tools. The client receives
  credentials as files, not secret values in arguments or its environment;
  `docker inspect` exposes mount paths, not those input values. This does
  not protect secrets from other code running as the job's user.
- `gpg` decrypts in a private home, not the runner's keyring. It requests
  symmetric passphrase caching off where supported and attempts to stop its
  private agent before erasing that home.
- The container maps to the runner's user, drops every capability and sets
  `no-new-privileges`; the workflow owns the signatures and git objects it
  produces. This does not make an untrusted client image safe.
- No Git process uses the workspace as its repository. A trusted native
  `git config --file ... --no-includes` reads `.git/config` as data from a
  private working directory; configuration includes cause rejection. Git
  and Sigul operate in a private repository with clean configuration and
  automatic GC and maintenance disabled. Real tag signing shares the
  workspace object store and records the result by writing a ref file;
  dry runs use a separate store without workspace writes. A
  server-scoped credential helper supplies the push token from a private
  file, subject to the successful-fetch lease described above.

## Requirements

- **A Linux runner with Docker**, rootful or rootless. The action refuses a
  daemon that remaps user namespaces (`userns-remap`): no container user there
  is the runner's own. Where the daemon labels containers with SELinux, the
  action runs the client with labelling waived (`label=disable`), as
  `global-jjb`'s signing job did, so that it can read the directories the
  action mounts; the container still runs as the runner's user with every
  capability dropped. The legacy client needs `linux/amd64`; the modern
  client also runs on `linux/arm64`.
- **Host Python 3.10 or later with current vendor security patches**. Use a
  vendor-supported runtime and keep its standard library and native
  dependencies patched. The version floor is not a security baseline, and
  extraction no longer depends on historical `tarfile` filter backports.
- **Anonymous in-memory files (`memfd_create`)**. The signing step hands
  its secret inputs to a fresh process through one. Python must provide
  `os.memfd_create`, and the kernel and any seccomp, SELinux or AppArmor
  policy must allow the system call. Linux 3.17 and glibc 2.27 or later
  support it, but the action probes the running environment rather than
  trusting versions. Where the probe fails, validation and signing stop with
  an explanation before the action passes on any secret, and leave
  `validation_status` empty, not `rejected`. There is no disk-backed
  fallback.
- **Root-owned `python3`, `docker`, `git` and `gpg` in fixed system
  directories**: `/usr/local/bin`, `/usr/bin`, `/bin`, their `sbin` siblings
  and `/snap/bin`. The action ignores the job's `PATH`. Executables must be
  regular executable files; their full paths, including intermediate symlinks
  and parents, must be root-owned. The action rejects group/world-writable
  files and directories, and ACL-granted write access by a non-root runner.
  It checks symlink ownership, parents and targets, not Linux symlink
  permission bits. Traversal stops after 40 links or 256 components.
  User-owned files and directories fail even without write bits: their
  owners can restore those permissions. Root-owned `0755` tools remain valid
  when the runner itself is root; root's ability to write is not a useful
  permission test.
- **Bash and GNU coreutils bootstrap**: `/bin/bash`, `/usr/bin/stat` and
  `/usr/bin/readlink` form the bootstrap trust base, together with the action
  script and their loader/libraries. The two coreutils paths and their
  parents must not be symlinks. Shell built-ins check those paths before the
  helpers run; metadata checks cannot establish the integrity of `stat`
  itself. Helpers run with empty environments, and the shell resolves and
  checks Python before executing that exact path. These checks are not
  atomic check-and-exec and do not isolate steps from a hostile job or sudo.
  Trust in the runner, its toolchain and the Docker daemon remains essential.
- **Network access to the bridge**, on port 44334:

<!-- markdownlint-disable MD013 -->

| Bridge                                       | Infrastructure | Projects                  |
| -------------------------------------------- | -------------- | ------------------------- |
| `sigul-bridge-yul.linuxfoundation.org`       | Legacy         | ONAP, OpenDaylight, EdgeX |
| `sigul-bridge-us-west-2.linuxfoundation.org` | Legacy         | O-RAN-SC, DENT            |
| `sigul-bridge.opensearch.org`                | Modern         | OpenSearch                |
| `sigul-bridge.onap.org`                      | Modern         | ONAP                      |
| `sigul-bridge.opendaylight.org`              | Modern         | OpenDaylight              |
| `sigul-bridge.o-ran-sc.org`                  | Modern         | O-RAN-SC                  |

<!-- markdownlint-enable MD013 -->

Restrict signing-job egress to the selected bridge, required image registries
and GitHub checkout endpoints. The live workflow uses an inline block policy
for one approved bridge and the selected registry, not the organisation's
broader allow-list. Its required `SIGUL_URI` must name a bridge above for the
selected infrastructure. The workflow passes that hostname and port 44334 as
`expected-bridge`, which checks the effective client configuration after any
bundled override and before a connection attempt.

### Production prerequisites

- Use a reviewed [client image](#choosing-the-sigul-client). The modern
  `v2.6.7` digest has passed review and rescan; repeat both for every later
  digest update and for any bespoke image. Legacy use instead requires the
  documented unsupported-client exception, owner, retirement date and
  isolated runner; that exception does not resolve dependency findings.
- Create and protect the signing environment before adding credentials.
  Configure required reviewers and allowed deployment refs outside this
  repository; an `environment:` name in YAML does not prove those controls
  exist. Trust every step, action and image in the signing job.
- Complete a non-dry live test against the intended bridge/server for each
  operation you will use, and verify the result against an independently
  trusted expected public key. A dry run or mock result cannot establish
  real signing compatibility or key authorisation.
- Gate publication on independent cryptographic verification of every
  output, using a trusted verification keyring restricted to the expected
  public key. The action checks file presence and tag structure, not OpenPGP
  authenticity. For tags, keep `push-tag: "false"` until verification and
  publish with an expected-ID lease; do not treat a successful action or
  `validation_status: passed` as permission to publish.

## Testing

The automated test workflow never contacts a bridge. It tests in three
layers:

- **Unit and regression tests** cover input rules, authenticated GPG bundles,
  bounded extraction, configuration parsing, cancellation and cleanup, and
  tag payloads and publication leases in throwaway repositories, under
  Python 3.10 and 3.12. A dedicated root invocation exercises protected
  filesystem fixtures and runs trust checks under unprivileged UIDs too.
- **Validation** runs the action against inputs it must refuse. Assertions
  require both a failed step and `validation_status: rejected`; a later
  image-pull or credential failure is not a validation rejection.
- **End-to-end** runs once per client image and architecture, with credentials
  made by each image's own `certutil`:
  - dry runs inside the real pinned images, whose own Sigul code loads the
    configuration and opens the NSS database;
  - signing-control-flow tests inside a pinned image with a mock `sigul`
    added, served from a local registry as a bespoke image. These exercise
    retries, output ownership and tag write-back, not real-server signing
    or cryptographic verification. The mock also returns a throwaway
    public key for `check-connection`, whose fingerprints the test compares;
  - credentials the action must refuse;
  - code planted by an earlier step: a `BASH_ENV` file, workspace Python
    modules and impostor tools on the job's `PATH`, which must not run with
    secrets, and impostors in a writable `/usr/local/bin`, which the action
    must refuse before running.

### Fuzzing

`tests/fuzz/` holds [Atheris][atheris] harnesses for the code that parses
untrusted bytes: credential archive extraction, the tag signature and GPG
reply checks, and the image, hosts and bridge inputs. Each harness checks
every result against an oracle of its own, not the code under test. CI
does not run them; install Atheris and run one by hand:

```bash
pip install atheris
python3 tests/fuzz/fuzz_credential_archive.py -max_total_time=300
python3 tests/fuzz/fuzz_credential_archive.py crash-file  # replay one input
```

With no input file named, a harness fuzzes from its built-in seeds. The
unit tests replay those seeds without Atheris, and check that each oracle
flags a wrong answer.

### Live signing

`.github/workflows/live-signing.yaml` tests real infrastructure, one job per
project. It runs in one of three modes:

- **`dry-run`**, the default for a manual run, does everything short of
  signing: it pulls the image, decrypts the credentials and has the Sigul
  client load its configuration, NSS database and certificate.
- **`connection-test`** runs the action's `check-connection`, which signs
  nothing, then imports `SIGUL_PUBLIC_KEY` into a fresh GPG home. The step
  fails unless the server's primary key fingerprint matches it; a subkey
  difference draws a warning.
- **`signing`** signs a throwaway file, or a local tag that it never pushes,
  as chosen by `operation`, then verifies the signature against
  `SIGUL_PUBLIC_KEY`.

A scheduled run starts every six hours, at 17 minutes past, and runs
`connection-test` for every enabled project that is not manual. When a
scheduled run fails, times out, or someone cancels it, the `notify-slack` job
posts to Slack, naming each failed project and its first failed step, such as
`Check the selected bridge` or `Compare the server's key`, with a link to the
run. If it cannot list the run's jobs, it still posts the alert with the
link. If Slack rejects the post, the job fails. Manual runs never post.
That job reads `SLACK_BOT_TOKEN` inside the `notifications` environment and
posts to the channel in `SLACK_CHANNEL_ID`.

Dispatch a manual run from `main` with a `mode`, an optional `projects` list
(comma, space or newline separated; blank selects every enabled project
that is not manual) and, for `signing`, an `operation`.

- **The repository variable `SIGUL_LIVE_PROJECTS` lists the projects**, and
  nothing else does. This JSON object, keyed by environment name, gives each
  project's `container`, `legacy` or `modern`, `enabled`, `true` or
  `false`, and an optional `manual`, `true` or `false` (default):

  ```json
  {
    "example": {"container": "modern", "enabled": true},
    "example-release": {
      "container": "modern", "enabled": true, "manual": true
    }
  }
  ```

  `container` selects the client image, the registry endpoints and the
  approved bridges. Listing a project as `legacy` records its approved
  unsupported-client exception, so the workflow sets `allow-legacy` for it.
  A project with `enabled: false` stays out of every run, scheduled or manual;
  naming it draws a warning. A project with `manual: true` runs in a manual
  run whose `projects` input names it, and in no other; the schedule and a
  blank `projects` leave it out, and the job summary lists it. Give a
  release-signing identity its own manual project, with its credentials in a
  1Password vault of their own, so routine runs never load them. The
  `resolve` job fails when the variable is
  missing or malformed, and reports every unknown project name at once.
- **Each project has its own GitHub environment**, named after it, which
  admits the `main` branch and no other. Protect it as described in the
  production prerequisites; the checked-in workflow does not create reviewer
  or ref-protection rules. A run from any other branch, or from a fork,
  selects no projects and ends with a notice. Each project takes its Sigul
  credentials from one source, and the variable `SIGUL_OP_VAULT` alone
  chooses which: set, 1Password; unset, the secret. Either:
  - **The secret `SIGUL_CREDENTIALS`**: base64 of a compact JSON document
    carrying `version` 1, the base64 `config`, the one-line `password` and
    the base64 armoured `pki`. The workflow masks every field before passing
    it on.
  - **Or 1Password**, loaded through
    [`credential-load-action`](https://github.com/lfreleng-actions/credential-load-action)
    from an item whose fields `config`, `password` and `pki` hold the same
    one-line values:

    | Name                 | Kind     | Holds                           |
    | -------------------- | -------- | ------------------------------- |
    | `OP_SERVICE_ACCOUNT` | secret   | A token that can read the vault |
    | `SIGUL_OP_VAULT`     | variable | The vault name or ID            |
    | `SIGUL_OP_ITEM`      | variable | The item; `sigul` if unset      |
    | `SIGUL_OP_HOST`      | variable | The sign-in host                |

    `SIGUL_OP_HOST` is a host such as `example.1password.com`, ending in
    `.1password.com`, `.1password.eu` or `.1password.ca`. An item named
    other than the repository needs a grant in the repository variable
    `CREDENTIAL_LOAD_GRANTS`, as that action describes. Projects may share
    one vault, each with its own item. `OP_SERVICE_ACCOUNT` may be a
    repository secret or a secret of the project's environment, which takes
    precedence. The token reaches the three load steps and no other, and
    those steps run for a 1Password project alone; the readiness check sees
    whether the secret exists, nothing more. The workflow checks the vault,
    item and host names before use, and masks every field as it does for the
    secret.
    The 1Password action trims leading and trailing whitespace from each
    field, so a passphrase that begins or ends with whitespace needs
    `SIGUL_CREDENTIALS`.

  A project with `SIGUL_OP_VAULT` set whose environment also holds
  `SIGUL_CREDENTIALS` fails its job; keep one source. A project without
  `SIGUL_OP_VAULT` uses `SIGUL_CREDENTIALS`; a visible `OP_SERVICE_ACCOUNT`
  changes nothing for it. Each environment also holds:
  - **The variable `SIGUL_KEY`**, the signing key name.
  - **The variable `SIGUL_URI`**, the bridge host name without a port. It
    must identify one approved bridge for the project's client and match
    `bridge-hostname` in the effective client configuration.
  - **The variable `SIGUL_PUBLIC_KEY`**: the independently trusted, armoured
    public signing key. The workflow refuses a connection test or signing run
    without it, before the credentialed action.

  A project whose environment lacks a credential source, a setting that
  source needs, or any of these three ends its job with a notice naming
  what is missing, and runs no further steps.
- **The legacy Sigul client fails on a bridge name that resolves to more than
  one address**, as the modern one did before `v2.6.7`
  ([sigul-docker-k8s#102](https://github.com/lfreleng-actions/sigul-docker-k8s/issues/102)).
  The workflow pins the name for both clients, so every project takes the
  same path: it picks the first address that accepts a TCP connection on
  port 44334 and passes it to the action as a hosts entry. That check
  connects to the bridge in every mode.
- The inline harden-runner policy blocks egress except for that selected
  bridge on port 44334, the selected image registry's endpoints and GitHub
  checkout over HTTPS. For a 1Password project it also admits
  `SIGUL_OP_HOST` and `cache.agilebits.com`, where the 1Password action
  downloads its pinned CLI, both on port 443. It does not enable all bridges
  or unrelated publishing endpoints.

A passing automated workflow is not proof that the server signs or that the
returned signature verifies. Complete the non-dry live verification before
production use, including after a client-image update.

#### Sized payload

A manual `signing` run with `sign-data` may also set `payload_bytes`, to sign
a pseudo-random file of that size in place of the small text file. Use it
against a service configured to accept that size, and nowhere else: it times
a large upload end to end, through a real client over a real network. The
`resolve` job, before any environment or secret is in reach, refuses the run
when:

- the value is not plain digits, or falls outside 1 to 17179869184 (16 GiB);
- the run is not `signing` with `sign-data`;
- a selected project uses the `legacy` container, naming that project.

The job checks that the runner has room for the file plus 1 GiB, and fails
before writing it, with the free and needed sizes, when it does not. It
writes the file without holding it in memory. A sized payload gets one
attempt (`max-retries: 1`), stopped after 600 seconds plus the payload at an
assumed 1 MiB/s. The job's timeout grows by that attempt on top of its usual
20 minutes, to 304 minutes at the 16 GiB ceiling, inside a hosted runner's
six hours. The signature must verify against `SIGUL_PUBLIC_KEY` as usual.
The job summary and a notice report the size, the time `Sign with Sigul`
took, the rate in MB/s and whether that attempt succeeded. Scheduled runs
never set the input, and a run without it keeps the small file, the action's
default retries and the 20-minute job.

## Layout

- `action.yaml` holds the inputs and two steps: a check, then signing.
- `scripts/` holds the Python that runs on the runner.
- `scripts/container/` runs inside the client image. It stays valid under
  Python 2.7, which the legacy image ships, as well as Python 3.
- `containers/` holds the pinned client images.
- `tests/fuzz/` holds the Atheris fuzz harnesses.

[sigul]: https://pagure.io/sigul
[legacy]: https://github.com/lfit/sigul-sign-action
[rsd]: https://github.com/lfit/releng-sigul-docker
[atheris]: https://github.com/google/atheris
