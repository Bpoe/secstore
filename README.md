# secstore

`secstore` is a local machine secret vault for Linux. It encrypts secrets on
disk with age, retrieves them on demand for applications such as DSC, and can
publish files to a protected, non-swappable tmpfs for Docker Compose. It ships
as a native executable with no Go or age runtime dependency.

## Getting started

Download the `.deb` or `.rpm` package for your architecture from
[GitHub Releases](https://github.com/Bpoe/secstore/releases), then install it.

```sh
sudo apt install ./secstore_*.deb     # Debian / Ubuntu
# or
sudo dnf install ./secstore-*.rpm     # Fedora / RHEL
```

Add a secret and retrieve it from the encrypted vault.

```sh
sudo secstore add --name app/db_password
sudo secstore get --name app/db_password
```

The first `add` creates the vault and its age identity. At a terminal,
`add` prompts on stderr and reads one line. Enter submits the value without
the terminating newline. The terminal may echo input, and Ctrl+C cancels at
the prompt. Pipes and redirected files are read to EOF and preserve every
byte, including trailing newlines.

```sh
printf '%s' "$DB_PASSWORD" | sudo secstore add --name app/db_password
sudo secstore add --name app/db_password < secret.txt
sudo secstore remove --name app/db_password
```

`get` authenticates the entire secret in memory and writes the original bytes
to stdout without appending a newline. Missing secrets, a missing vault, and
unrecognized logical vault names return empty output and success. Errors go to
stderr. Protect the retrieved value as plaintext, including in process memory
and anywhere stdout is sent.

The removal of `init` is a breaking CLI change. Remove that command from
provisioning scripts. Existing encrypted vaults work without migration.

## DSC

The package installs `secstore.dsc.extension.json` beside the executable in
`/usr/bin`, where DSC can discover it on its normal search path. Use a DSC
runtime that supports command-based secret extensions, such as
[DSC 3.4.0-preview.5](https://github.com/PowerShell/DSC/releases/tag/v3.4.0-preview.5).
Run DSC with root privileges so the extension can access the local vault.

Use either of these expressions as a property value in a resource that accepts
DSC secure values.

```yaml
password: "[secret('app/db_password')]"
```

```yaml
password: "[secret('app/db_password', 'secstore')]"
```

Secstore reads the authoritative encrypted vault immediately after `add`.
The DSC command protocol expects nonempty, single-line UTF-8 text. In
3.4.0-preview.5, DSC trims trailing newline characters, rejects multiline
results, and treats empty output as no result. It sends a secure string to the
resource, or a secure object when the text is a JSON object. Secstore itself
preserves arbitrary bytes. See the
[DSC secret extension implementation](https://github.com/PowerShell/DSC/blob/v3.4.0-preview.5/lib/dsc-lib/src/extensions/secret.rs).

## Docker Compose

File-based consumption requires a Linux kernel with tmpfs `noswap` support
(upstream 6.4+) and root mounting privileges. Add the secret, then enable the
optional service to hydrate it now and before Docker starts.

```sh
sudo secstore add --name app/db_password
sudo systemctl daemon-reload
sudo systemctl enable --now secstore-hydrate.service
```

The service can run before the first secret is added. It uses `0444` file
permissions for unprivileged container users, with root-owned `0700` host
directories restricting access. Packages leave service enablement to the
administrator.

Reference the hydrated host file as a Compose secret.

```yaml
services:
  app:
    image: your-app-image
    secrets:
      - db_password

secrets:
  db_password:
    file: /run/secrets-store/app/db_password
```

Configure your application to read `/run/secrets/db_password`. After changing
a secret, hydrate again and recreate affected containers to refresh their
file bind mounts.

## Configuration and design

`add` holds the exclusive vault lock while it initializes or writes the vault.
`remove` and `hydrate` take that lock when a vault exists and lock the runtime
directory while modifying existing runtime state. `get` reads directly from
the vault without locking, even if a hydrated file exists.

`secstore --help` lists the commands and environment overrides.

```sh
SECSTORE_VAULT_DIR=/var/lib/secstore
SECSTORE_RUN_DIR=/run/secrets-store
SECSTORE_RUN_SIZE=16M
SECSTORE_FILE_MODE=0400
```

Back up `identity.txt` along with the encrypted blobs and protect the backup.
Anyone possessing both can decrypt the secrets.

See [doc/design.md](doc/design.md) for storage layout, command behavior,
hydration guarantees, security boundaries, migration from the original Bash
script, systemd ordering, and troubleshooting.

## Development

Requires Go 1.26 or newer. The implementation uses age for encryption and
`golang.org/x/term` for terminal detection. The CLI uses Go’s standard flag
parser and buffered terminal input.

```text
cmd/secstore/          Executable entrypoint
internal/secstore/     Implementation and tests
packaging/            Native package definition and systemd unit
doc/design.md         Design and operational details
```

Build and install from source. Install the systemd unit for file-based consumption.

```sh
CGO_ENABLED=0 go build -trimpath -o secstore ./cmd/secstore
sudo install -m 0755 secstore /usr/bin/secstore
sudo install -m 0644 secstore.dsc.extension.json /usr/bin/secstore.dsc.extension.json
sudo install -m 0644 packaging/systemd/secstore-hydrate.service /etc/systemd/system/secstore-hydrate.service
```

Run the unit tests and vet:

```sh
go test -race ./...
go vet ./...
```

Linux mount tests use a private mount namespace and only synthetic secrets:

```sh
go test -c -o secstore.test ./internal/secstore
sudo unshare --mount --propagation private \
  env SECSTORE_MOUNT_TEST=1 ./secstore.test -test.run '^TestRuntimeIntegration$'
```

Optionally verify interoperability with an installed legacy age CLI:

```sh
SECSTORE_TEST_AGE="$(command -v age)" go test -run '^TestAgeCLICompatibility$' ./internal/secstore
```

The amd64 CI job extracts the Debian package and runs the CLI and DSC
integration tests with synthetic values. The same tests can run locally
against an extracted package and a DSC 3.4.0-preview.5 binary.

```sh
sudo python3 tests/cli.py /path/to/package/usr/bin/secstore
sudo bash tests/dsc.sh /path/to/package/usr/bin /path/to/dsc
```

### Build native packages

[nFPM](https://nfpm.goreleaser.com/) is a build-time tool only:

```sh
go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.47.0
export SECSTORE_VERSION=0.0.0-dev
export SECSTORE_ARCH=amd64
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/secstore ./cmd/secstore
nfpm package --config packaging/nfpm.yaml --packager deb --target dist/
nfpm package --config packaging/nfpm.yaml --packager rpm --target dist/
```

For ARM64, set both `SECSTORE_ARCH` and `GOARCH` to `arm64`. For ARMv7, use
`SECSTORE_ARCH=arm7`, `GOARCH=arm`, and `GOARM=7`. The package architecture must
match the binary you build. Set `SECSTORE_VERSION` to the intended version;
CI uses `0.0.0-dev.<run number>` for development snapshots. Release packages
use the stable tag version without its leading `v`.

`packaging/archive.sh` creates the archive and checksum list from `dist/`.
Run it from the repository root after building both native packages, with
`SECSTORE_VERSION`, `SECSTORE_ARCH`, and `RUNNER_TEMP` (a temporary staging
directory) set.

`.github/workflows/ci.yaml` checks formatting, vet, race-enabled tests, and
real noswap mounts, then uploads static binaries and `.deb`/`.rpm` packages
for amd64, arm64, and ARMv7, alongside archives and checksums. It runs for
branch pushes and pull requests, and is reused by the release workflow.
Development snapshots remain available as CI artifacts.

## Releases

The release workflow must first be merged into `main` and included in the
commit being tagged. Choose an unused stable `vX.Y.Z` version and a reviewed
commit already in `main`. For example, to tag the fetched tip of `main`:

```sh
git fetch origin
git tag -a v1.2.3 origin/main -m "secstore v1.2.3"
git push origin refs/tags/v1.2.3
```

Both annotated and lightweight tags are supported. The
[release workflow](.github/workflows/release.yaml) rejects prerelease tags,
build metadata, leading-zero version components, commits outside `main`, and
existing releases (including drafts). Tags without the `v` prefix do not
trigger releases.

Release builds use the exact tagged commit and the same checks and packaging
as ordinary CI. Tests run on the Linux runner's native architecture; ARM
packages are cross-compiled. Native ARM execution and package
installation/lifecycle tests are not part of the release gate.

Each release includes:

- `secstore-vX.Y.Z-linux-<arch>.tar.gz`, where `<arch>` is `amd64`, `arm64`,
  or `arm7` (ARMv7).
- `secstore_X.Y.Z_<arch>.deb`, using Debian architectures `amd64`, `arm64`,
  or `armhf` (ARMv7).
- `secstore-X.Y.Z-1.<arch>.rpm`, using RPM architectures `x86_64`, `aarch64`,
  or `armv7hl` (ARMv7).
- `SHA256SUMS` covering all downloadable archives and packages.

Archives have a versioned root containing the executable and DSC manifest in
`bin/`, the systemd unit under `packaging/systemd/`, the README, design document,
and license. They do
not initialize a store or install/enable a service. Native packages remain the
recommended installation method.

Download `SHA256SUMS` alongside your chosen assets and verify them on Linux:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

After all checks pass, the workflow downloads the same run's build artifacts,
verifies their exact filenames and checksums, and rechecks the tag's commit.
It creates a **draft normal release**, not a prerelease. Review the assets,
source commit, and workflow results in **Releases**, then publish manually.
The workflow never creates or moves tags, overwrites releases, or publishes
automatically. It uses the built-in `GITHUB_TOKEN`; no additional secret is
required.

### Failures and retries

Build, source, API, or asset-verification failures prevent draft creation.
Inspect the failed job's logs before retrying. Re-run failed jobs while the
original artifacts remain available; use **Re-run all jobs** if artifacts
have expired or need rebuilding so the replacement payloads pass the checks.

An existing draft or published release stops the run. A partially failed
upload can leave an incomplete draft: inspect it and remove it manually only
after review before retrying the same unchanged tag. For source fixes, merge
the fix and push a new version tag. Never move an existing release tag.
