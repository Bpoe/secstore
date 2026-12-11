# secstore design

This design is based on the original
[secstore setup and usage document](https://github.com/Bpoe/homelab/blob/main/scripts/secstore.md)
and its [Bash implementation](https://github.com/Bpoe/homelab/blob/main/scripts/secstore).
Secstore preserves the original environment overrides, local X25519 identity,
encrypted file layout, and advisory lock. Installation and
development instructions are in the [README](../README.md).

## Goals and scope

Secstore assigns a small local vault to each Linux node. Only secrets explicitly
added to that node are stored there; the node does not need credentials for an
upstream vault. DSC and other local consumers can retrieve secrets on demand.
Docker Compose and other file-based consumers can use optional hydration.

Secrets are encrypted at rest and plaintext files are written only to a
non-swappable tmpfs. Hydrated files survive service restarts but disappear on
reboot. Secret values enter through stdin, never through command-line arguments.
The interface remains independent of the underlying encryption implementation.

Secstore is not a remote vault, a secret-distribution service, or a defense
against root compromise. Listing, rotation, dehydrate, and health commands are
outside the current four-command scope.

## Implementation

`cmd/secstore` is a thin executable entrypoint. `internal/secstore` implements
command parsing, filesystem operations, encryption, locking, and Linux support
using ordinary functions and a small store struct. There are no CLI frameworks,
factories, or dependency injection frameworks.

The standard library provides configuration, streaming I/O, rooted filesystem
access through `os.Root`, and Linux mount/flock system calls. The
[`filippo.io/age`](https://filippo.io/age) library provides encryption and
compatibility with existing vaults. The CLI uses `flag.FlagSet` for parsing,
`golang.org/x/term` for terminal detection, and buffered standard input. The
statically built executable has no dependency on an external age CLI, shell,
mount utility, shared library, or language runtime.

Hydration requires Linux tmpfs `noswap` support (upstream 6.4+, subject to
distribution backports), `/proc`, and root mounting privileges (`CAP_SYS_ADMIN`).
Non-Linux builds can display help but cannot operate a vault.

## Command behavior

```text
secstore add --name <name>
secstore get --name <name> [--vault <vault>]
secstore remove --name <name>
secstore hydrate
```

The first `add` initializes the vault and generates a local age X25519
identity under the exclusive lock. Existing identities are validated and
reused. If encrypted secrets exist and the identity is missing, the operation
fails. An invalid identity is preserved for recovery. The removal of `init`
is a breaking CLI change. Existing vaults require no migration.

For terminal input, `add` prompts on stderr and accepts one line when Enter
is pressed, excluding the terminating newline. The terminal may echo input.
Ctrl+C cancels at the prompt before the operation can acquire the vault lock.
For piped or redirected input, `add` streams exact bytes through EOF into age
encryption. It atomically replaces the encrypted blob. Run
`hydrate` to publish changes to the runtime files.

```sh
sudo secstore add --name kea/db_password
printf '%s' "$TSIG_KEY" | ssh node1 'sudo secstore add --name bind/ddns_tsig'
sudo secstore get --name kea/db_password
```

`get` opens the requested encrypted blob and the age identity, then decrypts
and fully authenticates the blob in memory before writing the original bytes
to stdout. The default vault and `--vault secstore` point to the same local
vault. Other vault names are unsupported logical identifiers. A missing
secret, missing vault, or unsupported vault name returns success with empty
stdout. An unsafe path, invalid identity, missing identity for an existing
secret, or unreadable or unauthentic ciphertext returns an error on stderr.

`remove` deletes the encrypted blob and its runtime copy, when present, and
prunes empty parent directories. Removing a missing name succeeds, including
on a new installation. Any existing runtime state must pass the filesystem
and mount checks before modification.

`hydrate` authenticates and publishes the encrypted secrets to the protected
tmpfs and clears stale runtime files. It runs as a no-op before the first
`add` if runtime state is absent, or reconciles existing protected runtime
state if the encrypted vault is empty or absent. Only `add` can initialize
the vault. Only hydration with encrypted secrets needs to prepare tmpfs.

Names consist of slash-separated components matching
`[A-Za-z0-9][A-Za-z0-9._-]*`. Absolute paths, empty components (including a
trailing slash), `.`/`..`, whitespace, control characters, and symlinks are
rejected. A name cannot be both a file and a directory: for example, `app`
and `app/password` cannot be hydrated together. Remove the conflicting name
before switching layouts.

Help is available with `secstore --help` without root privileges.
Errors and progress go to stderr; failures exit with status 1.

## Storage and configuration

```text
/var/lib/secstore/              0700
  identity.txt                 0600 (unencrypted private key)
  .lock                        0600
  secrets/                     0700
    kea/db_password.age         0600
    bind/ddns_tsig.age          0600

/run/secrets-store/             0700 (tmpfs, noswap)
  kea/db_password               0400 by default
  bind/ddns_tsig                0400 by default
```

Environment variables use these defaults; empty values also select the default:

```sh
SECSTORE_VAULT_DIR=/var/lib/secstore
SECSTORE_RUN_DIR=/run/secrets-store
SECSTORE_RUN_SIZE=16M
SECSTORE_FILE_MODE=0400
```

`SECSTORE_RUN_SIZE` accepts a positive byte count with an optional K/M/G/T/P or
percentage suffix supported by tmpfs. It applies when creating a mount, not
when reusing an existing one. `SECSTORE_FILE_MODE` is an octal permission mode
from `0000` to `0777`; all managed directories remain `0700`.

Vault and runtime paths must be separate, non-overlapping directory trees with
trusted, root-controlled ancestors. The runtime directory must be dedicated to
secstore: hydration removes files that have no backing blob. Symlinked paths
and nested/stacked runtime mounts are rejected. A pre-existing runtime mount
must be writable tmpfs with `noswap`; there is no fallback to disk or swappable
tmpfs. Newly created mounts also use `nosuid,nodev,noexec`.

For overrides with sudo, set them on the privileged command:

```sh
sudo env SECSTORE_FILE_MODE=0444 secstore hydrate
```

`add` holds the exclusive `.lock` while initializing and writing the vault.
`remove` and `hydrate` use the same lock when the vault exists. The timeout is
30 seconds. Interactive input is collected before locking.

When changing existing runtime files, `remove` and `hydrate` also lock the
runtime directory itself. They take the vault lock first when both are needed.
If runtime state survives without a vault, cleanup rechecks for a vault under
the runtime lock. When a vault has appeared, the command releases the runtime
lock and proceeds under the vault lock using the current encrypted state.

`get` reads without locking or creating any files or directories. Atomic
replacement and a stable identity let readers get a complete old or new
value. A lookup racing with removal, directory replacement, or first
publication can return no result. Each opened parent directory stays open
while the lookup continues, and symlinks are rejected.
Use the same vault path for processes sharing a runtime directory. Do not
modify either tree or its mounts outside Secstore while it is running.

### Hydration and failure behavior

All blobs are fully decrypted and authenticated into a private staging
directory **inside the verified runtime tmpfs** before any live secret is
replaced. A decryption error leaves the existing runtime files and stale files
unchanged and removes that attempt's staged plaintext.

Publishing uses an atomic rename for each file: readers do not encounter a
missing or partially written replacement. This is **not a transaction across
the whole set**; readers may observe a mix of old and new versions while
publishing, and a publication/cleanup I/O error can leave a partial update.
The error is reported and a later successful hydration converges the store.
An abrupt process termination can leave staging files, which are removed on
the next successful hydration or on reboot.

Existing file descriptors and Docker file bind mounts retain the old inode
after replacement. Recreate affected Compose containers to pick up changed
secrets; deleting a path does not revoke copies already open or mounted.

### Migrating from the Bash script

Keep the existing vault and install the Go binary at `/usr/bin/secstore`.
Move any old `/usr/local/sbin/secstore` script aside so it cannot shadow the
new executable on `PATH`. Replace the old service unit as well; an existing
`/etc/systemd/system/secstore-hydrate.service` overrides a packaged unit in
`/usr/lib/systemd/system`.

The `age-keygen`-generated `identity.txt` (one X25519 key, with optional
comments) and binary `.age` blobs are read directly; no re-encryption is needed.
The library also writes files readable by the age CLI. Encryption remains
X25519 even though newer age releases support additional identity types.

## Security boundaries

Back up the identity together with the encrypted blobs and protect that backup.
Losing the identity makes the blobs unrecoverable. Possessing both the identity
and ciphertext permits decryption: this design does not defend against root
compromise or a complete disk/backup disclosure. Plaintext runtime *files*
cannot swap, but `noswap` does not lock process memory or prevent core dumps.
On-demand retrieval exposes the plaintext in process memory and on stdout.
Consumers are responsible for protecting the value.

## DSC secret extension

The command-based manifest `secstore.dsc.extension.json` registers
`Poe/Secstore` and maps `secret()` directly to `secstore get --name` and optional
`--vault`. DSC discovers the installed manifest on its normal search path.
The DSC process needs root access to use Secstore.

```yaml
password: "[secret('app/password', 'secstore')]"
```

The vault argument is optional. Empty output allows DSC to query other
registered extensions. In DSC 3.4.0-preview.5, the protocol supports nonempty,
single-line UTF-8 text, trims trailing newlines, and wraps text in
`secureString` or a JSON object in `secureObject`. The resource must accept
the applicable secure representation. The vault and `get` preserve binary,
empty, and multiline values for consumers that can handle them. See the
[DSC secret extension implementation](https://github.com/PowerShell/DSC/blob/v3.4.0-preview.5/lib/dsc-lib/src/extensions/secret.rs).

## Docker Compose and systemd

The included service calls `/usr/bin/secstore hydrate`. Native packages install
it in `/usr/lib/systemd/system`; a source installation can install it manually:

```sh
sudo install -m 0644 packaging/systemd/secstore-hydrate.service /etc/systemd/system/secstore-hydrate.service
sudo systemctl daemon-reload
sudo systemctl enable secstore-hydrate.service
sudo systemctl start secstore-hydrate.service
```

The unit can run before any secrets are added. It hydrates before Docker starts and sets `SECSTORE_FILE_MODE=0444`.
Standalone Compose bind-mounts file secrets and does not implement their
`uid`, `gid`, or `mode` settings. `0444` lets unprivileged container users read
explicitly mounted secrets; the root-owned `0700` host directory tree blocks
unprivileged host users from reaching them. Use a systemd override with `0400`
if all consumers can read root-only files.

```yaml
services:
  kea:
    image: iscproject/kea:latest
    secrets:
      - kea_db_password
    environment:
      KEA_DB_PASSWORD_FILE: /run/secrets/kea_db_password

secrets:
  kea_db_password:
    file: /run/secrets-store/kea/db_password
```

The image must support the indicated file-based configuration.

`WantedBy=docker.service` pulls in hydration; `Before=docker.service` provides
ordering. Like the original unit, this is a **weak dependency**: hydration
failure does not prevent Docker from starting. If that is required, add a
Docker drop-in with `Requires=secstore-hydrate.service` in its `[Unit]` section.
Stopping the oneshot unit does not erase or unmount secrets. To hydrate again
after adding secrets, run `sudo secstore hydrate` or restart the unit.

If overriding the vault path in the unit, update `RequiresMountsFor` as well.
Do not isolate the service's mount namespace: Docker must see the host mount.

## Diagnostics

```sh
findmnt /run/secrets-store
findmnt -n -o OPTIONS --target /run/secrets-store
sudo systemctl status secstore-hydrate.service
sudo journalctl -u secstore-hydrate.service
```

If mounting with `noswap` fails, check kernel support and mounting privileges.
An existing tmpfs without `noswap` is rejected even if system swap is disabled.
Do not unmount a live store while consumers use it; arrange downtime before
recreating the mount. A full tmpfs causes hydration to fail rather than spill
plaintext onto disk; provision enough space for live files and staged
replacements together.

## Native packaging

`packaging/nfpm.yaml` builds `.deb` and `.rpm` packages from the same static
binary. Native packages install the executable and DSC manifest in `/usr/bin`,
along with the optional systemd unit and the license. Packages do not include
vault contents or identities and declare no runtime dependencies on DSC, Go,
or age.

Installation does not initialize a vault, mount tmpfs, enable a service, or
restart Docker. The first `add` initializes the vault. Administrators enable
hydration when they need runtime files. Before uninstalling an enabled service, disable it with
`systemctl disable --now secstore-hydrate.service`. After removal, run
`systemctl daemon-reload`. Existing vault and runtime data are not package-owned
and are never deleted by package removal.

Stable `vX.Y.Z` tags on commits already in `main` invoke the same CI checks and
package builds used for development snapshots. Release package versions omit
the tag's leading `v`; ordinary branch/PR builds retain
`0.0.0-dev.<run number>`. Linux amd64, arm64, and ARMv7 packages are built from
the exact tagged commit. ARM binaries are cross-compiled, not natively tested.

Release archives additionally contain the README and this design document,
alongside the executable, DSC manifest, systemd unit, and license in a versioned
directory.
Archives do not change package installation or service-enablement behavior.

The release workflow verifies the same run's assets and SHA-256 checksums,
rechecks the remote tag's commit, and refuses existing releases, including
drafts. Only the final draft-creation job has repository-content write access.
Successful runs create drafts for manual review and publishing; they do not
publish automatically. Package installation/lifecycle tests are not part of
this gate. See [Releases](../README.md#releases) for tag rules, asset naming,
checksum verification, and failure/retry procedures.
