# Secstore: DSC Secret Extension and Automatic Vault Initialization

## Overview

Extend Secstore to support on-demand secret retrieval and DSC v3's native `secret()` function, independently of existing hydration to a protected tmpfs for file-based consumption.

Secstore must require no provisioning beyond package installation. The first `add` initializes the vault automatically; runtime mount preparation occurs only during hydration.

## Goals and scope

- Implement a native DSC command-based secret extension using lock-free direct vault retrieval.
- Automatically initialize the vault on `add` and remove the explicit `init` command.
- Decouple vault initialization from runtime mount preparation.
- Improve interactive secret input.
- Preserve existing vaults, storage format, security protections, and Docker Compose consumption.

Non-goals: remote secret storage or retrieval, multiple named vaults, identity rotation, storage format changes, changes to DSC/dscd/Fleet Config, JSON-RPC extension support, or backward compatibility with the `init` command.

## CLI

```text
secstore add --name <name>
secstore get --name <name> [--vault <vault>]
secstore remove --name <name>
secstore hydrate
```

Use Go’s standard `flag.FlagSet` to parse flags for each command. Existing environment variables and default paths remain unchanged. Remove `init` from the CLI, help, documentation and operational workflows; initialization is an internal detail of `add`.

### add

Add or replace a secret in the encrypted vault.

- Validate the secret name and preserve existing filesystem protections.
- Acquire the exclusive vault lock before initializing or modifying the vault.
- Create the vault and secrets directories as needed; generate the age identity if absent, or validate the existing identity.
- Encrypt the supplied secret using the local age identity and publish it using atomic file replacement.
- Do not prepare, mount or modify the runtime directory.
- Fail if encrypted secrets exist but the identity is missing. Never overwrite an existing invalid identity.
- Concurrent first-time adds must safely converge on one initialized vault and identity. Directory creation must be concurrency-safe; identity generation must occur under the exclusive vault lock.

#### Interactive input

When stdin is a terminal, prompt on stderr (`Enter secret:`). Use `golang.org/x/term` for terminal detection and `bufio.NewReader` with `ReadString('\n')` for input. Enter submits the line and the terminating newline is excluded. Keep the terminal's settings, including its echo and interrupt behavior. An input error or Ctrl+C at the prompt must leave the secret unchanged. Collect interactive input before acquiring the vault lock.

#### Non-interactive input

When stdin is a pipe or redirected file, preserve existing behavior: read until EOF, retain exact bytes (including newlines, empty input and binary data), and do not display a prompt.

```sh
printf '%s' "$PASSWORD" | sudo secstore add --name app/password
sudo secstore add --name app/password < secret.txt
```

### get

Retrieve the named secret directly from the encrypted vault.

```sh
sudo secstore get --name app/password
```

- Validate the name and open the existing vault without modifying it.
- Read the encrypted secret and local age identity, decrypt only the requested secret in memory, and fully authenticate ciphertext before emitting plaintext.
- Write original secret bytes to stdout without adding a newline or applying transformations. Diagnostics go exclusively to stderr.
- Do not acquire a vault lock, initialize the vault, create directories or lock files, create plaintext files, read hydrated copies, prepare or mount the runtime directory, or log secret values.

The encrypted vault is always authoritative, even when a hydrated copy exists.

#### Vault selection

The optional `--vault` argument supports DSC vault selection. Omitted or `secstore` selects the local vault. Any other value returns no result. The vault name is a logical identifier, never a filesystem path.

#### Output and exit behavior

| Condition | Exit status | stdout |
| --- | --- | --- |
| Secret found | 0 | Original secret bytes |
| Secret not found | 0 | Empty |
| Vault does not exist | 0 | Empty |
| Unrecognized vault name | 0 | Empty |
| Invalid secret name | Nonzero | Empty |
| Missing identity for an existing secret | Nonzero | Empty |
| Invalid identity | Nonzero | Empty |
| Decryption or authentication failure | Nonzero | Empty |
| Permission or filesystem error | Nonzero | Empty |

An absent vault or secret must be distinguished from an inaccessible or corrupt vault. Empty successful results let DSC continue querying other registered extensions.

### remove

Validate the name. Acquire the exclusive vault lock if the vault exists. Remove the encrypted secret and its hydrated copy if present, and prune empty secret directories. Succeed when the secret does not exist, including when neither the vault nor runtime state exists.

Do not initialize the vault or prepare a mount. Modify existing runtime state only after applying existing filesystem and runtime safety checks.

### hydrate

- Acquire the exclusive vault lock if the vault exists.
- Prepare the protected, non-swappable tmpfs when there are secrets to hydrate.
- Decrypt and publish stored secrets, remove stale runtime secrets, and preserve existing hydration safety and publication guarantees.
- Succeed as a no-op when no vault or runtime state exists; reconcile existing runtime state when no encrypted secrets remain.
- Never initialize the vault or generate an identity. An invalid or corrupt vault is an error, not an empty vault.

The hydration service must be able to run on a newly installed machine before any secrets have been added. Adding a secret after hydration does not automatically hydrate it; explicit hydration behavior remains unchanged.

## Locking and concurrency

Apply locking by operation rather than unconditionally during command execution.

| Command | Vault lock | Creates vault | Prepares tmpfs |
| --- | --- | --- | --- |
| add | Exclusive | Yes | No |
| get | None | No | No |
| remove | Exclusive when vault exists | No | No |
| hydrate | Exclusive when vault exists | No | When needed |

Identity generation must occur under the exclusive vault lock. Once generated, the identity is immutable; never replace it automatically. The same vault lock coordinates initialization, additions, removal and hydration. Interactive input collection occurs outside the lock.

Operations that modify an existing runtime tree also take an exclusive lock on the runtime directory itself. If a command finds runtime state before a vault exists, it rechecks for the vault under the runtime lock before deleting files. If a vault has appeared, the command releases the runtime lock, acquires the vault lock, and proceeds using the vault. When both locks are needed, acquire the vault lock first. Runtime cleanup must leave newly hydrated values consistent with the vault.

Secret retrieval is lock-free because encrypted files are published via atomic replacement and the identity is immutable. Concurrent readers may see either the old or new secret; an already-open file remains readable after replacement or deletion. Readers racing with creation, removal or replacement of a secret directory may observe not found. Resolve each directory without following symlinks and keep it open while resolving the next component. A concurrently pruned or recreated directory is a normal lookup race. Never return partial or unauthenticated plaintext. Hydration must not block readers through the vault lock. Existing filesystem and symlink protections must remain effective during concurrent access.

## DSC integration

Use the DSC command-based secret extension with `get` directly. No DSC-specific command, `--dsc` argument, additional executable or daemon.

### Extension manifest

Add `secstore.dsc.extension.json`:

```json
{
  "$schema": "https://aka.ms/dsc/schemas/v3/bundled/extension/manifest.json",
  "type": "Poe/Secstore",
  "version": "0.1.0",
  "description": "Local age-encrypted secret provider",
  "secret": {
    "executable": "secstore",
    "args": [
      "get",
      { "nameArg": "--name" },
      { "vaultArg": "--vault" }
    ]
  }
}
```

### Configuration usage

```yaml
password: "[secret('app/password')]"
```

Or explicitly select Secstore:

```yaml
password: "[secret('app/password', 'secstore')]"
```

DSC must retrieve secrets immediately after addition, without hydration or provisioning.

### Protocol limitations

The DSC command-based protocol limits the values it can consume, including multiline, empty, binary and trailing-newline-containing secrets. Secstore itself must retain support for arbitrary secret bytes; `get` must not alter or restrict values to accommodate DSC. Resources must support the secure value representation of the targeted DSC version.

Reference: [DSC v3.4.0-preview.5 secret extension implementation](https://github.com/PowerShell/DSC/blob/v3.4.0-preview.5/lib/dsc-lib/src/extensions/secret.rs). Alternative extension protocols are out of scope.

## Storage

No changes to the existing format or layout; existing vaults require no migration.

```text
/var/lib/secstore/
    identity.txt
    secrets/
        app/
            password.age
```

The first `add` creates the vault.

```text
/run/secrets-store/
    app/
        password
```

The runtime directory and tmpfs are optional for deployments exclusively using on-demand retrieval.

## Security

- Preserve root-only access, vault ownership and permission requirements, name validation, and protections against traversal and symlinks.
- Never emit plaintext before ciphertext authentication succeeds, include secret values in diagnostics, or regenerate a missing identity when encrypted secrets exist.
- Interactive input follows the terminal’s echo settings. Prefer stdin from a pipe or redirected file if the value must stay off the terminal. Do not introduce persistent plaintext storage, setuid, privilege escalation mechanisms, or secret values in command-line arguments.
- On-demand retrieval exposes plaintext through stdout and process memory. Unlike the protected hydration tmpfs, ordinary process memory is not guaranteed to be non-swappable. Consumers are responsible for protecting the retrieved value.

## Packaging

Include the extension manifest in Debian and RPM packages and release archives. Native packages install:

```text
/usr/bin/secstore
/usr/bin/secstore.dsc.extension.json
```

Verify DSC discovers the extension through its existing discovery mechanism. Installation must not initialize the vault, generate an identity, enable hydration or mount tmpfs. DSC must not become a package dependency. Preserve supported architectures and release workflows.

## Systemd

Retain the optional `secstore-hydrate.service` for file-based consumption. It must require no prior Secstore commands, succeed when no vault or runtime state exists, hydrate existing secrets when invoked, and preserve existing Docker startup ordering and security settings. No additional daemon or service is required for DSC integration.

## Testing

Use synthetic secrets throughout.

### Automatic vault initialization

- Add to a previously nonexistent vault; verify directories and identity are generated automatically.
- Verify subsequent adds preserve the identity and concurrent initial adds generate exactly one identity.
- Verify missing identity with existing encrypted secrets and invalid identity both fail.
- Verify add never prepares the runtime mount and init is no longer supported.

### Interactive input

- Use a pseudoterminal to verify Enter submits and the terminating newline is excluded.
- Verify cancellation and input errors preserve any existing secret and terminal settings.
- Verify piped and redirected input remains byte-for-byte unchanged.
- Verify the vault lock is not held while waiting for interactive input.

### Secret retrieval

- Retrieve before hydration, nested names, multiline, empty, binary and whitespace-containing values without modification.
- Retrieve updated secrets while old hydrated copies exist and when the runtime directory is absent.
- Verify nonexistent secret and vault results; no directories or files are created on lookup.
- Verify explicit secstore vault and unrecognized vault selection.
- Reject invalid names and unsafe filesystem paths; handle missing or invalid identities.
- Corrupt or truncate ciphertext; verify no partial plaintext is emitted.
- Verify diagnostics never contain secret values.

### Removal and hydration

- Remove nonexistent secrets and remove from nonexistent vaults.
- Hydrate nonexistent and empty vaults; verify stale hydrated secrets are removed.
- Verify invalid or corrupt vaults fail and neither remove nor hydrate generates an identity.
- Verify hydration service succeeds before any secrets are added.
- Verify existing tmpfs security and hydration guarantees.

### Concurrency

- Retrieve while the exclusive vault lock is held, from multiple processes, and during atomic replacement, removal/directory cleanup and hydration.
- Add concurrently to a previously nonexistent vault.
- Race runtime cleanup with first-time vault creation and verify the command reconciles against the newly created vault.
- Readers receive complete authenticated values, not-found results or appropriate errors.

### DSC integration

Use an actual supported DSC version to verify discovery, both forms of secret(), retrieval without hydration, subsequent evaluations returning updated values, missing-secret behavior, other vault names not resolving through Secstore, and secure-value consumption by resources.

### Regression

Existing encryption, hydration, filesystem security, systemd and packaging tests must continue passing except where intentionally superseded by CLI and initialization changes.

## Documentation

Update README.md and doc/design.md to describe Secstore as a general-purpose local machine secret vault. Document automatic initialization, interactive and non-interactive input, get, DSC integration, operation-specific locking, optional hydration/tmpfs and DSC protocol limitations. Preserve Docker Compose guidance, remove explicit init references and document its removal as a breaking CLI change.

## Acceptance criteria

### DSC-only deployment

```sh
sudo apt install secstore
printf '%s' "example-secret" | sudo secstore add --name demo/password
sudo secstore get --name demo/password
```

The stored value must then be available to DSC:

```yaml
password: "[secret('demo/password', 'secstore')]"
```

No mount, hydration, service enablement or additional provisioning commands.

### Interactive secret management

```sh
sudo secstore add --name demo/password
```

Prompt and complete on Enter using the terminal’s current settings.

### Docker Compose deployment

```sh
sudo apt install secstore
sudo secstore add --name app/password
sudo systemctl enable --now secstore-hydrate.service
```

The secret must be available at `/run/secrets-store/app/password`. Existing encrypted vaults and Compose secret references must work without migration.

Secstore must require no explicit provisioning beyond package installation.
