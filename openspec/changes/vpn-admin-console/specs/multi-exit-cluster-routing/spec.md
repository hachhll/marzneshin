# Spec Delta

## ADDED Requirements

### Requirement: Backward-compatible flat account metadata for devices and export folders
Each user entry in the bridge `state.json` SHALL support optional flat metadata fields `kind` (`"person"`, `"router"`, or `"device"`) and `export_folder` (a safe relative folder path inside the distribution root, rejecting absolute paths and `..` traversal). Existing v1 and v2 bridge states omitting these fields SHALL normalize cleanly with deterministic defaults (`kind: "person"`, and `export_folder` derived from profile and name).

#### Scenario: Existing bridge state without metadata normalizes without breaking bindings
- **WHEN** the CLI loads a bridge `state.json` whose user records omit `kind` and `export_folder`
- **THEN** existing UUIDs, upstreams, and routing rules remain untouched and defaults are inferred deterministically

#### Scenario: Unsafe export folder path is rejected
- **WHEN** an administrator supplies an absolute path or a path containing `..` for `--export-folder`
- **THEN** the CLI rejects the operation with a validation error before modifying `state.json` or writing any files

## MODIFIED Requirements

### Requirement: Hard isolation guard for `ai-isolated` exit nodes
Each upstream on the bridge SHALL carry a role (`ai-isolated` or `media`). An `ai-isolated` upstream SHALL accept only `ai-owner` (at most one) and `ai-user` users, SHALL reject `media-consumer` / `media-selective` / `media-router` or a second `ai-owner` binding, SHALL reject `/24` IPv4 subnet collisions with any `media` upstream (unless explicitly overridden via `--allow-same-subnet`), and SHALL allow shared registrable root domains between `ai-isolated` and `media` upstreams while emitting a non-fatal operational warning. `media` upstreams SHALL accept `media-selective` and `media-router` profiles.

#### Scenario: Binding a second user or media user to an `ai-isolated` exit is rejected
- **WHEN** an administrator attempts to bind a `media-consumer` (`media-selective`), `media-router`, or a second `ai-owner` user to an upstream marked `ai-isolated`
- **THEN** the CLI rejects the operation with a non-zero exit code and leaves the bridge state and running Xray configuration unchanged

#### Scenario: Binding a `media-router` account to a `media` exit succeeds
- **WHEN** an administrator binds `mather` with `--profile media-router --kind router` to `exit-media-1` (`role=media`)
- **THEN** the CLI registers `mather` with its own UUID, routes `user: ["mather"]` statically to `exit-media-1` with `domainStrategy: "AsIs"`, and generates its OpenWrt router bundle

#### Scenario: Binding an `ai-user` alongside an existing `ai-owner` on an `ai-isolated` exit succeeds
- **WHEN** an administrator binds `<worknode>` with `--profile ai-user` to `exit-ai` (`role=ai-isolated`), which already hosts `owner` (`profile=ai-owner`)
- **THEN** the CLI registers `<worknode>` with its own UUID, routes `user: ["<worknode>"]` statically to the `exit-ai` outbound with `domainStrategy: "AsIs"`, and leaves `owner` untouched

#### Scenario: Root domain or `/24` subnet collision between `ai-isolated` and `media` upstreams is rejected
- **WHEN** an administrator registers a `media` upstream whose `/24` IPv4 subnet matches an existing `ai-isolated` upstream without `--allow-same-subnet` (or vice versa)
- **THEN** the CLI rejects the registration to prevent subnet-wide quarantine correlation
- **AND WHEN** they share only a registrable root domain on distinct `/24` subnets
- **THEN** the CLI permits the registration and emits a non-fatal `Shared root domain` warning

### Requirement: Zero-Surface SSH CLI lifecycle for upstreams and users
The bridge SHALL provide SSH CLI commands (`upstream add/list/remove/migrate` and `user add/list/show/assign/rotate/refresh/disable/enable/remove`) that manage named upstreams and per-user UUID bindings atomically without any web panel, HTTP API, or subscription endpoint. `user add` SHALL accept optional `--kind` (`person` | `router` | `device`) and `--export-folder` metadata. `user rotate <name>` SHALL issue a fresh UUID for an existing user, re-render their credential bundle, validate the candidate Xray config with `xray -test`, and atomically update `state.json` while preserving `upstream`, `profile`, `kind`, `export_folder`, `note`, and `disabled` state (rolling back the bundle on failure). Reassigning a user or migrating all users from one `media` upstream to another SHALL update only the bridge routing configuration while preserving each user's existing UUID and client profile untouched.

#### Scenario: Rotating a user UUID invalidates the old credential without losing metadata
- **WHEN** an administrator runs `user rotate mather`
- **THEN** `mather` receives a new UUID in `state.json`, Xray is atomically reloaded after `xray -test` passes, `mather`'s credential bundle is regenerated with the new UUID, and `upstream`, `profile`, `kind`, `export_folder`, `note`, and `disabled` remain unchanged

#### Scenario: Zero-client-reconfiguration migration between media exits
- **WHEN** an administrator runs `upstream migrate exit-media-1 exit-media-2`
- **THEN** every user previously bound to `exit-media-1` is rebound to `exit-media-2` in `state.json`, Xray is atomically reloaded, and each user's UUID and client JSON profile remain unchanged

#### Scenario: Deleting an in-use upstream is prevented
- **WHEN** an administrator attempts to run `upstream remove exit-media-1` while one or more users are still bound to `exit-media-1`
- **THEN** the CLI refuses deletion and lists the bound users that must be migrated or removed first

#### Scenario: Revoking a single misbehaving user does not disrupt other users
- **WHEN** an administrator runs `user remove <name>`
- **THEN** only that user's UUID and routing rule are removed from Xray and their credential directory is deleted, while all other users' UUIDs and active bindings remain intact
