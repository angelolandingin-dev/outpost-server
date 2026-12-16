# Outpost Server

Independent, clean-room Go reimplementation of the **Output Messenger server** protocol.

Output Messenger (official client, Output Messenger Server 3.0.16) speaks an XMPP-style XML stream over TCP with STARTTLS and an Output-Messenger-specific payload layer (`cmd=` / `mt=` attributes, `cmd='46'` presence snapshots, `cmd='44'` room lists, `cmd='74'/'89'` read-state sync, SI/bytestream file transfers, etc.).

Outpost Server replaces the official server so clients can run against it with no artificial restrictions on stanza shape, with our own storage and our own rules. The companion desktop client is [Outpost Phoenix](https://github.com/angelolandingin-dev/outpost-phoenix); stock Outpost and the official client are the compatibility targets.

## Isolation (runs next to everything else)

The server keeps its own paths and uses the non-overlapping `151xx` port range (+1000 offset from official Output Messenger Server's `14118-14135`), so it never touches or collides with Output Messenger Server, Output Messenger, Outpost, or Phoenix:

| Thing | Path / default |
| --- | --- |
| Config | `%APPDATA%\outpost-server\config.json` |
| Data (SQLite DB, TLS cert/key, files) | `%LOCALAPPDATA%\outpost-server\data\` |
| Default listener | `127.0.0.1:15121` (plain + STARTTLS; auto-generates persistent self-signed ECDSA cert in `data/tls.crt` + `0600` `data/tls.key`) |

On loopback (`127.0.0.1` / `::1`), plaintext and STARTTLS are both accepted unless `-require-tls` is set. On non-loopback binds (for example `-listen :15121`), STARTTLS is required before SASL PLAIN unless `-allow-insecure-remote` is passed explicitly.

## Quick start

```powershell
# 1. Create a user (SQLite DB is created on first run; omit -password to prompt, or pass -password-stdin)
go run ./cmd/outpost-server adduser -login alice -password secret -name "Alice" -group "Dev" -role A

# 2. Start the server
go run ./cmd/outpost-server serve
# outpost-server 0.2.0 listening on 127.0.0.1:15121 (domain=a, tls=true, data=...)

# Or with overrides (global flags work before or after the subcommand)
go run ./cmd/outpost-server serve -listen 127.0.0.1:15121 -data C:\outpost-data
```

Point Outpost Phoenix (or stock Outpost / the official client) at `127.0.0.1:15121` and sign in with the login/password created above. JIDs are `<numeric-id>@<domain>` (default domain `a`, e.g. `1@a`).

Serve flags: `-listen`, `-data`, `-config`, `-tls-cert`, `-tls-key`, `-no-tls`, `-require-tls`, `-allow-insecure-remote`.

Other commands: `listusers`, `passwd -login <id-or-name> [-password <new> | -password-stdin]`, `version`.

## Status

Implemented and covered by unit and `-race` tests across `internal/xmlstream`, `internal/store`, `internal/config`, and `internal/server`:

- Stream open/restart, STARTTLS upgrade (auto-generated or supplied cert), pre/post-auth stream features (`PLAIN` SASL mechanism, `starttls`, `register`, `bind`, `session`)
- SASL PLAIN authentication (PBKDF2-HMAC-SHA256 600,000 iterations, constant-time dummy verification on unknown users, per-connection attempt limit), `success` with 65-field `Detail` login-settings string
- Resource bind (`sid`, unique resource conflict / `remotelogout="1"` eviction), session, ping, disco#info, version, roster get (`fullrefresh="1"`, dates, `<uid>@a/om` JIDs, `<group>` child), vCard get/set (exclusion `<filter>`, `<PHOTO>`, peer broadcast)
- `cmd='46'` presence snapshot after roster, initial/away/invisible presence broadcast, multi-session presence echo, unavailable on final session disconnect
- 1:1 chat relay with `from` bound to authenticated JID, `<serverdelivered/>` receipts, multi-session echo preserving original `to`, event receipt echoing, durable offline queue (`ListOffline` -> deliver with `dt` + `<delay>` -> `DeleteOfflineIDs`)

Next milestones (tracked in `docs/reverse-engineering/`):

- Rooms / MUC (join presence, occupant fan-out, room config muc#owner, room photos cmd114/115/44, history)
- Chat log sync (mt=15, cmd61/74/89, starred messages, pins cmd142/151, reactions vm/voted)
- SI + bytestream file routing (file relay / streamhost on `15135`/`15122`)
- Client settings cmd143, profile photo zip (cmd102/up/down), IP-range mode

## Reverse engineering

Everything is reconstructed from the shipped official binaries (`OutputMessengerServerSetup_64bit.exe`, v3.0.16, decompiled with ilspycmd) and the client-side protocol knowledge in `C:\GithubRepos\REA-output`. The server decompile (OM.OMLinkServerPro, OM.OMLSDB, ServerManagerOM, etc.) is documented in:

- `docs/reverse-engineering/01-server-architecture.md` — assemblies, roles, ports, connection tiers
- `docs/reverse-engineering/02-protocol-handlers.md` — stanza handlers and command dispatch
- `docs/reverse-engineering/03-config-and-storage.md` — config, DB schema, file layout
- `docs/reverse-engineering/04-flows.md` — client-visible flows (login, presence, DM, rooms, files, sync)

## Build & release

```powershell
go vet ./...
go test -race ./...
go build -trimpath -o outpost-server.exe ./cmd/outpost-server
```

CI (`.github/workflows/ci.yml`) runs vet + `-race` tests on Linux and Windows. Pushing a `v*` tag builds cross-platform binaries (`.github/workflows/release.yml`) and publishes a GitHub release with generated notes.
