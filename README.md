# Outpost Server

Independent, clean-room Go reimplementation of the **Output Messenger server** protocol.

Output Messenger (official client, Output Messenger Server 3.0.16) speaks an XMPP-style XML stream over TCP on port `14121` with an Output-Messenger-specific payload layer (`cmd=` / `mt=` attributes, `cmd='46'` presence snapshots, `cmd='44'` room lists, `cmd='74'/'89'` read-state sync, SI/bytestream file transfers, etc.).

Outpost Server replaces the official server so clients can run against it with no artificial restrictions on stanza shape, with our own storage and our own rules. The companion desktop client is [Outpost Phoenix](https://github.com/angelolandingin-dev/outpost-phoenix); stock Outpost and the official client are the compatibility targets.

## Isolation (runs next to everything else)

The server keeps its own paths and never touches Output Messenger, Outpost or Phoenix data:

| Thing | Path / default |
| --- | --- |
| Config | `%APPDATA%\outpost-server\config.json` |
| Data (SQLite DB, files) | `%LOCALAPPDATA%\outpost-server\data\` |
| Default listener | `:14121` (same port the official server uses, so it can serve official clients; run only one server per machine/port) |

## Quick start

```powershell
# 1. Create a user (SQLite DB is created on first run)
go run ./cmd/outpost-server adduser -login alice -password secret -name "Alice" -group "Dev" -role A

# 2. Start the server
go run ./cmd/outpost-server serve
# outpost-server 0.1.0 listening on [::]:14121 (domain=a, data=...)

# Or with overrides
go run ./cmd/outpost-server -listen 127.0.0.1:14121 -data C:\outpost-data serve
```

Point Outpost Phoenix (or stock Outpost / the official client) at `127.0.0.1:14121` and sign in with the login/password created above. JIDs are `<numeric-id>@<domain>` (default domain `a`, e.g. `1@a`).

Other commands: `listusers`, `passwd -login <id-or-name> -password <new>`, `version`.

## Status

Implemented and covered by raw-TCP protocol tests (`internal/server/server_test.go`):

- Stream open/restart, pre/post-auth stream features (`PLAIN` SASL mechanism, `bind`, `session`)
- SASL PLAIN authentication, `success` with `Detail` login-settings string (`^`-separated fields, server version, acknowledgement enabled, etc.)
- Resource bind (`sid`, bound JID), session, ping, disco#info, version, roster get, vCard get/set
- `cmd='46'` presence snapshot after roster, initial/away presence broadcast, unavailable on disconnect
- 1:1 chat relay with `from` bound to the authenticated JID, multi-session echo to the sender's other connections, offline message queue and replay on first presence

Next milestones (tracked in `docs/reverse-engineering/`):

- Rooms / MUC (join presence, occupant fan-out, room config muc#owner, room photos cmd114/115/44, history)
- Chat log sync (mt=15, cmd61/74/89, starred messages, pins cmd142/151, reactions vm/voted)
- SI + bytestream file routing (file relay / streamhost)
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
go test ./...
go build -trimpath -o outpost-server.exe ./cmd/outpost-server
```

CI (`.github/workflows/ci.yml`) runs vet + tests on Linux and Windows. Pushing a `v*` tag builds cross-platform binaries (`.github/workflows/release.yml`) and publishes a GitHub release with generated notes.
