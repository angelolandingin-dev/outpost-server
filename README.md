# Outpost Server

Independent, clean-room Go reimplementation of the **Output Messenger server** protocol, with an embedded authenticated Web Admin console and a native Windows desktop manager (**Outpost Server Manager**).

Outpost Server replaces the official server so clients can run against it with no artificial restrictions on stanza shape, with our own storage and rules. The companion desktop client is [Outpost Phoenix](https://github.com/angelolandingin-dev/outpost-phoenix).

## Isolation (runs next to everything else)

The server keeps its own paths and uses the non-overlapping `151xx` port range (+1000 offset from official Output Messenger Server's `14118-14135`), so it coexists cleanly with Output Messenger Server, Output Messenger, Outpost stable, and Outpost Phoenix:

| Thing | Path / default |
| --- | --- |
| Install folder (Windows installer) | `%LOCALAPPDATA%\OutpostServer\` (`OutpostServerManager.exe` + `outpost-server.exe`) |
| Config | `%APPDATA%\outpost-server\config.json` |
| WebView2 profile | `%APPDATA%\outpost-server\WebView2\` |
| Data (SQLite DB, TLS cert/key, files, photos) | `%LOCALAPPDATA%\outpost-server\data\` |
| XMPP listener | `0.0.0.0:15121` (plain + STARTTLS; auto-generates persistent ECDSA cert in `data/tls.crt` + `0600` `data/tls.key`) |
| Web Admin console | `http://127.0.0.1:15123` (embedded HTTP/HTTPS UI + JSON API, authenticated by admin account) |
| File relay listeners | `0.0.0.0:15122` (TLS) and `0.0.0.0:15135` (plain SOCKS5) |

On loopback (`127.0.0.1` / `::1`), plaintext and STARTTLS are both accepted unless `-require-tls` is set. On non-loopback binds (for example `-listen :15121`), STARTTLS is required before SASL PLAIN unless `-allow-insecure-remote` is passed explicitly.

## Quick start

### Desktop Manager (Windows)

Install `Outpost-Server-Setup-vX.Y.Z.exe` from Releases (or run the portable `Outpost-Server-Manager-windows-amd64.exe`). On first launch, create your initial administrator account right inside the app, add users/rooms, and connect **Outpost Phoenix** to `127.0.0.1:15121`. Closing the window keeps the server running in the Windows system tray.

### Headless CLI + Web Admin

```powershell
# Start the server (also serves the Web Admin UI at http://127.0.0.1:15123)
go run ./cmd/outpost-server serve

# Or create users directly from CLI (omit -password to prompt, or pass -password-stdin)
go run ./cmd/outpost-server adduser -login alice -password secret -name "Alice" -group "Dev" -role A
```

Serve flags: `-listen`, `-admin-listen`, `-admin-tls`, `-allow-plaintext-admin`, `-no-admin`, `-relay-listen`, `-relay-tls-listen`, `-public-host`, `-no-relay`, `-data`, `-config`, `-tls-cert`, `-tls-key`, `-no-tls`, `-require-tls`, `-allow-insecure-remote`, `-max-file-bytes`, `-max-photo-bytes`, `-service`.

Other CLI commands: `service` (Windows Service entrypoint), `listusers`, `passwd -login <id-or-name> [-password <new> | -password-stdin]`, `version`.

## Implemented features

- **Admin GUI & Desktop Manager (`v0.4.0`)**: Embedded Web Admin (`127.0.0.1:15123`) and native Wails v2 Windows desktop app (`Outpost Server Manager` with system tray, Start/Stop/Restart control, autostart toggle, dark/light themes) covering first-run admin setup, user/department CRUD + password reset + session kick, room + member role management, live sessions, storage/offline queue management, TLS certificate inspection/regeneration, and server configuration.
- **Core XMPP & Security**: Stream open/restart, auto/custom STARTTLS, SASL PLAIN (600k PBKDF2-HMAC-SHA256, dummy verify, attempt limits), 65-field `Detail`, unique resource bind (`<conflict/>` / `remotelogout`), roster, vCard (`<filter>` exclusion + `<PHOTO>` broadcast), presence (`cmd='46'`, `invisible`, multi-session echo), 1:1 DM relay + `<serverdelivered/>` + durable offline queue.
- **Rooms / MUC, History & File Relay (`v0.3.0`)**: Persistent SQLite rooms & member roles (`O`/`A`/`M`), `muc#owner`/`muc#admin`, `cmd='44'`/`86`/`112`/`126`/`142`, persistent message history (`mt='15'` + `cmd='61'`), edits/deletes/reactions/votes/receipts/stars, `cmd='151'` DM pins, `cmd='74'`/`89` read/ack sync, `cmd='143'` client settings, SI/bytestream file relay (`15122` TLS / `15135` plain) with offline file storage & quotas, and user/room photo sync (`cmd='102'`/`114`/`115`).

## Build & release

```powershell
node --check internal/admin/ui/app.js
go vet ./...
go test -race ./...
go build -trimpath -o outpost-server.exe ./cmd/outpost-server
go build -tags desktop,production -trimpath -ldflags "-s -w -H windowsgui" -o Outpost-Server-Manager.exe ./cmd/outpost-server-gui
```

CI (`.github/workflows/ci.yml`) runs JS syntax checks, `go vet`, `go test -race ./...`, CLI build, and Windows Desktop Manager build on Linux and Windows. Pushing a `v*` tag (`.github/workflows/release.yml`) builds cross-platform CLI binaries, `Outpost-Server-Manager-windows-amd64.exe`, the NSIS installer `Outpost-Server-Setup-v<ver>.exe`, and `SHA256SUMS.txt`.
