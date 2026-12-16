# Output Messenger Server 3.0.16 — architecture overview

Clean-room notes from static analysis of the official server installer
`OutputMessengerServerSetup_64bit.exe` ("Output Messenger Server V3.0.16",
Srimax Software System Private Limited). The installer is an Inno Setup package
(`innoextract 1.9`). Extracted to `C:\GithubRepos\REA-output\server-extract\app`;
managed assemblies decompiled with ilspycmd 11.3 to
`C:\GithubRepos\REA-output\server-decompiled\`.

## Assemblies

| Assembly | Size | Role |
| --- | --- | --- |
| `OMServerService.exe` | 21 KB | Windows service host (`ServiceName OutputMessengerServer` / installer `OutputMessengerServer`). On start sets CWD to its own folder and calls `main.Start()` in `OM.OMLinkServerPro`; `OnStop` calls `StopServer()`. |
| `OM.OMLinkServerPro.dll` | 1.35 MB | The whole XMPP/link server: listeners, connection tiers, stanza handlers, MUC, presence, push notifications, reports, plugins, OBO/AI, workflow, calendar, calls glue. Main namespace-less VB-origin classes. |
| `OM.OMLSDB.dll` | 1.1 MB | Data-access layer + entities (`OM.OMLSDB`, `OM.OMLSDB.DTO`, `OM.OMLSDB.Provider`, `OM.OMLSDB.Helpers`), SQLite/SQL Server/MySQL support, schema creation/migrations. |
| `OM.OMLS.dll` | 31 KB | `LSConfigure` static settings holder (ports, paths, flags). |
| `OM.Packet.dll` | 121 KB | Shared packet/XML model (client and server use the same packet classes: `Message`, `Presence`, `IQ`, `Bind`, `Session`, `RosterIq`, `Stream`, SASL classes). |
| `OM.dll`, `OM.OMCommon.dll`, `OM.Plugin*.dll`, `OM.WSHosting.dll`, `OM.MediaServer.dll`, `OM.IOSPushNotification.dll` | small | Shared helpers (constants, logging, plugin host, web/admin API self-host, media/TURN glue, APNs helpers). |
| `agsXMPP.dll` | 457 KB | Third-party XMPP library shipped alongside (the main OM server uses its own `OM.Packet` pipeline; agsXMPP is referenced by helper paths). |
| `ServerManagerOM.exe` | 2.48 MB | WinForms management console: service/DB setup, user/room/company administration, certificates. Not needed for the Go server. |
| Third-party | — | EF6 + providers, Newtonsoft.Json 13, SignalR/Owin (web API), DotNetZip/SharpZipLib, MySql.Data, Google APIs, PushSharp, DDay.iCal, TeamTalk (`VoipServer/`), SX_ResizeImage, SQLite interop (`x64/`,`x86/`). |

Install layout (besides the DLLs): `client/` (web admin + web chat static assets), `VoipServer/`, `Plugins/`, `IOSPush/`, `x64/`, `x86/`, `sys/` (zlib).

## Connection tiers inside OM.OMLinkServerPro

The binary runs several logical servers in one process (all in `MainListener`):

- **Client-facing XMPP listener ("AS" in the decompile, `ASListener`) — port 14121** (`ApplicationPort`).
  Accepts `OM.Packet` streams: pre-auth features `PLAIN` mechanism + `register` + optional `starttls`; after SASL the client binds a resource (default `om`) and opens a session. Stanza handlers (see `02-protocol-handlers.md`) run on `MultiUser`/`MUser` objects. Additional listener variants exist for switching/SSL/full-TLS/contact ports.
- **Internal tiers**: the front listener ("AS" object) talks over loopback sockets to the "CS" connection object (`CSConnection`, chat core coordinator) and "SS" (file/store services, `SSConnection`); `LSActions`/`modCommon.gLS` is the DB layer facade, `modCommon.gCSCon` routes to the chat core, `modCommon.gSSCon` routes to storage/file handling. File relay routing (`CSFileUser`, `FileRouterLS`, `ExFileRouter`) handles bytestream/file sockets.
- **Extra listeners**: web/admin (14123), web API (14125), log server (14132), contact server (14133), notification server (14134, declared but not started in `MainListener`), UDP (14129), iOS push (14131), group video (14126), switching ports (14118, 14122, 14135), SSL app (14119). See `03-config-and-storage.md` for the verified table.

For Outpost Server (single Go process) we collapse AS/CS/SS into one process: front listener + in-process router + SQLite store. The wire contract that matters is what clients see on 14121 (and later the file relay socket).

## Client-facing lifecycle (verified from decompiled handlers)

1. **Stream open** (`StreamHandler`): server replies `<stream:stream ... id=<sessionid> from=<client To> version=<client version> ...>` with `<stream:features>`. Unauthenticated: `<mechanisms><mechanism>PLAIN</mechanism></mechanisms>`, `<register xmlns='http://jabber.org/features/iq-register'/>`, optional `<starttls/>`. Authenticated: `<bind/>` + `<session/>`.
2. **Auth** (`AuthHandler`): SASL `PLAIN` only. The base64 payload is `\0user\0password` (3 fields; a 4th field with values `RS`/`RSU`/`RST`/`RSC`/`CV` is temp-client login flow, `twowayauthcode='1'` is 2FA). Password check is delegated to the DB layer. Success comes back as `<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl' Detail='<^ separated settings>'/>` (`MultiUser.UserAuthenticated`), where `Detail` is built by CS login (`LoginSuccessUser`) — the full field map is in `04-flows.md`.
3. **Bind** (`BindHandler`): client sends `<iq type='set' id='OM_n'><bind xmlns='...xmpp-bind'><resource>om</resource></bind></iq>` possibly with `sync`, `remotelogout`, `nid`, `deviceid` attributes. Server assigns the bound JID `<userkey>@<domain>/<resource>`, adds `sid`, `nid`, `deviceid`, `ismob` attributes to the result and returns `<bind><jid>...</jid></bind>`. `sync` requests queued offline messages. Multiple connections per user are allowed (desktop + mobile + other sessions).
4. **Session** (`SessionHandler`) then **roster get** (`RosterHandler`): reply roster IQ with items then a `cmd='46'` custom message carrying the online presence snapshot (`jid^show^pmsg^photoKey` records joined by `|`).
5. **Initial presence**: `<presence><priority>5</priority></presence>`; broadcast to peers; rooms via directed presence to `room@conference.<host>`.

## Handler registry (HandlerFactory)

`Stream`, `Auth`, `BindIq`, `SessionIq`, `PubsubIq`, `DiscoItemsIq`, `DiscoInfoIq`, `RosterIq`, `Presence`, `Message`, `PrivateIq`, `PingIq`, `VcardIq`, `SIIq`, `IQ`, `VersionIq`, `StartTls`, `Proceed`. Dispatch is by packet type; `MessageHandler` then dispatches by message `type` (chat/groupchat/custom/...) and `cmd` attribute. Details and the command table are in `02-protocol-handlers.md`.

## Documentation map

- `02-protocol-handlers.md` — every handler, message `cmd` values, MUC, SI/bytestream, roster/presence shapes.
- `03-config-and-storage.md` — `ls.cfg`, registry keys, ports, DB backends and DDL locations, tables, on-disk folders, sub-services, module inventory.
- `04-flows.md` — end-to-end flows the Go server must implement: login, presence/cmd46, DMs + offline, rooms/MUC, history sync, settings/vCard/photos, files.

## What Outpost Server implements vs. defers

Current Go server (`cmd/outpost-server`, `internal/*`) implements the handshake (stream/SASL/bind/session), roster + `cmd='46'` snapshot, presence broadcast, ping/disco/version/vCard, direct chat relay with multi-session echo and offline replay. Rooms/MUC, history sync cmds, SI file relay, settings sync are the next milestones (see repo README).
