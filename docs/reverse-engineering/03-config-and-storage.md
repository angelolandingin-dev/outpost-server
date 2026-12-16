# 03 - Configuration, storage, database, and deployment topology

Static analysis of the official Output Messenger server install and the decompiled .NET assemblies.
No executables or services from the extracted install were run.

## Sources and citation shorthand

All line numbers refer to these files.

| Tag | File |
| --- | --- |
| `[LS]` | `server-decompiled\OM.OMLinkServerPro\OM.OMLinkServerPro.decompiled.cs` (link server, listeners, actions) |
| `[DB]` | `server-decompiled\OM.OMLSDB\OM.OMLSDB.decompiled.cs` (EF6 entities, `LSDb`, schema migrations, config reader) |
| `[SM]` | `server-decompiled\ServerManagerOM\ServerManagerOM.decompiled.cs` (WinForms admin/config tool) |
| `[SVC]` | `server-decompiled\OMServerService\OMServerService.decompiled.cs` (Windows service host) |
| `[COMMON]` | `server-decompiled\OM.OMCommon\OM.OMCommon.decompiled.cs` (port constants, logging, helpers) |
| `[OM]` | `server-decompiled\OM\OM.decompiled.cs` (`XmppListener`, `XmppSSLSocket`, `FileListener`, socket base classes) |
| `[OMLS]` | `server-decompiled\OM.OMLS\OM.OMLS.decompiled.cs` (`LSConfigure`, client sockets/proxies) |
| `[PLUGIN]` | `server-decompiled\OM.Plugin\OM.Plugin.decompiled.cs` (plugin contracts, `OutputServices` for OBO) |
| `[PLUGINSVC]` | `server-decompiled\OM.PluginService\OM.PluginService.decompiled.cs` (plugin discovery) |
| `[EXTRACT]` | `server-extract\app\...` (shipped binaries and config/data files) |

---

## 1. Configuration

### 1.1 `ls.cfg`: single XML file next to the server binaries

Every server-side setting outside the database and registry lives in `ls.cfg` in the process working directory:
the install directory (`OMServerService.exe` sets the working directory to its own folder, `[SVC]:115-118,161-172`; `ServerManagerOM` uses `Path.GetDirectoryName(Application.ExecutablePath)`, `[SM]:53369-53371`).

- Loaded in the link server via `ConfigOpt.Initialize(Path.Combine(Environment.CurrentDirectory, "ls.cfg"))` at `[LS]:64826` (DB connectivity probe) and `[LS]:65265` (`MainListener.Start`).
- Loaded in `ServerManagerOM` via `ConfigOpt.Initialize(Path.Combine(directoryName, "ls.cfg"))` at `[SM]:53369-53372`.
- `ConfigOpt` here is `OM.OMLSDB.ConfigOpt` (imported with `using OM.OMLSDB;`), defined at `[DB]:26697-26971`. `OM.OMLinkServerPro` also contains a near-identical legacy copy named `ConfigOpt_` at `[LS]:53145-53231` that the traced call sites do not use.
- Storage shape (`[DB]:26697-26865`): a `DataSet` named `ConfigOpt` with one table `ConfigValues` whose `Name` and `Value` columns are XML attributes. In practice `ConfigOpt.Store()` (`[DB]:26849-26865`) writes XML like:

```xml
<ConfigOpt>
  <ConfigValues Name="DatabaseType" Value="D" />
  <ConfigValues Name="ApplicationPort" Value="14121" />
  ...
</ConfigOpt>
```

  `Initialize` reads any element carrying `Name`/`Value` attributes with DTD prohibited, keeps a case-insensitive lookup dictionary (`[DB]:26729-26818, 26906-26931`), and does not create the file until `Store()` is called.
- Password/secret encryption: `modSettingEnc.EncryptStr/DecryptStr(value, "OM")` (`[DB]:27873-28016`). Current format is `DPAPI$` + Base64 of Windows DPAPI `ProtectedData.Protect(..., LocalMachine)`; decryption accepts legacy Rijndael/AES-CBC values using the literal key `"OM"` padded/truncated to 32 chars with `X` and the hardcoded 16-byte IV (`[DB]:27933-28016`). Used for `CompanyName`, `Passw`, `MySQLPassw`, `CustomCertificatePassw`, `GeneratedCertPassw`, `WebApiTokenKey`, AD/LDAP secrets, etc. (`[LS]:65266, 65416, 65708, 65724, 81695`; `[SM]:50455, 50463, 50620, 72139, 72144`).

### 1.2 All `ls.cfg` options found

Options are looked up with defaults in code, so a missing file means `DatabaseType = D` (SQLite) and all other defaults below (`[LS]:65690`, `[DB]:21275`, `[SM]:50437`).

| Group | Keys |
| --- | --- |
| Listen ports | `ApplicationPort` (14121), `SSLApplicationPort` (14119), `ContactPort` (14133), `SwitchingNonSSLPort` (14135), `SwitchingPort` (14122), `SSLSwitchingPort` (14118), `WebPort` (14123), `SSLWebPort` (14123), `LogPort` (14132), `WebAPIPort` (14125), `UDPPort` (14129), `NotificationPort` (14134), `IOSPushPort` (14131), `GroupVideoPort` (14126), `ApachePort` (14126, plugin host helper), `WebIP` (bind address for web listener, empty = all) |
| Ports / TLS behavior | `SSL` ("True"), `NonSSL` ("False"), `TLS` ("0,1,2"), `Certificate` ("D" default or "C" custom), `CustomCertificate`, `CustomCertificatePassw`, `GeneratedCertPassw`, `RequireTLSBeforeLogin` ("True"), `AllowUntrustedCertificates` ("False"), `AllowLegacyTls` ("False"), `TrustedCertificateThumbprints`, `TrustClientTwoWayAuthSkip` ("False"), `TwoWayAuthentication`, `TwoWayAuthTrustDays` (30) |
| Database | `DatabaseType` ("D" SQLite, "C" SQL CE, "M" MySQL, anything else / "S" SQL Server), `DBPath` (folder for SQLite/SQL CE/calendar files, default current dir), `SQLConnection`, `Database`, `Username`, `Passw`, `MySQLConnection` (host or host:port), `MySQLDatabase`, `MySQLUsername`, `MySQLPassw`, `SQLiteWAL` ("True"), `SQLiteHeldPool` ("True") |
| Server identity / license | `CompanyName` (encrypted), `ServerVersion`, `ClientVersion`, `ClientLatestVersion`, `ServerFQDN`, `ValidateServerRegistration` ("True"), `UpdateNotification` ("True"), `AllowExternalAutoLogin` ("False") |
| Contact / switching / log server peering | `ContactServer`, `ContactServer2`, `SwitchingServer`, `SwitchingServer2`, `LogServer`, `LogServer2` |
| Feature / policy toggles | `WebAPI` (default: true if API keys exist or Output Wall plugin enabled), `AllowApiKeyInQuery` ("False"), `CorsAllowedOrigins`, `AllowLegacyWallToken` ("False"), `AllowLegacyOboHandshake` ("False"), `WallApiURL`, `BrowserVersion` ("False"), `ChatLog` ("False"), `ArchiveLog` ("False"), `PushNotification` ("True"), `PushNotificationInterval` (0), `PushNotificationExpireMinutes` (0), `NewDeviceNotification` ("True"), `RemoteLogout` ("False"), `IPRange` ("True"), `TerminalClient` ("True"), `FileSizeLimit` ("0" = unlimited), `UserLimit` ("200"), `UserScrollLimit` ("50"), `DeleteFinishedEvents` (120), `EmailCronTime`, `LastOfflineMessageCronTime`, `TraceLog` ("False") |
| AD / LDAP | `LDAPHOSTNAME`, `LDAPServerType`, `LDAPUseSSL` ("False"), `LDAPIdentityType`, `ADAutoAddUser` ("True"), `AllowLegacyADSSO` ("False"), `ADSSOServicePrincipalName`, `AllowExternalAutoLogin` |
| Misc / legacy | `Proxy`, `FriendType` ("A"), `SMTPStatus` ("False"), `WebApiTokenKey` (encrypted) |

Evidence for the port keys and defaults: `[LS]:65574-65623` (`ReadPort` + `AssignListenPorts`), `[LS]:65597`, `[LS]:88429-88431`, `[SM]:15754, 15770, 15786, 16132, 73577, 73599`, `[COMMON]:265-295`. Remaining keys come from `ConfigOpt.GetOption/SetOption` calls at `[LS]:65337-65441, 66341-66365, 81672-81695, 85382-85843`, `[DB]:21275, 6153, 6194, 6099-6171`, `[SM]:733-895, 2998-3189, 50437-50627, 71952-72202`.

On startup `WriteDefaultSecurityOptions()` writes these missing defaults to `ls.cfg` (`[LS]:65371-65409`): `RequireTLSBeforeLogin=True`, `TrustClientTwoWayAuthSkip=False`, `AllowExternalAutoLogin=False`, `TwoWayAuthTrustDays=30`, `AllowUntrustedCertificates=False`, `AllowLegacyTls=False`, `AllowApiKeyInQuery=False`, `AllowLegacyADSSO=False`, `AllowLegacyOboHandshake=False`.

### 1.3 Registry keys and Windows configuration files

| Location | Contents | Evidence |
| --- | --- | --- |
| `HKLM\Software\Microsoft\KiSL`, value `KSL` | Server license key, stored via `modSettingEnc` encryption. Fallback: first company's `linkserver_registration_id`. | `[LS]:65777-65806`; written at `[SM]:72275` |
| `HKLM\Software\Sste`, value `SST` | Trial start date, encoded as `daysSince2011-12-05 + "Z" + HHmmss`. Written to both 32-bit and 64-bit registry views. | `[DB]:27314, 27346-27354, 27366-27422` |
| `HKLM\Software\Microsoft\DEat`, value `EAT` | Trial last-access date, same encoding; also used as a legacy marker cleared when LS key changes. | `[DB]:27316, 27356-27422`; `[LS]:35595-35612, 36398-36411`; `[SM]:72126-72134` |
| `HKLM\Software\Este`, value `EST` | Legacy license/install marker (cleared on LS key change, reset to `""` by `ServerManagerOM`). | `[LS]:36398-36400`; `[SM]:72128` |
| `HKLM\SYSTEM\CurrentControlSet\Control`, value `ServicesPipeTimeout` | Raised to 180000 ms at server startup if below that. | `[LS]:66254-66288` |
| `HKCU\Software\VB and VBA Program Settings\Output Messenger Server Manager\Screen` and `...\OUTPUTMESSENGERSERVERMANAGER\{Screen,Settings}` | `ServerManagerOM` saved login name, optional encrypted password, window geometry and list column settings via `Interaction.SaveSetting/GetSetting`; application product name is "Output Messenger Server Manager" and `RegistryKeyword.OUTPUTMESSENGER = "OUTPUTMESSENGERSERVERMANAGER"`. | `[SM]:16395, 16416-16606, 53303-53308, 53373-53379, 74547-74562, 16746-16761` |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths`-style IE feature keys | IE browser emulation version for the embedded admin log viewer. | `[SM]:9830-9910` |
| `HKLM\Software\Microsoft\SystemCertificates` / `LocalMachine\My` | Custom TLS certificate imported into the machine store by `ServerManagerOM` (`CertificateHelper.ImportCert`). | `[SM]:54409, 72163, 73695` |

XML configuration files:

- `OMServerService.exe.config` (`[EXTRACT]`): no `<appSettings>` values; registers EF6 providers for SQL Server, SQLite, MySQL and binding redirects. No connection strings (all DB config is in `ls.cfg`).
- `ServerManagerOM.exe.config` (`[EXTRACT]`): same providers plus an empty `ClientSettingsProvider.ServiceUri` appSetting; no connection strings.
- `ConfigurationManager.AppSettings["LSConfigPath"]` is read only as a legacy fallback for the database folder when `ls.cfg` has no `DBPath` (`[DB]:21273-21285`). Neither shipped `.config` defines it.
- `*-Settings.settings` defaults such as `Data Source=|DataDirectory|\App_Data\OMLs.sdf;Password=raga;...` (`[DB]:31778`, `[SM]:1460`) are generated designer defaults for SQL CE and are not used by the main `Config.GetSQLitePath()` / `Config.GetSqlCePath()` path.

### 1.4 Every network port, key, default, and what binds it

Constants are mirrored in `OM.OMCommon.Constants` at `[COMMON]:265-295`. `AssignListenPorts` applies the `ls.cfg` overrides at `[LS]:65583-65623`. A port value of `0` or a non-numeric value falls back to the default (`ReadPort`, `[LS]:65574-65581`).

| Port | `ls.cfg` key | Default | Listener / role | Evidence |
| --- | --- | --- | --- | --- |
| 14118 | `SSLSwitchingPort` | 14118 | `SSListener` third listener, `FileListener` with immediate TLS (`isFullSSL=true`), for file switching/streaming. Always started when `SSListener` starts. | `[LS]:65594`; bind at `[LS]:72302-72316` |
| 14119 | `SSLApplicationPort` | 14119 | `ASListener._fullSSLListener`, XMPP over immediate TLS (`isFullSSL=true`) on all interfaces. Started only when `SSL` is true (default). | `[LS]:65588`, `[LS]:10085-10096`; `[OM]:1091-1107` |
| 14120 | none (hardcoded) | 14120 | `ASListener._listener` plain XMPP with no STARTTLS; started only when `NonSSL=True` (default false). | `[LS]:9943-9962`, `[LS]:9755-9758` |
| 14121 | `ApplicationPort` | 14121 | Main client XMPP listener (`ASListener._sslListener`). It is a plaintext socket that advertises/accepts STARTTLS (`isSSL=true, isFullSSL=false`), not implicit TLS. This matches the live observation in `OM-PROTOCOL.md`. | `[LS]:65587`, `[LS]:10024-10036`; `[OM]:1561-1600, 1673-1693`; `[OM]:1073-1107` (TLS only started when client negotiates) |
| 14122 | `SwitchingPort` | 14122 | `SSListener._SSLlistener`, `FileListener` with STARTTLS (`isSSL=true`), file switching/streaming. | `[LS]:65593`, `[LS]:72274-72289` |
| 14123 | `WebPort` / `SSLWebPort` | 14123 / 14123 | `WebListener` OWIN self-host: `/Client` static files (`/admin` admin pages, `/ombro` web client), SignalR hubs (`app.MapHubs`), and redirect middleware. HTTP only when `BrowserVersion=True`; HTTPS instead when company setting `US` = true, using store cert `ST` + `netsh` SSL binding. Same default port for both HTTP and HTTPS is intentional but mutually exclusive in code. | `[LS]:65595-65596`, `[LS]:92440-92521`; `[LS]:92565-92610` |
| 14124 | `tt5prosrv.xml` `tcpport` / `udpport` | 14124 | TeamTalk 5.1 VoIP server (`VoipServer\tt5prosrv.exe` / Windows service `tt5prosvc.exe`), TLS via `certificate-file`/`privatekey-file`. Not spawned by the main link server; separate Windows service `OutputMessengerVoIP`. | `[EXTRACT]\app\VoipServer\tt5prosrv.xml`; `[SM]:68650-68653, 68945-68965`; `[LS]:65625-65663` |
| 14125 | `WebAPIPort` | 14125 | `WebAPIListener` HTTP self-host (HTTPS if company setting `APISSLCertificate` is present). Routes: `ntapi/*`, `tapi/*` (token-inspected), `mtapi/*`, `api/mcp`, `api/*`, `wall/v2/*`, `wapi/*`, `oapi/*`, `fapi/*`, `calendar/{controller}/{id}/{key}/basic.ics`. Enabled when `WebAPI=True` (default inferred from existing API keys or Output Wall plugin). | `[LS]:65599`, `[LS]:88544-88620`; routes `[LS]:88590-88610` |
| 14126 | `GroupVideoPort` (also `ApachePort` fallback) | 14126 | Primary: `GroupVideoService.Start(GroupVideoPort)` loads native `ommediaserver.dll` (x64/x86) as UDP media engine. `ApachePort` also defaults to 14126 via `IPluginHost.GetApachePort()` for legacy plugin use; no listener for `ApachePort` exists in the decompiled main server. | `[LS]:65603`, `[LS]:65306`, `[LS]:68144-68205`; `[LS]:44417-44422`; `[SM]:15768-15776` |
| 14127 | OBO TCP port from plugin (`Plugins\Obo\obo.yml` `port`, also `gOBOPORT`) | 14127 | OBO AI/bot plugin service. The link server is the TLS client (`OboClient` uses `WinSSLClientSocket.ConnectSSL(localIP, 14127)`); the separate `OutputMessengerOBO` Windows service (`Plugins\Obo\oboservice.exe`, downloaded/installed separately, not present in `[EXTRACT]`) is the server. `obo.yml` default `port: 14127`. | `[LS]:53646, 38132-38266`; `[PLUGIN]:2076-2082, 2146-2159`; `[EXTRACT]\app\Plugins\Obo\defaults\obo.yml` |
| 14128 | OBO HTTP API port (`oboseek.yaml` `general.api_port`, `gOBO_API_PORT`) | 14128 | OBO internal HTTP API used by the link server (`http://localhost:14128`, e.g. `/notesupload`) and `OutputServices` port regex. | `[LS]:53648, 38115-38118, 37843`; `[PLUGIN]:2076-2081, 2186-2208`; `[EXTRACT]\app\Plugins\Obo\defaults\oboseek.yaml` |
| 14129 | `UDPPort` | 14129 | `UDPListener` UDP socket. Tiny probe responder: first byte `2` replies `2`; first byte `3` replies `3^1` if `LDAPHOSTNAME` is configured else `3^0`. | `[LS]:65600`, `[LS]:52077-52201` |
| 14131 | `IOSPushPort` | 14131 | Local HTTP API of external `IOSPush\omiospush.exe` (APNs relay, `config.yml` `api_port: 14131`). Link server launches the exe from `IOSPush\`, sets `NODE_SKIP_PLATFORM_CHECK=1`, and posts to `http://localhost:14131` (`/send-push` in `ServerManagerOM`). | `[LS]:65602`, `[LS]:45678-45795`; `[SM]:16099-16138`; `[EXTRACT]\app\IOSPush\config.yml` |
| 14132 | `LogPort` | 14132 | `LogServerListener` using `FileListener`, dispatches to `LSActions.ProcessAnonymousData` (log/chat-history server role; always started). | `[LS]:65598`, `[LS]:30835-30889, 30984-31002` |
| 14133 | `ContactPort` | 14133 | `CSListener` (`XmppListener`) for LS-to-Contact-Server peering / contact server role. `ASListener` connects to `ContactServer`/`ContactServer2` if configured, else runs `DirectCSConnection` in-process. | `[LS]:65589`, `[LS]:55627-55670`; `[LS]:9714-9723`, `[LS]:6049-6135` |
| 14134 | `NotificationPort` | 14134 | `NSListener`/`NSServer` HTTP listener prefix `http://<localIP>:14134/notification/` (notification push/WebSocket connections). Declared but **not started by `MainListener.Start`** in this build; whether any plugin or other component starts it is unknown from decompiled server sources. | `[LS]:65601`, `[LS]:34775-34820, 35065+`; startup list `[LS]:65299-65305` |
| 14135 | `SwitchingNonSSLPort` | 14135 | `SSListener._listener` plain `FileListener` for file streaming; also copied into `LSConfigure.SwitchingServerPort` and advertised as streamhost. | `[LS]:65590-65592`, `[LS]:72240-72255`; streamhost `[LS]:70726-70727` |
| 14126 (legacy) | `ApachePort` | 14126 | Plugin host helper `IPluginHost.GetApachePort()`; shipped DLL strings also mention `OutputMessengerApache` service but no such exe is present in `[EXTRACT]`. Treat as legacy/unknown. | `[LS]:44417-44422`; `[SM]:15768-15776`; `[SM]:70323` |
| outbound 2195 | none | 2195 | `ServerManagerOM` checks connectivity to `gateway.push.apple.com:2195` when validating legacy iPhone push. Not a listening port of the server. | `[SM]:16172-16184` |

Notes on bind addresses:

- `XmppListener` binds an IPv6 dual-stack socket (`AddressFamily.InterNetworkV6`, `IPv6Only=false`) and accepts on `IPAddress.Any` or `IPAddress.IPv6Any` depending on caller (`[OM]:1578-1584`; `[LS]:10032, 10094, 55659, 30866, 72247, 72283, 72311`).
- `WebListener` binds `http://*:<port>` or `http://<WebIP>:<port>`; HTTPS variant uses `https://` plus `netsh http add sslcert` with cert `ST` (`[LS]:92481-92521`, `92506-92521`; `[SM]:73695`).
- `WebAPIListener` binds `localhost:<WebAPIPort>` only (not all interfaces), HTTP or HTTPS depending on API SSL cert (`[LS]:88567-88575, 88616-88620`). `ServerManagerOM`'s API URL uses `modCommon.LOCAL_IP_ADDRESS`, `[SM]:15740-15744`.
- `IOSPush` is localhost-only (`http://localhost:14131`), OBO is localhost (`http://localhost:14128` for API; OBO socket is connected to `gLOCALIPADDRESS:gOBOPORT`).
- The `WebXmppConnection.RemoteEndPoint()` hardcodes port 14123 (`[LS]:92669-92672`) even if `WebPort` is changed; cosmetic only.

### 1.5 Certificates

- Default: `Certificate` unset or `D`. On startup `LoadCertificateConfig` sets `modCommon.gCertificateName = "server.pfx"` and calls `CertificateGenerator.EnsurePerInstallCertificate(installDir)` (`[LS]:65411-65440`).
- `CertificateGenerator` (`[LS]:20379-20660`) generates a per-install self-signed 2048-bit RSA PFX (`server.pfx`, 10-year validity, subject `CN=<machine>, O=Output Messenger Server`) with a random password stored in `ls.cfg` as `GeneratedCertPassw` (DPAPI-encrypted). It replaces the known bundled cert (thumbprint `192BFE328EFB1664DA64745114A46F1EF0DAB38C`, legacy password `raga`) and rotates when within 30 days of expiry or when `server.pfx.rotate` flag exists (`[LS]:20395-20520`).
- Custom: `Certificate=C`, `CustomCertificate=<file name relative to install dir>`, `CustomCertificatePassw` encrypted in `ls.cfg`; `ServerManagerOM` imports it into `LocalMachine\My` and copies it into the install dir (renaming `server.pfx` to `customserver.pfx`), `[LS]:65413-65421`; `[SM]:72142-72167, 73691-73703`.
- Apple push certs: `appleclient.p12` and `appleclient_v.p12` ship in install dir; decrypted with hardcoded legacy password (`ckJJzoPyEEemDYSqgjLHiw==` under key `OM`), refreshed if expired by downloading into `%ProgramData%\Output Messenger Server\Temp` then copying to install dir (`[LS]:20785-20829`).
- TLS protocol versions: `TLS` option (default `"0,1,2"`), parsed by `modCommon.GetTLSProtocols()` (`[LS]:54645`; UI at `[SM]:39945-40000`).
- `SSL` gates the 14121/14119 listeners (`modCommon.gSSL = ConfigOpt.GetOption("SSL","True")`, `[LS]:65360`; `[LS]:10028, 10089`). When `SSL=False`, neither 14121 nor 14119 starts; only the optional `NonSSL=True` 14120 listener does.

---

## 2. Database support and schema creation

### 2.1 Supported backends and selection

`DatabaseType` in `ls.cfg` selects the backend (`[LS]:65690-65728`; `[DB]:24873-24896`; `[SM]:14424-14461, 50437-50448`):

| Value | Backend | Connection inputs in `ls.cfg` | Notes |
| --- | --- | --- | --- |
| `D` (default) | SQLite via `System.Data.SQLite` / EF6 | `DBPath` folder -> `OMLs.db3` | Default when `ls.cfg` or key is absent. EF6 SQLite provider + `SQLiteConnectionFactory`. |
| `C` | SQL Server Compact (`SqlCE`) via `System.Data.SqlServerCe.4.0` | `DBPath` -> `OMLs.sdf` | Shipped as provider in `.config`; `SqlCeDataProvider` (`[DB]:25204-25233`). |
| `M` | MySQL via `MySql.Data` | `MySQLConnection` (`host` or `host:port`), `MySQLDatabase`, `MySQLUsername`, `MySQLPassw` (decrypted) | Port split on `:` (`[LS]:65704-65715`). `MySQLServerConnectionString` sets `SslMode=None`, `Convert Zero Datetime=True` (`[DB]:6121-6135`). |
| `S` or any other | Microsoft SQL Server via `System.Data.SqlClient` | `SQLConnection` (data source/host), `Database`, `Username`, `Passw` (decrypted) | `SqlServerConnectionString` with `MultipleActiveResultSets=true`, `IntegratedSecurity=false` (`[DB]:6099-6110`). `CheckDbConnection` explicitly maps `"S"` (`[LS]:64852-64860`); `OpenDBConnection` uses default branch for anything not D/C/M. |

Database path resolution (`[DB]:21271-21300`):

```text
DBPath = ConfigOpt.GetOption("DBPath")
if empty: DBPath = ConfigurationManager.AppSettings["LSConfigPath"]
if empty: DBPath = Environment.CurrentDirectory
files:
  SQLite:            <DBPath>\OMLs.db3
  SQL CE:            <DBPath>\OMLs.sdf
  Output Calendar:   <DBPath>\OutputCalendar.db3   (always SQLite, regardless of main backend)
```

- `OMServerService.exe` sets CWD to its own executable folder before starting the server (`[SVC]:115-118`), so by default `OMLs.db3` and `OutputCalendar.db3` live next to `OMServerService.exe`.
- `LSDb.SQLiteConnectionString` enables pooling (max 100), `Persist Security Info`, `DateTimeKind=Utc`, `Busy Timeout=5000`, and `Journal Mode=Wal` only if `SQLiteWAL` is true (default) and the DB path is not a UNC/network drive; otherwise `Journal Mode=Delete` (`[DB]:6137-6171`). `SQLiteHeldConnectionPool` implements the held-connection pool (`[DB]:21372+`).
- Every startup/retry calls `OpenDBConnection()` which initializes the provider, sets `modCommon.gLS`, reads first company ID, wires `CSActions.AssignServerUpdatedDates`, opens the calendar DB, and loads three company settings `EditDeleteMinutes`, `EnableWorkflow`, `AllowAIAssistants` (`[LS]:65684-65765`).
- `ServerManagerOM` uses the same `ls.cfg` and backend selection, can migrate data between backends through `MigrateCommon.MigrateData` (`[SM]:50475-50653`; `[DB]:31068+`), and exposes DB settings UI at `[SM]:50430-50653`.

### 2.2 Schema creation and migration (no EF migrations folder)

There are no EF `Migration` classes. Schema management is explicit DDL lists of `NewSqlChanges` items (table/column/index/update) replayed on every connection initialization by `SqlManager.ExecuteSqlChanges` (`[DB]:24665-24740`): `CreateTable` executes if `CheckTable` fails, `AddColumn` if `CheckColumn` fails, `CreateIndex` if `CheckIndex` fails, `Update` always executes, `AlterColumn` if length differs.

- Initializer selection (`InstallService.Initialize`, `[DB]:24869-24905`):
  - SQLite -> `SQLiteDataProvider` sets `Database.DefaultConnectionFactory = new SQLiteConnectionFactory()` and `SQLiteCreateTablesIfNotExist<OMLSEntities>` (`[DB]:21322-21345, 21729-21748`). On initialize: if `context.Database.Exists()`, run `new SQLiteManager().ExecuteSqlChanges(context)` then `InstallDefaultData`.
  - SQL CE -> `SqlCeDataProvider`: if file missing uses `AfterCreateDatabaseIfNotExists<OMLSEntities>` (EF `CreateDatabaseIfNotExists` + seed), else `SQLServerCeCreateTablesIfNotExist` which calls `SqlServerManager.ExecuteSqlChanges` (`[DB]:25204-25233, 21305-21321, 24765-24786`).
  - SQL Server -> `SqlServerDataProvider` + `CreateTablesIfNotExist<OMLSEntities>` with table probe list `om_client_settings`, `om_group_master`, `om_user_master`, `om_user_status`, `om_group_restriction`, `om_cluster_linkserver`, `om_share_user` (`[DB]:25235-25259, 24788-24864`). If `INFORMATION_SCHEMA.TABLES` is empty, executes EF `CreateDatabaseScript()`, `DBCC CHECKIDENT ('om_user_master', RESEED, 1001)`, then `SqlServerManager.ExecuteSqlChanges` and `InstallDefaultData`.
  - MySQL -> `MySQLDataProvider` + `MySQLCreateTablesIfNotExist`; if `SHOW TABLES` empty, runs EF `CreateDatabaseScript()`, `ALTER TABLE om_user_master AUTO_INCREMENT = 2001`, then `MySQLManager.ExecuteSqlChanges` and `InstallDefaultData` (`[DB]:22922-23001`).
- DDL text locations (verbatim SQL held in C# strings):
  - SQLite full schema + incremental changes: `SQLiteManager.GetSqlChanges()` at `[DB]:21815-22921`. Full `CREATE TABLE` statements live at lines `21821` (`om_user_master`), `21927` (`om_user_photo`), `21943` (`om_user_status`), `21973` (`om_client_settings`), `22073` (`om_company_master`), `22095` (`om_company_user`), `22125` (`om_custom_message`), `22134` (`om_custom_message_user`), `22143` (`om_group_master`), `22180` (`om_group_message`), `22189` (`om_group_message_user`), `22198` (`om_group_restriction`), `22220` (`om_message`), `22229` (`om_notes`), `22343` (`om_notes_user`), `22359` (`om_notes_backup`), `22389` (`om_offline_message`), `22398` (`om_settings`), `22421` (`om_sync`), `22430` (`om_user_favorite`), `22439` (`om_user_pin_message`), `22448` (`om_chat_room`), `22491` (`om_chat_room_user`), `22514` (`om_api_key`), `22537` (`om_plugins`), `22546` (`om_push_notification`), `22575` (`om_server_master`), `22584` (`om_ip_range`), `22593` (`om_ip_range_user`), `22602` (`om_custom_group`), `22631` (`om_custom_group_user`), `22640` (`om_drive_files`), `22702` (`om_device_info`), `22758` (`om_drive_shared_users`), `22780` (`om_user_room_backup`). Note line `21923` adds `password_hash` and backfills it from `password`.
  - MySQL full schema text: `MySQLManager.GetCreateQueries()` at `[DB]:23808-23813` (single giant SQL string; line `23811`); incremental migrations in `MySQLManager.GetSqlChanges()` at `[DB]:23004-23807`.
  - SQL Server full create text: `SqlManager`/`SqlServerManager` area around `[DB]:24641-24665` (single SQL string with `CREATE TABLE [om_...]` plus `SqlServerManager.GetSqlChanges()` at `[DB]:23817-24640`).
  - Calendar/OutputTask SQLite schema: separate `SQLiteManager` in `OutputCalendar` namespace at `[DB]:32801-33172`; `CREATE TABLE` statements at `[DB]:32807-33065` (`om_task_user`, `om_task_settings`, `om_ot_user_map`, `om_deleted_task`, `om_project`, `om_project_task`, `om_project_task_users`, `om_task_status`, `om_leave_approver`, `om_user_calendar`, `om_workflow`). `OTDatabase` constructor runs `new SQLiteManager().ExecuteSqlChanges(this)` (`[DB]:33449-33474`).
- Seed data (`InstallService.InstallDefaultData`, `[DB]:24907-25035`): creates company `company_id=1` (empty name), groups `Administration` (id 1) and `Others` (id 2) if `om_group_master` empty, user `admin` (`user_id=1`, display name `Admin`, role `A`, gender `M`, active 1, status `F`, PBKDF2 password hash from generated `InitialAdminPassword`) if no `admin` user exists, `om_company_user` link, and IP ranges `Local Network` (`type L`, network_id 1) and `Other Networks` (`type O`, network_id 2, user_type `A`) if `om_ip_range` empty. Installation is serialized by global mutex `Global\OMLS_DbInitialize` (`InstallLock`, `[DB]:25090-25153`).
- Calendar DB creation/copy: `modCommon.OpenCalendarDBConnection(dbPath)` copies `Plugins\OutputTask\OutputTask.db3` to `dbPath` (`OutputCalendar.db3`) when the template exists and target is missing, then constructs `OTDatabase` (`[DB]:27679-27707`).

### 2.3 Credentials and session-related protection in DB

- Password hashes (`CryptoService`, `[DB]:3880-4042`): current format `PBKDF2$<base64(salt16 || hash32)>` using PBKDF2-HMAC-SHA256, 100000 iterations, 16-byte random salt, 32-byte output; native `bcrypt.dll!BCryptDeriveKeyPBKDF2` with `Rfc2898DeriveBytes` fallback (`[DB]:3917-4032`). Legacy fallback: HMAC-MD5 with key `qWzxErsd23iOw43` over the plaintext (`SaltMd5AddSecret`, `[DB]:3897-3915, 4034-4041`).
- `modSettingEnc` protects `ls.cfg` and registry secrets with machine DPAPI (`[DB]:27873-28016`); plugin configs are partially DPAPI-protected by `OboConfigHelper.ProtectConfigFiles` (ACL hardening of `obo.cfg`, `obo.yml`, `oboseek.yaml`, `[LS]:38836-38868`).

---

## 3. Data model

Two SQLite main families plus plugin-local stores. Entity classes live in `OM.OMLSDB.Model` (`[DB]:3241-3863`, plus `om_user_pin_message` at `[DB]:31712-31723`); `OMLSEntities` declares 29 `DbSet`s at `[DB]:4046-4150`. The SQLite DDL additionally creates six legacy tables with no current `DbSet` (`om_custom_message`, `om_custom_message_user`, `om_group_message`, `om_group_message_user`, `om_message`, `om_sync`). `om_api` maps to physical table `om_api_key` via `om_api_map.ToTable("om_api_key")` (`[DB]:3017-3035`).

### 3.1 Main DB `OMLs.db3`: protocol-relevant tables

Table names below are exact SQL names; line numbers point to entity class or DDL.

| Table | Key fields and protocol relevance | Lines |
| --- | --- | --- |
| `om_user_master` | `user_id`, `user_key` (JID local part used by clients), `display_name`, `login_name`, `password` (legacy), `password_hash`, `role` (`A` admin, `M` manager, etc. via `UserRoles` at `[DB]:26648`), `group_id` (department FK), `email`, `photo` (photo key), `is_online`, `hideoffline`, `personal_message`, `status` (last status token), `resource` (XMPP resource), `active`, `is_activedirectoryuser`, `network_id`, `client_key`/`register_key`/`operating_system`/`registerkey_updateddate` (mobile push registration), `host_name`/`host_ip`/`host_ip6`, `password_code`/`password_code_created_date` (reset code), `central_log_all_users`, `custom_departments`, `remote_server_id`/`remote_user_id` (federation/linked server identity), `ad_domain_name`, timestamps. Seed admin has `user_id=1`, `login_name='admin'`. | Entity `[DB]:3755-3850`; DDL `[DB]:21821`; seed `[DB]:24950-24965` |
| `om_user_photo` | `user_id`, `photo_key`, `photo_format`, `updated_date`. DDL also has legacy `photo varbinary(8000)`, which the entity class does not expose; actual photos are on disk (see section 4). | Entity `[DB]:3661-3674`; DDL `[DB]:21927` |
| `om_user_status` | `user_id`, `status`, `status_date`, `network_id`, `device_id`, `is_mobile`. Current/last status history; also archived to CSV after 3 days (`[LS]:21443-21586`). | Entity `[DB]:3601-3616`; DDL `[DB]:21943` |
| `om_client_settings` | Company/client UI and feature policy flags: `voice_server_ip`, `idle`, `idle_minutes`, `change_password`, `change_phone`, `company_id`, `remote_desktop`, `voice_chat`, `video_chat`, `confidentical_message` (typo in source), `display_mobile_status_online`, `change_profile_picture`, `disable_signout`, `buzz_message`, `prev_gc_message`, `server_less_communication`, `acknowledgement_message`, `disallow_paste`, `create_chatroom`, `edit_delete_message`, `hide_user_profile`, `display_all_users_tab`, `chat_window_background`. | Entity `[DB]:3675-3724`; DDL `[DB]:21973` |
| `om_company_master` | `company_id`, `company_name`, `company_code`, `created_date`, `linkserver_registration_id`, `linkserver_registration_key`, `no_of_license`. Server is single-company by default (first company ID used everywhere). | Entity `[DB]:3643-3660`; DDL `[DB]:22073` |
| `om_company_user` | `company_id`, `user_id`, `custom_group_updated_date`, `custom_group_refresh_date`, `client_setttings` (triple `t` typo). Membership + per-company client state cache. | Entity `[DB]:3625-3642`; DDL `[DB]:22095` |
| `om_group_master` | Departments: `group_id`, `name`, `filter_type`, `hideoffline`, `block_file`, `company_id`, `updated_date`, `remote_desktop`, `voice_chat`, `video_chat`. | Entity `[DB]:3725-3746`; DDL `[DB]:22143` |
| `om_group_restriction` | Cross-department visibility: `group_id`, `restriction_group_id`, `temp_id`, `type`. | Entity `[DB]:3851-3862`; DDL `[DB]:22198` |
| `om_notes`, `om_notes_user`, `om_notes_backup` | Notes: `title`, `description`, `is_deleted`, `is_star`, `revision`, `message_id`, `msg_format`, `type`, `arg1`, `arg2`, `module_type`, `module_id`; per-user share rows (`om_notes_user`: `note_id`, `user_id`, `role`, `is_active`, `is_star`); backup rows (`om_notes_backup`: `title`, `description`, `backup_interval`, `msg_format`). | Entities `[DB]:3436-3477, 3543-3558, 3390-3409`; DDL `[DB]:22229, 22343, 22359` |
| `om_offline_message` | Server-side offline queue: `from_id`, `to_id`, `message`, `message_date`, `is_update_client`, `client_key` (20 chars). Not the same as client-side `om_offline_message` table in `OM-STORAGE.md`; this is the server DB's queue. | Entity `[DB]:3559-3574`; DDL `[DB]:22389` |
| `om_settings` | Server/company settings: `company_id`, `type` (e.g. `LP` central log path, `SP` central file path, `ADWithLogin`, `ADUserName`, `ADPassword`, `ADSSO`, `ADOU`, SMTP `E1..E7`, `APISSLCertificate`, `APISSLError`, `US`, `ST`), `value`, `big_type`, `big_value`. `SettingsType` constants enumerate known types at `[DB]:2030-2146`. | Entity `[DB]:3575-3588`; DDL `[DB]:22398`; type constants `[DB]:2030-2146` |
| `om_user_favorite` | Favourites `(user_id, favorite_user_id)`. | Entity `[DB]:3747-3754`; DDL `[DB]:22430` |
| `om_user_pin_message` | Per-user pinned/starred message text: `pin_id`, `user_id`, `pin_user_id`, `message`, `modified_date`. | Entity `[DB]:31712-31723`; DDL `[DB]:22439` |
| `om_chat_room` | Persistent chat rooms: `chat_room_id`, `company_id`, `room_name`, `room_key` (room JID), `photo_key`, `updated_date`, `leave_room`, `admin_only_chat`, `pin_message`. | Entity `[DB]:3516-3542`; DDL `[DB]:22448` |
| `om_chat_room_user` | Room membership: `chat_room_id`, `user_id`, `user_key`, `role` (`O`/`M`), `is_active`, `is_notify`, `last_seen_date`. | Entity `[DB]:3496-3515`; DDL `[DB]:22491` |
| `om_api_key` (entity `om_api`) | Web API keys: `name`, `api_key`, `permissions`, `comments`, `is_default`, `template` (permission templates for API/manager/wall tokens). | Entity `[DB]:3478-3495`; DDL `[DB]:22514`; map `[DB]:3017-3035` |
| `om_plugins` | Enabled plugins: `title`, `physical_path` (e.g. `Plugins\Mail\OM.Mail.dll`, `Plugins\Obo\OM.Obo.dll`). | Entity `[DB]:3617-3624`; DDL `[DB]:22537`; seeding `[LS]:42223-42288` |
| `om_push_notification` | Mobile push tokens per user: `register_key`, `voice_register_key`, `operating_system`, `updated_date`, `is_online`. | Entity `[DB]:3418-3435`; DDL `[DB]:22546` |
| `om_server_master` | Linked/remote server records: `server_id`, `server_ip`, `updated_date`. | Entity `[DB]:3410-3417`; DDL `[DB]:22575` |
| `om_ip_range` / `om_ip_range_user` | Network ranges: `company_id`, `name`, `value`, `type` (`L` local, `O` other), `network_id`, `user_type`, `updated_date`; per-user membership `ip_range_id`, `user_id`, `is_active`. Used by `IPRangeHelper`/network detection and reports. | Entities `[DB]:3353-3389`; DDL `[DB]:22584, 22593` |
| `om_custom_group` / `om_custom_group_user` | Custom contact/chatroom groups: `custom_group_name`, `company_id`, `user_id`, `updated_date`, `is_default`, `sort_order`; membership `group_name`, `chatroom_key`, `is_active`. | Entities `[DB]:3243-3276`; DDL `[DB]:22602, 22631` |
| `om_drive_files` / `om_drive_shared_users` | Drive metadata: `user_id`, `room_key`, `file_key`, `file_name`, `file_path`, `sub_folder`, `folder_level`, `versions` (history JSON/text), `version_key`, `is_shared_all`, `file_size`; shares `file_id`, `user_id`, `role`, `department`, `is_active`. | Entities `[DB]:3303-3352`; DDL `[DB]:22640, 22758` |
| `om_device_info` | Device/two-factor auth state: `user_id`, `device_id`, `access_key`, `device_info`, `last_login_date`, `login_attempt_count`, `old_accesskey`, `old_accesskey_expiry_date`, `is_mobile`, `two_way_auth_date`. | Entity `[DB]:3277-3302`; DDL `[DB]:22702` |
| `om_user_room_backup` | Per-user room list backup: `user_id`, `room_key`, `name`, `created_date`. | Entity `[DB]:3589-3600`; DDL `[DB]:22780` |
| Legacy tables (`om_custom_message*`, `om_group_message*`, `om_message`, `om_sync`) | Present in SQLite DDL at `[DB]:22125, 22134, 22180, 22189, 22220, 22421`; no entity class or `DbSet` in `OMLSEntities`. Older offline-message storage shape (`from_id`, `to_id`, `message`, `message_date`, `is_undelivered`). Treat as migration compatibility only. | `[DB]:22125-22228, 22421-22429` |

### 3.2 Calendar/OutputTask DB `OutputCalendar.db3`

Always SQLite, opened by `modCommon.OTDB` (`OTDatabase`, `[DB]:33449-33622`). Tables created by the calendar-namespace `SQLiteManager` (`[DB]:32803-33172`):

| Table | Purpose / key fields | DDL line |
| --- | --- | --- |
| `om_project` | Projects: `project_id`, `project_name`, `bg_color`, `modified_date`, `source`. | `[DB]:32857` |
| `om_project_task` | Tasks: `task_id`, `entity_id`, `project_id`, `task_type_id`, `task_number`, `task_name`, `chatroom_key`, `groupchat_key`, `description`, `duration`, `task_status_id`, `task_status`, `start_date`, `finish_date`, `estimated_hours`, `is_closed`, `parent_task_id`, `percentage_complete`, `notes`, `worked_hours`, `is_parent`, `has_comments`, `has_attachments`, `created_by`, `created_date`, `modified_by`, `modified_date`, `task_priority`, `assignee_id`, `repeat`, `sort_order`, `source`, `attachment_files`, `originated_by`, `notify_message`, `is_workflow`, `message_id`, `is_approval_requested`. This is the table that links task changes back into chat messages (`chatroom_key`, `groupchat_key`, `message_id`). | `[DB]:32880` |
| `om_project_task_users` | Task participants/followers: `project_task_user_id`, `entity_id`, `task_id`, `user_id`, `type`, `key`, `is_new`, `is_active`, `modified_date`. | `[DB]:33001` |
| `om_task_status` | Status labels: `status_name`, `text_color`, `bg_color`, `is_closed`, `system_defined`, `modified_date`, `source`. | `[DB]:33010` |
| `om_leave_approver` | Leave approval chains: `user_id`, `users`, `is_default`, `modified_date`, `notify_users`. | `[DB]:33033` |
| `om_user_calendar` | Per-user calendar color/settings: `user_id`, `value`, `modified_date`. | `[DB]:33056` |
| `om_workflow` | Automation: `workflow_name`, `description`, `condition_type`, `condition_message`, `when_type`, `action_type`, `action_message`, `start_date`, `repeat`, `is_active`, `error_message`, `message_id`, `repeat_date`, `repeat_balance`, `created_by`, `modified_by`. | `[DB]:33065` |
| `om_task_user`, `om_task_settings`, `om_ot_user_map`, `om_deleted_task` | Internal bookkeeping: `om_task_user` (`om_user_id`), `om_task_settings` (`type`, `value`), `om_ot_user_map` (maps OM user to OutputTask user plus auth `token`), `om_deleted_task` (`om_user_id`, `task_id`, `deleted_date`, `type`). | `[DB]:32807-32852` |

Entity classes for these live at `[DB]:33623-36736` (`OTProject`, `OTProjectTask`, `OTProjectTaskUsers`, `OTTaskStatus`, `OTUser`, `OTUserMap`, `OTWorkflow`, `OMLeaveApprover`, `OMUserCalendar`, etc.). `Settings`/`OTSettings` and other DTO wrappers are around there.

### 3.3 Plugin-local databases

Plugin internals are not in the decompiled server sources. Static string inspection of shipped plugin DLLs shows additional SQLite files and configs, with locations implied but not proven from decompiled code (mark unknown): `OM.Desk.dll` strings contain `OMDesk.db3`, `desk.cfg`; `OM.Task.dll` (OutputTask) contains `OutputTask.db3`, `outputask.cfg` (sic); `OM.Drive.dll` contains `drive.cfg`; `OM.RemoteServer.dll` contains `OMRS.db3`, `rs.cfg`; `OM.VideoConference.dll` contains `videoconference.cfg`; `OM.Wall.dll` contains `wall.cfg`, `wall.db`, `OutputMysql.ini`; `OM.Obo.dll` contains `obo.cfg`, `settings.yaml`. `[SM]:14840-14883` copies/migrates the main SQLite DB to `Plugins\OMS.db3`, suggesting older shared plugin storage. Verify each plugin before implementing it.

---

## 4. On-disk storage layout of the server

All relative paths are under the install/working directory unless stated. Startup creates directories in `CreateDefaultDir` (`[LS]:65511-65572`) and `ServerManagerOM.CreateDefaultDir` (`[SM]:53443-53458`).

### 4.1 Directory tree

```text
<install dir> (= Environment.CurrentDirectory for OMServerService)
  OMServerService.exe, ServerManagerOM.exe, OM.*.dll, *.config
  ls.cfg                         configuration (section 1)
  server.pfx                     per-install self-signed TLS cert (or custom cert copy)
  server.pfx.rotate              rotation flag when cert near expiry
  appleclient.p12, appleclient_v.p12   APNs client certs
  OMLs.db3                       main DB (SQLite default; DBPath can move it)
  OMLs.sdf                       SQL CE DB alternative
  OutputCalendar.db3             calendar/task/workflow SQLite DB (always under DBPath)
  OfflineMessages\               gOFFLINEPATH
  Client\
    Profile\Photos\<companyID>\<photoKey>.jpg
    Profile\Photos\<companyID>\Small\<photoKey>.jpg
    Profile\Photos\<companyID>\ChatRoom\...
    Profile\Photos\<companyID>\ChatRoom\Small\...
    Temp\                        gTEMPPATH, recreated on start
    admin\, ombro\, emoji\       static web files served on WebPort/SSLWebPort
  ClientUpdates\                 client update zip files
  Plugins\                       plugin assemblies/configs/data (see 4.3)
  CalendarFiles\                 calendar/task attachment store (CalendarFiles\<key>\<file>)
  StatusHistory\                 yyyyMMdd.csv daily user status exports (100-day retention)
  Temp\                          install-root temp, recreated on start
  VoipServer\                    TeamTalk 5.1 server + tt5prosrv.xml + ttservercert/key.pem
  IOSPush\                       omiospush.exe + config.yml (api_port) + authkey.p8
  LSLog_YYYYMMDD.log             only if TraceLog=True
  <ProductName>.log              default exception log (Func.AppendFile)
  cs.log                         optional contact-server log helper
%ProgramData%\Output Messenger Server\
  Temp\                          staging (gCOMMON_APPLICATION_DATA; appleclient cert downloads)
%APPDATA%\Output Messenger Tools\
  <companyID>\clientsettings     CatchFile scratch cache; whole folder deleted/recreated on start
```

Note: `%APPDATA%\Output Messenger\<ProfileCode>\OM.db3`, `OMLog.db3`, `OT.db3` from `OM-STORAGE.md` are the **desktop client's** local databases, not server storage. The server itself only uses `%APPDATA%\Output Messenger Tools` for scratch/cache and `%ProgramData%\Output Messenger Server`, plus its install directory.

### 4.2 Detailed layout and evidence

- **Offline files / offline message attachments** (`gOFFLINEPATH = <cwd>\OfflineMessages`, `[LS]:65516-65517`):
  - Payload: `OfflineMessages\<companyID>\<toUserID>\File\<SIID>@D@<originalFileName>` (`[LS]:69611-69617`, `[LS]:69339-69343`).
  - Metadata sidecar: `OfflineMessages\<companyID>\<toUserID>\File\Info\<SIID>@D@<basename>.txt` (`GetFileInfoPath`, `[LS]:69856-69859`). Contents are 13 fields joined by `@D@`: `FromKey@D@FromResource@D@FromDisplayname@D@IsSilentMode@D@CustomFolder@D@MessageID@D@IsChatRoom@D@EncKey@D@OriginalHash@D@IsRetryFile@D@UTC timestamp@D@FileDescription@D@ReplyMessageID` (`SaveOfflineFileInfo`, `[LS]:69828-69843`; parser at `[LS]:69928-69960`).
  - Temp staging: `OfflineMessages\Temp\<toKey>\File\...` and `OfflineMessages\Temp\<toKey>\File\Info\...` (`[LS]:69339-69342`, `[LS]:69861-69864`). `OfflineMessages\Temp` is deleted at startup and during empty-directory cleanup (`[LS]:861-868, 65308`).
  - `OfflineMessages\<companyID>\Notes\` is skipped by cleanup (`[LS]:819-860`); contains offline notes/file logs.
  - Encrypted files are decrypted with key `modSettingEnc.DecryptStr("8EYAt+9DOsWh2ZJ4Tho/Jw==","OM")` and per-transfer `EncFileKey` (`[LS]:70215-70244`).
  - `gOFFLINEPATH` is also the default `LogPath` fallback in `CompanyLog.LogPath` when no valid log path setting exists (but `IsSaveLog` then false) (`[LS]:26779-26798`).

- **Chat history logs** (server-side CSV, separate from client SQLite):
  - Enabled per company when `LP` (central log path) is non-empty in `om_settings`; file log path is `SP` (`[LS]:56429-56480`; `[SM]:72002-72023, 72175-72198`). `SettingsType.CentralLogPath = "LP"`, `CentralFilePath = "SP"` (`[DB]:2032, 2040`).
  - Layout: `<LP>\<companyID>\<userID>\<yyyyMM>.csv` or `<yyyyMMdd>.csv` for 1:1; `<LP>\<companyID>\<roomKey>\<period>.csv` for rooms (`[SM]:18478`, `[LS]:27111, 27230, 78151-78153`; `MonthlyStoreLog`/`DailyStoreLog` naming `[LS]:30028-30070, 30234-30276`).
  - Monthly (`yyyyMM.csv`) is default; daily (`yyyyMMdd.csv`) when `ArchiveDays == 1` (`CsvLog.Init`, `[LS]:27012-27052`; `ArchiveLog` option gates archive path settings).
  - File attachments archive: `<SP>\<companyID>\<yyyyMM or yyyyMMdd>\<fromUserKey>\<OriginalFileKey>_<filename>` (`[LS]:70084-70100`; `[LS]:70124-70126, 70169-70171`). Archive settings `ArchiveLogPath`, `ArchiveFileLogPath`, `ArchiveDays` are stored in `om_settings` (`[SM]:2998-3189`; `[LS]:29377-29459`).
  - Room directory keys are `...@conference...` room keys (`[SM]:5230-5234`).

- **Profile photos** (`gPROFILEPATH = <cwd>\Client\Profile`, `[LS]:65530-65533`):
  - User photos: `Client\Profile\Photos\<companyID>\<photoKey>.jpg` and thumbnail `...\Small\<photoKey>.jpg` (38x38 resize) (`[LS]:48446-48520`). `om_user_photo` row stores `photo_key`/format; the photo itself is read from disk / DB DTO (`[LS]:83051`).
  - Chat room photos: `Client\Profile\Photos\<companyID>\ChatRoom\...` and `...\ChatRoom\Small\...` (`[LS]:47814-47880`; `[SM]:68654-68657`). `om_chat_room.photo_key` references it.

- **Client updates** (`gCLIENTUPDATEPATH = <cwd>\ClientUpdates`, `[LS]:65528-65529`): client installer/update zip files scanned for latest version (`[LS]:69166-69207`).

- **Temp**:
  - `Client\Temp` (`gTEMPPATH`, `[LS]:65534-65535`) is cleared/recreated on server start (`RecreateTempDir`, `[LS]:66176-66213`) and used for temporary downloads, zips, image scratch (`[LS]:48432-48433`, `51088-51090`, `80106`, `82902-83394`).
  - `<cwd>\Temp` also cleared/recreated (`[LS]:66181`).
  - `%ProgramData%\Output Messenger Server` (`gCOMMON_APPLICATION_DATA`, `[LS]:65562-65563`) with `Temp\` used for APNs cert download staging (`[LS]:20801-20827`).
  - `%APPDATA%\Output Messenger Tools` is a scratch directory recreated at startup (`[LS]:19917-19944`), used by `CatchFile` for per-company client settings cache (`<APP_PATH>\<companyID>\clientsettings`, `[LS]:19946-19949, 20283-20293`). `CatchFile.Init` is called at startup (`[LS]:65283`).

- **Calendar/task attachments**: `CalendarFiles\<fileDescription/key>\<filename>` (`RootPath`, `[LS]:47601, 47664-47694`); temp downloads go through `Temp\CalendarFiles` via `SI` (`[LS]:47648`); calendar file requests validated under root (`[LS]:47626-47649`). `CalendarFiles\Temp` also referenced at `[LS]:79821`.

- **Status history exports**: `StatusHistory\yyyyMMdd.csv`, written daily for statuses older than 3 days before DB purge; CSV header `"ID","Date","User","Status","Network","Device","Mobile","LoginName"` (quoted), `IPRange=False` leaves Network blank; files older than 100 days deleted (`[LS]:21443-21586`). Read by `ReportActions` daily reports (`[LS]:12320-12331, 12461-12570, 60471-60569`).

- **Logs**: `Func.AppendFile` writes `<ProductName>.log` in current directory; `Func.TraceLog` (with `TraceLog=True`) writes `LSLog_YYYYMMDD.log`; `Func.AppendCSLog` writes `cs.log` (`[COMMON]:879-960`). Some modules also write `DebugLog` files next to their assembly (`[DB]:26972-27025`). `IOSPush` stderr output is appended into the server log (`[LS]:45740-45745`).

- **Plugins directory**: `Plugins\` (`gPLUGINPATH`, `[LS]:65536-65537`), scanned one subdirectory deep for `*.dll` except dirs `bin` and `Output` and ignored DLL names `OM.Plugin.dll`, `OM.ClientPacket.dll`, `OM.OutputTime.dll` (`[PLUGINSVC]:254-451`). Shipped plugin folders and configs: `Plugins\Mail\OM.Mail.dll`, `Plugins\Drive\OM.Drive.dll`, `Plugins\Desk\OM.Desk.dll` + `OM.Desk.dll.config`, `Plugins\Obo\{OM.Obo.dll, obo.crt, obo.key, defaults\*, tiktoken_cache\*}`, `Plugins\OutputTask\OM.Task.dll`, `Plugins\RemoteServer\OM.RemoteServer.dll`, `Plugins\VideoConference\OM.VideoConference.dll`, `Plugins\Wall\{OM.Wall.dll, OM.Wall.dll.config}` (`[EXTRACT]`). Runtime config files per plugin (from DLL strings, locations inferred): `desk.cfg`/`OMDesk.db3`, `drive.cfg`, `outputask.cfg`/`OutputTask.db3`, `rs.cfg`/`OMRS.db3`, `videoconference.cfg`, `wall.cfg`/`wall.db`, `obo.cfg`/`obo.yml`/`oboseek.yaml`/`settings.yaml` (`[LS]:38780-38880` for `Plugins\Obo\obo.cfg`). Drive storage root is whatever `OM.Drive.dll`'s `GetDetails().URL` returns into `modCommon.gDRIVEPATH` (`[LS]:41668-41671`); files live under `<gDRIVEPATH>\<companyID>\...` and `...\Trash` (`[LS]:2318, 2527, 3519`). Default Drive path is configured inside the plugin (`drive.cfg`), unknown from server decompilation.

- **Web static assets**: `Client\admin\index.html`, `edituser.html`, `editgroup.html`, `editchatroom.html`, `viewchatlog.html`, `Client\ombro\index.html`, `Client\emoji\*` (`[EXTRACT]\app\client\...`), served from `<assembly dir>\Client` with `/admin` and `/ombro` redirects (`[LS]:92565-92610`).

- **VoipServer and IOSPush**:
  - `VoipServer\tt5prosrv.exe`, `tt5prosvc.exe`, `tt5prosrv.xml`, `ttservercert.pem`, `ttserverkey.pem` (`[EXTRACT]`). `tt5prosrv.xml` root `<teamtalk version="5.1">`, `<general>` holds `tcpport`/`udpport` = 14124, `certificate-file`, `privatekey-file`; main server only reads it to decide `gIsSSLVoip` (`[LS]:65625-65663`). `ServerManagerOM` reads `tcpport`/`udpport` for display and installs `VoipServer\tt5prosvc.exe` as the `OutputMessengerVoIP` service (`[SM]:68650-68653, 68945-68965, 70234-70262`).
  - `IOSPush\omiospush.exe` (large self-contained executable), `config.yml` (`api_port: 14131`), `authkey.p8` (APNs key); launched by link server, logs stderr to server log (`[LS]:45678-45795`; `[EXTRACT]`).

---

## 5. Deployment topology and sub-services

### 5.1 Process and service layout of the official install

| Component | Role | Needed for clean-room chat server? |
| --- | --- | --- |
| `OMServerService.exe` | Windows service for the link server. `ServiceBase` `LinkServerService`; installer `LinkServerServiceInstaller` registers service name `OutputMessengerServer` ("Output Messenger Server"), LocalSystem, Automatic; class `InitializeComponent` oddly sets `ServiceName = "Service1"` (`[SVC]:38-77, 111-141, 174-187`). OnStart sets CWD to exe folder, constructs `main` and calls `Start()`; `main` polls DB every 1s..60s (`CheckDbConnection`) then calls `MainListener.Start()` (`[SVC]:111-126`; `[LS]:64760-64971, 64821-64973`). OnStop calls `MainListener.EndListen()` and kills `omiospush.exe` (`[LS]:64789-64796`). | No. Our server can be a single process/binary; mimic startup/shutdown behavior only. |
| `OM.OMLinkServerPro.dll` | All server logic: `MainListener.Start` (`[LS]:65256-65328`), application server `ASActions`, plus in-process Contact/Switching/Log server actions and listeners when peer options are empty (`DirectCSConnection`, `DirectSSConnection`, `DirectLSConnection`, `[LS]:1586-1806`). Contains protocol handlers (`AuthHandler`, `BindHandler`, `MessageHandler`, `PresenceAvailableHandler`, `RosterHandler`, `MUC`, etc. `[LS]:61103-64758`), HTTP Web API (`[LS]:75861-92563`), Web/SignalR self-host, plugins host, actions. | Core reference for everything we implement. |
| `OM.OMLSDB.dll` | EF6 data layer + `LSDb` (huge DAL with business queries), `OTDatabase` (calendar/tasks), `Config`, `ConfigOpt`, `modSettingEnc`, `InstallService`, migration classes, license key validation classes, password hashing, `LSDb.TestConnection`. | Reference for schema/behavior; our implementation can use its own data layer. |
| `OM.OMLS.dll` | `LSConfigure` static server/connection settings (`[OMLS]:41-196`) and outgoing client socket classes (`XmppClientSocket`, `WinSSLClientSocket`, `WinClientSocket`) plus SOCKS4/5 proxy support (`OM.OMLS.OMClientSockets`, `OMProxy` `[OMLS]:370-1841`). Used by link server to connect out to Contact/Switching/Log servers and OBO. | Only needed if implementing multi-server peering; single-server reimplementation does not need it. |
| `OM.dll` | Shared networking layer: `XmppListener`, `XmppSSLSocket`, `WinSSLSocket`, `FileListener`, `FileSocket`, `XmppSocket`, `AnonymousConnections`, `XmppConnection`, `FileRouter`, `XUser`, `MUser` (`[OM]:270-4788+`). `XmppListener` owns the start-plain-then-STARTTLS and full-SSL accept modes (`[OM]:1529-1610`; `XmppSSLSocket` `[OM]:1073-1244`). | Reference for wire/TLS behavior; we implement equivalent listener semantics on 14121. |
| `OM.OMCommon.dll` | Constants (ports, separators, timeouts), logging (`AppendFile`, `TraceLog`, `AppendCSLog`), packet/crypto helpers (`Packet`, `SafeList`, `Commands`) (`[COMMON]:253-316, 879-960`). | Use constants and logging conventions; not needed as a separate assembly. |
| `OM.Packet.dll` | Jabber-net-derived XMPP stanza classes (`Message`, `Presence`, `IQ`, SASL mechanisms, JID, Element/Node). | Reference for stanza model; our implementation uses its own XMPP code. |
| `OM.Plugin.dll` | Plugin interfaces (`IPluginInformation`, `IModule`, `IChatModule`, `IScreenModule`, `IAPIModule`, `IDisplayModule`, `IDownloadModule`, `INotificationModule`, `IPluginAction`, `IConfigModule`, `IPluginHost`, `IPluginServiceHost`) (`[PLUGIN]:785-1160`), `OutputServices` for OBO service install/start, `OboAttributes` (`[PLUGIN]:2044-2331`). | Not needed for core chat; needed only if supporting plugin DLLs (Drive, Mail, Obo, Wall, Task, RemoteServer, VideoConference, Desk). |
| `OM.PluginService.dll` | Reflection discovery (`ReadPlugins`), assembly probing, plugin-instance creation (`[PLUGINSVC]:254-451`). | Same as above; optional. |
| `OM.PluginInitialize.dll` | Dotfuscator-obfuscated legacy ASP.NET/web-action host (`WebActionClient`, `Auth : Page`, `PluginApplicationStart : HttpApplication`, `[OM.PluginInitialize]` lines 558-1050). Not referenced by the decompiled main server. | Omit. |
| `OM.WSHOSTING.dll` | Dotfuscated web-hosting/service-host library (`OM.WSHosting` namespaces, `WSHostingConfigurationSection`, `Server`, `Connection`). Not referenced by the decompiled main server. | Omit (legacy/unused by current server paths). |
| `OM.FileReader.dll` | `ReverseLineReader` used by `ServerManagerOM` to read last CSV log line (`[SM]:70481`). | Omit. |
| `OM.MediaServer.dll` + `ommediaserver.dll` (`x64\`, `x86\`) | Managed `MediaServer` wrapper over native `ommediaserver.dll`; `GroupVideoService` starts it on UDP `GroupVideoPort` (14126) and polls events (`[OM.MediaServer]:33-168`; `[LS]:68144-68205`). | Omit for chat-only; optional group video. |
| `VoipServer\` (TeamTalk 5.1) | External voice/video/screen-sharing/remote-desktop service, `tt5prosvc.exe` Windows service `OutputMessengerVoIP`; TCP/UDP 14124, TLS certs (`tt5prosrv.xml`, `[SM]:68650-68653`). | Omit for chat-only (prior docs also mark voice/remote desktop out of scope). |
| `IOSPush\omiospush.exe` | External APNs relay HTTP server on localhost:14131, launched by link server (`[LS]:45714-45795`). | Omit unless iOS push notifications are required. |
| `ServerManagerOM.exe` | WinForms admin tool: configures `ls.cfg`, manages service installation/start/stop for `OutputMessengerServer`, `OutputMessengerVoIP`, optional `OutputMessengerOBO`, edits users/groups/chatrooms/API keys/plugins, switches DB backend with migration, sets chat/file log paths and archive, TLS certs, 2FA, LDAP/AD, SMTP, web API port/SSL, log viewer/reports. It talks to the same `OMLs.db3`/`ls.cfg` directly rather than through a server API (`[SM]:53365-53393, 68644-68731, 70234-70345, 71940-72202, 73573-73720`). | Replace with our own admin CLI/UI; no need to replicate WinForms. |
| `Plugins\*` | In-process .NET plugin DLLs loaded from `Plugins\<name>\*.dll`; active list from `om_plugins`. Default seeds: `Output Mail` (`Plugins\Mail\OM.Mail.dll`) and optionally `Obo` (`Plugins\Obo\OM.Obo.dll`), on top of `CreateGroupChat`, notes, drive, wall, tasks, remote server, video conference, desk (`[LS]:41404-41540, 42223-42288`). | Omit all but optional Drive/Notes/Task/Wall if product scope demands them. |
| `OutputMessengerOBO` service | Separate Windows service `Plugins\Obo\oboservice.exe` (Python/packaged, provisioned by plugin update; not present in `[EXTRACT]\app\Plugins\Obo`), TLS socket on 14127, HTTP API on 14128, default configs `Plugins\Obo\defaults\*` copied on first start (`[LS]:42249-42320`; `[PLUGIN]:2044-2322`). | Omit unless OBO/AI assistant integration required. |
| `OutputMessengerApache` / `OutputMessengerMySQL` | Names referenced only in `ServerManagerOM` service uninstall cleanup and `OutputServiceTypes` constants (`[SM]:70321-70325`; `[PLUGIN]:2332-2338`). No binaries or configs in `[EXTRACT]`. | Omit; legacy. |

### 5.2 How the link server connects roles in one box vs multi-server

- At startup `MainListener.Start` opens config, DB, plugins, directories, then starts listeners in this order: `CSListener`, `SSListener`, `LogServerListener`, `ASListener`, `WebListener`, `WebAPIListener`, `UDPListener`, and `GroupVideoService` (`[LS]:65299-65306`).
- `ASListener.Init` calls `ConnectToContactServer()` and `OboActions.ConnectToOboServer()` (`[LS]:9682-9702`). If `ContactServer` config is empty, it creates `DirectCSConnection`; its `Connect()` calls `CSActions.ProcessAnonymousData(null, "\x31<ApplicationPort>^<ASKEY>")` (`[LS]:9714-9723, 1586-1602`). `DirectApplicationServerLogin` registers the local AS in `ASCollection` and feeds `"\x1f<key>"` into `modCommon.gCSCon.ProcessAnonymousData`, which raises `SUCCESS` and triggers `ASListener` to start 14120 (if `NonSSL`), 14121, and 14119 listeners and to call `ASActions.MobileUserDefaultLogin`, `NewVersionNotification`, etc. (`[LS]:56304-56335, 6586-6611, 9742-9767`).
- Switching and log roles follow the same pattern: `SwitchingServer`/`SwitchingServer2` empty -> `DirectSSConnection` registering local AS key in `SASCollection` via `SSActions.ProcessAnonymousData` (`[LS]:10127-10142, 1738-1806, 68812-68844`); `LogServer`/`LogServer2` empty -> `DirectLSConnection` via `LSActions.ProcessAnonymousData` (`[LS]:10380-10396, 1669-1737, 30996-31002`). If configured, each uses `XmppClientSocket` over TCP to `<host>:<port or default 14133/14135/14132>` (`[LS]:6049-6135, 13689-13720, 5649-5673`; defaults in `[LS]:5669, 6131, 13718`).
- Therefore a default single-server install is one OS process that still opens ports 14132 (log), 14133 (contact), 14135/14122/14118 (switching/file), 14121/14119 (AS), 14123 (web, only if BrowserVersion), 14125 (Web API, if enabled), 14129 (UDP), 14126 (group video UDP), plus 14131 localhost (IOSPush child), 14127/14128 only if OBO enabled.
- For our clean-room reimplementation, a single process implementing 14121 XMPP message routing, auth, roster/rooms, DB storage, and (optionally) file transfer can replace the whole direct-mode stack. Contact/switching/log listeners and federation (`RSActions`, `RemoteServer` plugin, `om_server_master`, `remote_server_id`/`remote_user_id`) are only required for multi-server clustering/linked-server deployments.
- The desktop client transfers files via the switching server streamhost references advertised in service discovery (`StreamHost` port `LSConfigure.SwitchingServerPort`, plus SSL port with `ssl=1` at `[LS]:70726-70727`, host selection at `[LS]:63421-63442`). The official client expects switching listeners for the XMPP SI/bytestreams file path; our server can either implement that or keep file transfer within its own compatible namespace.

---

## 6. Feature/action modules in the server and scoping

Line ranges are class declarations to the next major class in `[LS]` unless noted. Purposes are from method names, string literals, and direct dispatch call sites.

| Module (class) | Lines | Purpose | Reimplementation priority |
| --- | --- | --- | --- |
| `Actions` | `817-1136` | Shared helpers: offline directory cleanup (`DeleteEmptyOfflineMessagesDirectory`), file-size limit check, client screenshot routing, plugin file path helpers. | P1 (file limit/cleanup) |
| `ClientSettingsActions` | `1138-1806` | XMPP `custom` message handling for client settings: preset messages, escape messages, custom statuses, chat appearance, display options, department hiding; per-user/company settings read/write. | P1 (if client UI settings sync needed) |
| `DriveFileActions` | `1807-4006` | Drive files listing/search/upload/share/trash/version operations (`DriveFilesResponse`, trash exports). | P2 (Drive feature) |
| `ForgotPasswordActions` | `4007-4218` | Email verification code generation/validation and password reset. | P2 |
| `LeaveActions` | `4219-5566` | Leave/absence apply/cancel/approve and leave reports (uses OutputTask backend). | P2 |
| `ASActions` | `7459-9639` | Core application-server dispatcher: login/auth, presence, message routing/delivery, roster, chatroom and plugin hooks, offline sync, custom commands. | P0 core |
| `GroupVideoCalls` | `66290-68143` | Group video call signaling/session state machine (ringing, pins, participants). | P3 |
| `NotesActions` | `11128-11747` | Personal and shared sticky-notes sync (`step` 1/2/3), revisions, share notifications. | P2 |
| `ReportActions` | `11748-14791` | Admin reports: groups/rooms list, chat summaries, room/user/date reports, daily report, status-history report reader. | P2/P3 |
| `SyncUsersAction` | `14829-14993` | Application-Server <-> Contact-Server user list request/response sync. | P3 (multi-server only) |
| `TaskActions` | `14994-16715` | OutputTask task creation/update/delete, followers, reminders, repeat tasks, group-chat notifications, plugin sync. | P2 |
| `TipAddrHelper` etc. | `16716-18803` | Legacy/alternate XMPP test client classes (`TXMPPClient`, `TMessageGrabber`, etc.) apparently ported/test tooling, not on main server path. | Omit |
| `UserCalendarActions` | `18993-19267` | User calendar view/update/department filter, iCal update, calendar settings, delete. | P2 |
| `WorkflowActions` | `19268-19611` | Workflow CRUD/activate/test/execute, error message updates, sync with plugin. | P2/P3 |
| `PubsubHandler` | `19612-19874` | XMPP pubsub-style event forwarding (linked to third-user/remote server collections). Mark unknown exact event vocabulary. | P3 |
| `ThirdUserServerCollection` / `CatchFile` | `19619-20377` | Third-user server registry; `CatchFile` scratch cache in `%APPDATA%\Output Messenger Tools`. | P3 / omit |
| `CertificateGenerator` | `20379-20658` | Per-install `server.pfx` creation, rotation, expiry warnings, password persistence. | P1 (TLS cert bootstrap) |
| `CertificateHelper` | `20663-20894` | Cert thumbprints/expiry, Apple cert update from ProgramData temp, `ImportCert` for custom certs. | P1 (if custom certs) |
| `CCMetaActions` | `20895-21184` | Downloads and serves `CCMeta`/`CCMetaData` (central log metadata) for API/web clients. | P3 |
| `DeleteStatusHelper` | `21404-21587` | Daily archive of old `om_user_status` rows to `StatusHistory\yyyyMMdd.csv`, purge >3 days in DB, delete >100-day files. | P2 |
| `IPRangeHelper` | `21588-22076` | Resolves client network/IP ranges, detects LAN vs external, maintains `om_ip_range` data. | P1 (login/IP restrictions/status reports) |
| `SettingsHelper` | `22452-22497` | Small helper for `om_settings` lookups. | P1 |
| `MentionHelper` | `23761-23866` | Parses/handles `@mention` notifications in messages. | P1/P2 |
| `CSSyncUsersAction` | `25560-25603` | Contact-server-initiated request for users from AS. | P3 |
| `CustomGroupActions` | `25604-26064` | Personal custom group add/sort/users/request operations. | P2 |
| `LSActions` | `30918-34138` | Log-server role: chat/secure/group/chatroom message logging to CSV log store, starred logs, offline log, delete/edit history handling, status/registration events, login of log server. | P1 (chat history/log archive) |
| `NSListener` / `NSFunc` / `NSServer` | `34713-35360` | Notification HTTP/WebSocket subsystem on port 14134 (`/notification/`), `NSConnection` per subscriber. Not started in `MainListener.Start`; status in this build unknown. | P3 / omit |
| `OboActions` / `OboClient` / `OboConfigHelper` | `37688-38916` | OBO plugin protocol: TLS client to OBO on 14127, sends users/rooms/notes/drive embed, handles OBO commands (`OboCAD` enum), config `Plugins\Obo\obo.cfg`, ports. | P3 |
| `CalendarActions` | `40940-41261` | Bridge to `OutputCalendar.OTDatabase`: tasks/meetings/leave/workflow calendar operations and plugin details. | P2 |
| `PluginAction` | `41330-43428` | Plugin loader/binder: `Init`, `BindPlugins`, default plugin seeding (`Output Mail`, Obo), plugin chat/screen/API modules, plugin user creation, `OM.Drive` path and `OM.Obo` port extraction. | P3 (optional plugin host) |
| `PluginServiceHost` | `43429-44783` | `IPluginServiceHost` implementation: plugin access to users, group chats, rooms, files, offline paths, screenshots. | P3 |
| `PushNotificationConnection` / `AndroidPushNotificationConnectionNew` / `IOSAPNs` | `45216-47300` | Mobile push dispatch (Android/FCM connections, notification queue/payloads) and iOS APNs child process lifecycle (`omiospush.exe`). | P3 (push optional) |
| `RSActions` / `RemoteServer` / `RSCollection` | `47220-47598` | Linked remote-server registry and forwarding of messages/elements to remote servers. | P3 (federation only) |
| `CalendarFiles` | `47599-47813` | `CalendarFiles\` attachment store for task/calendar file downloads. | P2 |
| `ChatRoomProfileHelper` | `47814-48445` | Chat-room photo upload/download, resizing, propagation to members. | P2 |
| `UserProfileHelper` | `48446-48831` | User profile photo upload/download to `Client\Profile\Photos\<companyID>` (plus thumbnails) and profile update broadcast to users/remote servers. | P1 (avatar support) |
| `ToDoPlugin` / `ToDoTask` / `ToDoTimer` / `DailyTimer` | `48912-52076` | Scheduled tasks and timers: plugin intervals, missing workflow notifications, daily maintenance (status archive, cleanup), active-user ping. | P1 (daily maintenance) / P2 (workflows) |
| `ExFileRouter` / `FileCollection` / `UploadLogs` / `UploadOfflineFiles` | `50732-50998, 48391-48445, 72084-72211` | File transfer state machine for single/group/offline files, encrypted file size/key handling, SI streamhost requests, offline file upload/download, log download. | P1 (file transfer core) |
| `UDPListener` | `52077-52227` | UDP probe responder on 14129 (`2` echo, `3` LDAP-configured flag). | P2 (cheap to keep) |
| `MUCCollection` / `MUCGroupChat` / `MUC` / `LSUserCollection` | `63950-64758, 72397-75454` | Multi-user chat rooms (MUC) and online user/session collections: joins, presence, invitations, message fan-out, last-seen. | P0 core (rooms) / P0 |
| `FileListener` / `XmppListener` base | `[OM]:1529-3321` | TCP accept loops for XMPP (`XmppListener`) and file streaming (`FileListener`); STARTTLS/full-SSL handling. | P0 (14121) / P1 (switching file) |
| `SSActions` / `SASCollection` / `SApplicationServer` | `68307-72211` | Switching-server role: file transfer routing between users, offline file send, streamhost handling, SI IQ responses, per-AS file metadata. | P1 (files) |
| `ASListener` | `9640-10610` | Startup/connections: `ConnectToContactServer`, connects to SS/LS, starts 14120/14121/14119 listeners, reconnect/no-op timers, status reporting. | P0 (listener lifecycle) |
| `CSListener` / `CSActions` | `55627-60915` | Contact-server role: login/session registry of AS instances, user roster presence/updates, broadcast to online users, public-key/user sync, `AssignServerUpdatedDates`, login/AD auth helpers. | P0 for auth/user logic references; P3 for actual TCP CS listener |
| `LogServerListener` | `30835-30917` | Listener wrapper around LS log-server TCP port 14132. | P3 (unless multi-process log role) |
| `AuthHandler`, `BindHandler`, `MessageHandler`, `PresenceAvailableHandler`, `RosterHandler`, `IQHandler`, `SessionHandler`, `VCardHandler`, `VersionHandler`, `StreamHandler`, `StartTlsHandler`, `ProceedTlsHandler`, `PingHandler`, `PrivateHandler`, `SIHandler` | `52386-53138, 61103-63762` | XMPP stream/SASL/auth/bind/roster/presence/message/IQ/SI handlers registered in `HandlerFactory` (`[LS]:61343-61421`). This is the protocol core beyond `ASActions`. | P0 core |
| `MCP`/`WebAPI` controllers (`AdminController`, `AuthController`, `CalendarController`, `ChatController`, `ChatLogController`, `ChatRoomsController`, `GroupController`, `GroupsController`, `DriveController`, `EmailController`, `FileController`, `ICalController`, `LeaveController`, `MailController`, `NotesHistoryController`, `OutputTaskController`, `ReminderController`, `SharedNotesController`, `TaskController`, `MeetingController`, `NotifyController`, `UsersController`, `AutocompleteController`, `WallController`, `WallGatewayHandler`, `McpController`) | `75861-92563` | REST API surface on `WebAPIPort`: users/groups/chatrooms/messages/chat logs, tasks/leave/meetings/reminders/workflows, notes sync, drive, files, mail, wall, iCal, MCP JSON-RPC, plus token inspectors (`TokenInspector`, `ManagerTokenInspector`, `APITokenInspector`, `WallTokenInspector`, `OutputAPITokenInspector`) and SignalR `clienthub` for the web client. | P2/P3 (only needed for API/web client) |
| `WebListener` / `SelfHostStartup` / `CheckUrlMiddleware` / `WebXmppConnection` / SignalR hub classes | `88702-92663` | OWIN static-file + SignalR web hosting for `/admin` and `/ombro`, plus in-process `WebXmppConnection` bridging web clients to XMPP handlers. | P3 (web client only; omit for desktop XMPP server) |

### 6.1 Suggested scope order for the reimplementation

1. **P0**: XMPP listener on `ApplicationPort` (14121, plaintext + optional STARTTLS), SASL PLAIN auth against `om_user_master` (`password_hash` PBKDF2 / legacy `password` HMAC-MD5), bind/session, roster/departments from `om_group_master`/`om_company_user`, presence/status, 1:1 messages and delivery/read/offline sync, MUC rooms (`om_chat_room*`), `om_settings`/`om_client_settings`, config file `ls.cfg` compatible enough to read official installs (or own DB import).
2. **P1**: Offline file storage layout/`@D@` metadata, `OfflineMessages` cleanup, profile photo paths, `CalendarFiles`, file size limits, status history archive, daily timers, IP range helper.
3. **P2**: Notes, custom groups, drive metadata, tasks/calendar/workflow minimal set, reports/log export if admin needs them, UDP probe 14129.
4. **P3 / omit**: TeamTalk VoIP (`VoipServer`), group video native media (`ommediaserver.dll`), APNs `IOSPush`, OBO/AI plugin and its 14127/14128 services, Web API/OWIN web client/SignalR (`WebAPIListener`/`WebListener`), plugin DLL host (`Plugins\*`), Windows service manager GUI (`ServerManagerOM`), legacy `OM.WSHOSTING`/`OM.PluginInitialize`.

### 6.2 Explicit unknowns

- Exact purposes of `PubsubHandler`, `CCMetaActions`, and `ThirdUserServerCollection` are inferred from names and adjacent classes; their wire formats were not traced.
- `NSListener`/port 14134 code exists but is not started by `MainListener.Start` in this build; how or whether notification push is activated is unverified.
- `ApachePort`/`OutputMessengerApache`/`OutputMessengerMySQL` appear only as helper defaults and service-cleanup names; no binaries/config in the extracted install.
- Plugin-local database schemas and file locations (`OMDesk.db3`, `OutputTask.db3`, `OMRS.db3`, `wall.db`, `drive.cfg`, etc.) are only evidenced by strings in shipped plugin DLLs; decompile the specific plugin before implementing it.
- `ls.cfg` is not present in the extracted install (generated on first save), so its exact XML declaration/whitespace is derived from `DataSet.WriteXml` code rather than an observed file.
- Default Drive storage path is returned dynamically by `OM.Drive.dll`; it cannot be determined from the server sources alone.
- Whether expired-license startup still serves clients (`CheckVersionLicense() || gIsExpired` at `[LS]:65273`) was not exercised; license enforcement details are out of scope for first chat milestone.
