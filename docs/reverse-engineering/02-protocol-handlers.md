# Protocol handlers on the client-facing port

Reverse-engineered from the ilspycmd output of the Output Messenger server. Source aliases used below:

- `[LSP]` = `C:\GithubRepos\REA-output\server-decompiled\OM.OMLinkServerPro\OM.OMLinkServerPro.decompiled.cs`
- `[PKT]` = `C:\GithubRepos\REA-output\server-decompiled\OM.Packet\OM.Packet.decompiled.cs`
- `[OM]` = `C:\GithubRepos\REA-output\server-decompiled\OM\OM.decompiled.cs`
- `[CMD]` = `C:\GithubRepos\REA-output\server-decompiled\OM.OMCommon\OM.OMCommon.decompiled.cs`
- `[CLI]` = `C:\GithubRepos\REA-output\decompiled-om\OM.Client\OM.Client\SaslHandler.cs`

Everything here is derived from reading code. No packet capture or live server was used, so byte-level framing (attribute ordering, whitespace, self-closing tags) is inferred from the `Element.ToString()` model, not observed.

## 1. Listeners and the connection lifecycle

### Ports and socket variants

The transport ports come from `ConfigOpt` via `AssignListenPorts()` (`[LSP]:65583-65623`):

| Listener | Config key | Default | Socket class | TLS state on accept |
| --- | --- | --- | --- | --- |
| Application (plain) | none, hardcoded | 14120 | `XmppSocket` | no TLS, started only when `ConfigOpt.GetOption("NonSSL", "False")` is true |
| Application ("SSL") | `ApplicationPort` | 14121 | `XmppSSLSocket`, `isFullSSL=false` | `SslSupport=true`, `TLSStarted=false`, STARTTLS offered |
| Full SSL | `SSLApplicationPort` | 14119 | `XmppSSLSocket`, `isFullSSL=true` | TLS handshake in constructor |
| Switching (plain) | `SwitchingNonSSLPort` | 14135 | switching listener | file/bytestream relay |
| Switching SSL | `SwitchingPort` | 14122 | switching listener | file relay |
| Switching full SSL | `SSLSwitchingPort` | 14118 | switching listener | file relay |

- `ASListener` starts 14120 in `StartListen()` (`[LSP]:9943-9962`, literal `14120`), 14121 in `StartSSLListen()` when `modCommon.gSSL` is true (`[LSP]:10024-10047`), and 14119 in `StartFullSSLListen()` (`[LSP]:10085-10106`). `gSSL` defaults to `ConfigOpt.GetOption("SSL", "True")` (`[LSP]:65360`).
- 14120 binds `IPAddress.IPv6Any`; 14121 and 14119 bind `IPAddress.Any` (`[LSP]:9950`, `[LSP]:10032`, `[LSP]:10094`).
- `XmppListener` chooses the accept routine by flags: plain -> `WinSocketClientConnect` -> `new XmppSocket`; `isSSL` -> `WinSocketSSLClientConnect` -> `new XmppSSLSocket(stream, _p, remote, tls, _certificate)`; `isFullSSL` -> `WinSocketFullSSLClientConnect` -> `XmppSSLSocket(..., isFullSSL: true)` (`[OM]:1555-1610`, `[OM]:1612-1671`, `[OM]:1673-1694`, `[OM]:1750-1765`). The non-full SSL constructor only sets `SslSupport = true` and starts reading; TLS is not negotiated until STARTTLS (`[OM]:1091-1112`).
- On first accepted bytes `ASActions.ProcessAnonymousData` creates a `UnauthUser`, removes the anonymous entry, assigns/checks a `SessionId`, and pushes the bytes into the XMPP stream parser (`[LSP]:7463-7494`). `SessionId` is 4 random bytes hex-encoded (`[OM]:4066-4084`), regenerated if it collides (`[LSP]:7496-7538`).
- Every accepted connection is a `XmppConnection` wrapping a `PacketStream` parser with `OnStreamStart`, `OnStreamElement`, `OnStreamEnd`, `OnStreamError` events (`[OM]:2040-2044`). `HandlerFactory.Init()` registers the top-level handlers during `ASListener.Init()` (`[LSP]:9682-9702`).

### Stream open and stream features

When a client sends `<stream:stream ...>`, the parser emits `OnStreamStart`; on `UnauthUser` and `MultiUser` this is routed to `OnStreamElement` -> `HandlerStorage.GetInvokers(e.GetType())` -> `StreamHandler.ProcessElement` (`[LSP]:52255-52282`, `[LSP]:52795-52839`, `[LSP]:63064-63139`).

Response header is built as `OM.Packet.protocol.client.Stream` (`[LSP]:63072-63084`):

- `Id` = `c.SessionId`
- `Prefix` = `"stream"`, `DefaultNamespace` = `"jabber:client"`
- `Version` echoed from the request `version`
- `From` = request `to`
- `Language` = `"en"`
- child `<features xmlns="http://etherx.jabber.org/streams">`

`BaseStream.ToString()` inserts `xmlns="jabber:client"` and omits the closing `</stream:stream>` when the stream has child elements (`[PKT]:6273-6288`).

Features before authentication (`!u.Authenticated`, `[LSP]:63094-63115`):

- If `!modCommon.gRequireTLSBeforeLogin || !c.SslSupport || c.TLSStarted`, add `<mechanisms xmlns="urn:ietf:params:xml:ns:xmpp-sasl">` containing `<mechanism>PLAIN<required/></mechanism>` (the `Mechanism(PLAIN, required: true)` constructor adds a `required` child; `[PKT]:8390-8429`). If `modCommon.gLS.IsADSSOEnabled`, the `mechanisms` element gets attribute `krbspn="<SPN>"` (`[LSP]:63101-63104`, `[LSP]:63131-63138`).
- Add `<register xmlns="http://jabber.org/features/iq-register"/>` (`[PKT]:8907-8913`, `[LSP]:63106`).
- If the client sent attribute `tempmsg` starting with `"FORGOTPASSW"`, the result of `ForgotPasswordActions.Process(attribute)` is put on the `<features>` element as attribute `tempmsg` (`[LSP]:63086-63093`, `[LSP]:63107-63110`).
- If `c.SslSupport && !c.TLSStarted`, add `<starttls xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>` (optional in the model, no `required` child added by the server; `[PKT]:8915-8944`, `[LSP]:63111-63114`).

Features after authentication (`u.Authenticated`, `[LSP]:63116-63120`):

- `<bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/>`
- `<session xmlns="urn:ietf:params:xml:ns:xmpp-session"/>`

`RequireTLSBeforeLogin` defaults to `True` (`[LSP]:53716`, `[LSP]:65364`, default written at `[LSP]:65377`). On the 14121 listener this means mechanisms are hidden until STARTTLS completes.

### SASL PLAIN payload and authentication

Registered type is `OM.Packet.protocol.stream.Auth` (`<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="...">base64</auth>`, `[PKT]:8634-8665`). Only `MechanismType.PLAIN` is accepted; any other mechanism gets `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><invalid-mechanism/></failure>` and the connection is closed (`[LSP]:61191-61196`, `[LSP]:61292-61296`).

Rejection before TLS: if `modCommon.gRequireTLSBeforeLogin && c.SslSupport && !c.TLSStarted`, the server sends `SASLFailure(custom_error)` with element text `"A secure (TLS) connection is required. Please update Output Messenger."` (`<failure><custom-error/>A secure ...</failure>` shape) and closes (`[LSP]:61194-61202`).

If `modCommon.gCSCon.isConnected` is false, send `SASLFailure(temporary_auth_failure)` and close (`[LSP]:61286-61290`).

Payload: `e.TextBase64` is Base64 of UTF-8 text split on NUL (`"\0"`) into `array` (`[LSP]:61205-61206`; the client builds it at `[CLI]:218-274`):

- `array[0]` = authzid, sent empty by the stock client (`"\0" + username + "\0" + password/accessKey/Kerberos`).
- `array[1]` = username (login name; `CustomAuthMessage` at `[CLI]:228-231`).
- `array[2]` = password, or access key, or `<adName>^KRB5:<kerberos-ticket-base64>` (`[CLI]:232-252`, `[CLI]:276-295`).
- `array[3]` = optional mode/flag. Client stock login sends 3 fields only, so `array.Length` is 3 and the code forwards to CS.
- The server also checks `twowayauthcode="1"` and extra attributes (`[LSP]:61233-61284`).
- Client-sent attributes on `<auth>`: `os="win^<version>"` (custom clients), `notwowayauth="1"` when the client does not need two-way auth, `deviceid`, `deviceinfo`, `tclient="1"`, `keepmesignedin="1"`, `sso="1"` (`[CLI]:104-137`). CS also reads `mobilekey`, `dest`, `company`, `department`, `email` (`[LSP]:56598-56665`, `[LSP]:56610-56633`).

If `array.Length > 3`, the server switches on `array[3]` (`[LSP]:61207-61232`):

- Values `"RS"`, `"RSU"`, `"RST"`, `"RSC"`, `"CV"`: fall through to normal forwarding to CS. These are remote-server / plugin login modes handled inside `CSActions.Login_Process` (`[LSP]:56709-56768`).
- Any other value (the stock client `isTemp` password-check form produces `array[3] == ""` and `array[4] == deviceId`, `[CLI]:253-261`): treated as a temp client login. `IsValidTempClientLogin` checks `LoginThrottle.GetLockSeconds(username, ip)`, `isSSO = CBit(array[3])`, `deviceID = array.Length > 4 ? array[4] : ""`, and calls `modCommon.gLS.ValidateLogin(username, password, "", "", "", ref isNewUser, isWinAuth: false, isSSO, isValidationOnly: true, deviceID)` (`[LSP]:61307-61341`). On success: `c.Authenticated = true`, `c.ResetStreamParser()`, send `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>` (no `Detail`), return. On failure: `SASLFailure(not_authorized)` and close (`[LSP]:61211-61224`).

Two-way authentication (`twowayauthcode="1"`):

- Request value is the Base64 of the code alone (`[CLI]:543-552`).
- Server checks against `c.TwoWayAuthCode` set earlier from CS (`[LSP]:52284-52336`): empty code or `DateDiff(Minute, c.TwoWayAuthTime, Now) > 3` -> `custom_error` value `"Authentication Code Expired!"`; fixed-time mismatch -> `"Authentication Code Mismatched!"` plus `TwoWayAuthFailures++` (5 failures clear the code); success clears the code and copies `uid=<jid.User>` plus `deviceid`, `deviceinfo`, `keepmesignedin` from `c.TempDeviceDetails` split on `"||"` (`[LSP]:61235-61276`).
- Trigger from CS: `Login_Process` sends `LoginFailLocalUser` payload `"CE||Required Two Way Authentication"` with `arg1=user.Email`, `arg2=<code>`, `arg3="<userID>||<deviceID>||<deviceinfo>||<CBit(keepmesignedin)>"` (`[LSP]:57009-57018`). `UnauthUser.UserAuthenticatedFail` keeps the connection `Authenticated=true` for this exact message, stores `TwoWayAuthCode`, `TwoWayAuthTime`, resets failures, sets `Jid = CreateJID(array2[0], modCommon.gASKEY, "om")`, and sends `SASLFailure(custom_error)` with `Value="Required Two Way Authentication"` and optional `arg1` (`[LSP]:52284-52336`). The client watches for that value and switches to the code entry state (`[CLI]:195-203`).

Before forwarding the `Auth` element to CS (`modCommon.gCSCon.SendToCS(Commands.MESSAGE_TYPE.Others, c.SessionId, e)`), the server mutates it:

- `hostip` = `c.RemoteEndPoint().Address.ToString()`
- `hostip4` = `modCommon.GetIPV4Address(...)`
- `tclient` copied into `c.IsTerminalClient` when `modCommon.gIsTerminalClient` (`[LSP]:61277-61284`).

CS-side validation (`CSActions.Login_Process`, `[LSP]:56582-57031`) runs against `modCommon.gLS` (`LSDb`), with version check, `IPRangeHelper`, `LoginThrottle`, device info save, company user limit, two-way auth decision, then sends either `LoginFailLocalUser` or `LoginChatServer` back to the session id (`dest`). `LoginChatServer` payload is a `^`-joined record string starting with company id, user id, user key, login/display name, group, etc. (built at `[LSP]:56858-56922`; the payload has more than 48 fields, e.g. `deviceID` is read as index 48 at `[LSP]:6869-6872`). Flags attached to the CS message: `sync="1"` (login had `sync`), `mobilekey`, `nid`, `rsid`, `ismob` (`[LSP]:56923-56941`).

Failure reporting to the client: `LoginFailUser` (`dest` without `@` -> `UnauthUser.UserAuthenticatedFail`, `[LSP]:6735-6754`). The `data` is split on `"||"` (`[LSP]:52288-52324`):

- `"CE"` -> `SASLFailure(custom_error)`, element text = `array[1]` (examples: `"Required Two Way Authentication"`, `"Authentication Code Expired!"`, version-too-old text, lock message; special case: that exact two-way string keeps the connection authenticated as above); optional `arg1` attribute.
- `"IP"` -> `custom_error` text `"Access denied from this ip address <addr>. If you feel this is an error, please contact your Administrator."`
- `"E"` -> `UnknownCondition` (an unknown element name).
- `"T"` -> `temporary_auth_failure`.
- `"A"`, `"S"`, default -> `not_authorized`.

Other CS-side login failure codes are emitted at `[LSP]:56954-57017`: `"IP"`, `"T"`, `"A"`, `"CE||Email required. Please contact your administrator"`, and `CompanyCollection.GetUserLimitError(...)`.

### SASL success and stream reset

On `LoginChatServer`, `LoginSuccessUser` (`[LSP]:6756-6903`):

1. Splits `data` on `^`; if `m.HasAttribute("sync")` the user key gets a `"T"` prefix (`text = "T" + text`) to create a temp offline user object (`[LSP]:6762-6776`). Reads `mobilekey`, `rsid`, `ismob`, `nid`, `tclient` from the message.
2. Creates or updates `MultiUser` in `LSUserCollection`, moves the socket from `UnauthUser` to `MultiUser.setConnection`, sets `NetworkID`, `DeviceID` (from field 48), `IsTerminalClient`, `IsMobileClient`, removes the `UnauthUser` entry.
3. Calls `multiUser.UserAuthenticated(xmppConnection, string.Join("^", array), messageCount)` with `array[14]` cleared (`[LSP]:6884-6886`).
4. `MultiUser.UserAuthenticated` sets `Authenticated=true`, calls `c.ResetStreamParser()` (clears the `PacketStream` parse state, `[OM]:2054-2073`), and if that succeeds sends `<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl" Detail="<payload>" [mcnt="<push-count>"]/>`; otherwise it signs the connection out (`[LSP]:52555-52572`). The `Detail` attribute is specific to this server and not standard RFC 6120; `Success` has no child elements in the model (`[PKT]:8522-8529`). If `ResetStreamParser()` fails, `Signout` closes it.

After `<success>` the client must reopen the stream (`<stream:stream>`), receives the post-auth features (`bind`, `session`), then binds. The stock client implements exactly this state sequence: receives `Success`, resets its own parser (`[CLI]:182-194`), receives features with `Bind`, sends `BindIq(IqType.set, Resource)`, then `SessionIq(IqType.set)`, then a `disco#items` get (`[CLI]:139-161`, `[CLI]:358-415`, `[CLI]:392-452`).

### Bind and session

`BindIq` is an IQ containing `<bind xmlns="urn:ietf:params:xml:ns:xmpp-bind">` (`[PKT]:9508-9594`). `Bind` reads/writes `<resource>` via `Bind.Resource` and `<jid>` via `Bind.Jid`. The stock client resource default is `"om"` (`[OM.OMCommon] USER_RESOURCE = "om"` at `[CMD]:263`; client `XMPPClient` sets `Resource = "om"` at `C:\GithubRepos\REA-output\decompiled-om\OM.Client\OM.Client\XMPPClient.cs:264`). It also sets attribute `remotelogout="1"` on the bind IQ when the username contained `/remotelogout` (`[CLI]:150-154`).

`BindHandler.ProcessElement` (`[LSP]:61422-61488`):

- If `u == null`, close (`[LSP]:61428-61432`).
- `text = e.Query.Resource` (may be null); `flag = e.HasAttribute("sync")`; `flag2 = e.HasAttribute("remotelogout") && value == "1"`.
- If `sync` present: `c.ValidConnection = true`.
- Adds attributes to the (incoming) bind IQ before forwarding to CS:
  - `from` = `multiUser.Jid` (current JID)
  - `sid` = `c.SessionId`
  - `nid` = `c.NetworkID`
  - `deviceid` = `c.DeviceID`
  - `ismob` = `Func.CBit(c.IsMobileClient)`
- Sends that IQ to CS: `modCommon.gCSCon.SendToCS(Commands.MESSAGE_TYPE.Others, u.Key, e)` (`[LSP]:61445-61453`).
- If resource is null/empty, defaults to `"om"` (`[LSP]:61454-61457`). If the resource string equals `"om"`, sets `c.MessageTuner = new OMTuneMessage()` (`[LSP]:61458-61461`).
- `multiUser.SetJID(text)` -> JID `<userKey>/<resource>` (`[LSP]:61462`, `[LSP]:52485-52488`). `c.Binded = true` when a resource was supplied (`[LSP]:61463-61466`).
- Replaces query with `new Bind(multiUser.Jid)` and sends `e.ToResult()` (type `result`, from/to swapped, id kept, extra attributes `sid`/`nid`/`deviceid`/`ismob` still present). The client reads the bound JID from `<bind><jid>` and stores session id from `iq.GetAttribute("sid")` (`[LSP]:61467-61468`, `[CLI]:358-380`).
- If the incoming bind IQ had `sync` (any value): constructs `Message { To = multiUser.Jid, cid = multiUser.C_Id }` and calls `CSConnection.RequestOfflineMessage(message)` (`[LSP]:61469-61475`). `RequestOfflineMessage` creates a custom message with `mt="5"`, `cmd="10"`, `dest=To`, `cid`, `sid`, optional `downloadofflinefile="1"`, `nofiledownload="1"`, and sends it to the Log Server via `gLSCon` (or queues it in `ToDoTask` under `"LSCON_AUTH"` if the LS connection is not authenticated) (`[LSP]:7040-7075`). Note this goes to LS, not CS.
- If `remotelogout=="1"` or `modCommon.gRemoteLogout`: calls `ASActions.SignoutAllDevicesExceptMe(multiUser, c)` (`[LSP]:61476-61479`).

`SessionHandler` simply replies `c.Send(e.ToResult())` (type `result`, swapped, `<session xmlns="urn:ietf:params:xml:ns:xmpp-session"/>` retained; `[LSP]:63756-63761`, `[PKT]:9730-9757`).

### STARTTLS

- `StartTls` element: `<starttls xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>` (`[PKT]:8915-8944`).
- `StartTlsHandler`: sets `c.TLSStarted = true`; creates `Proceed` (`<proceed xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>`), sends it with `u.Send(proceed)`, then immediately calls `ProceedTlsHandler.ProcessElement(u, c, proceed)` (`[LSP]:52386-52404`).
- `ProceedTlsHandler`: loads `X509Certificate2(modCommon.gCertificateName, modCommon.gCertificatePassw, MachineKeySet | PersistKeySet)` once under a lock (failure logs `"ProceedTlsHandler: failed to load TLS certificate '<name>'"` and leaves certificate null); when non-null it sets `c.IsSSLConnection = true` and calls `((XmppSSLSocket)c).StartTLS(certificate)` (`[LSP]:52406-52457`).
- `XmppSSLSocket.StartTLS` flushes the raw stream, wraps it in `SslStream`, calls `AuthenticateAsServer(certificate, clientCertificateRequired: false, _tls, checkCertificateRevocation: false)`, then `ResetStreamParser()` (`[OM]:1226-1244`). After TLS the client must send a fresh `<stream:stream>`; `TLSStarted` remains true so features include mechanisms and no `starttls` (`[LSP]:63097-63114`).

The `Proceed` element is also in `HandlerStorage`, registered to `ProceedTlsHandler` (`[LSP]:61415-61418`), so an incoming `<proceed>` from a peer triggers the same path.

## 2. Stanza dispatch and top-level handlers

### XML type resolution and unknown stanzas

`PacketStream` parses every complete top-level element and passes it to the connection's `OnStreamElement` (queued onto the thread pool for `MultiUser`/`RemoteServer`/`SSConnection`; `[LSP]:52807-52815`, `[LSP]:47254-47262`). The parser instantiates classes through `ElementStore.GetElement` keyed by `tag + namespace` (`[PKT]:3490-3634`). Examples of the table:

- `iq`/`message`/`presence` in `jabber:client` or empty namespace -> `protocol.client.IQ/Message/Presence`
- `query` + `jabber:iq:roster` -> `Roster`; `query` + `jabber:iq:version` -> `Version`; `query` + `jabber:iq:private` -> `Private`; `query` + `disco#items` -> `DiscoItems`; `query` + `disco#info` -> `DiscoInfo`
- `bind`/`unbind` + `urn:ietf:params:xml:ns:xmpp-bind` -> `Bind`; `session` -> `Session`
- `auth`/`mechanism`/`mechanisms`/`success`/`failure`/`challenge`/`response`/`abort` + `urn:ietf:params:xml:ns:xmpp-sasl` -> SASL classes
- `starttls`/`proceed`/`failure` + `tls` namespace (`StartTls`/`Proceed`/`TlsFailure`)
- `query` + `jabber:iq:register` has no entry; it stays a plain `Element`
- `query` + `http://jabber.org/protocol/bytestreams` -> `ByteStream` with `streamhost`, `streamhost-used`, `activate` children
- `si` + `http://jabber.org/protocol/si` -> `SI`; `file`/`range` + `.../si/profile/file-transfer` -> `File`/`Range`
- `query` + `muc#admin` -> `Admin`; `item` + `muc#admin`/`muc#user` -> `AdminItem`; `destroy` + `muc#owner` -> `Destroy`; `x` + `muc` -> `Muc`; `x` + `muc#user` -> `User` with `invite`, `decline`, `status`, `item`, `actor`
- `x` + `jabber:x:event` -> `Event`; `x` + `jabber:x:data` -> `Data`; `x` + `urn:xmpp:delay` -> `Delay`; `x` + `vcard-temp:x:update` -> `VcardUpdate`
- `replace` + `urn:xmpp:message-correct:0` -> `MessageReplace`; `html`/`body` xhtml-im; chatstate elements
- `ping` + `urn:xmpp:ping` -> `Ping`; `pubsub` + `pubsub#owner` -> `Pubsub`
- unknown tag/namespace -> plain `Element`

`CorrectType` (`[OM]:4700-4786`) then upgrades a plain `client.IQ` to a specific IQ subclass if it contains one of these child elements, checked in this order: `Bind` -> `BindIq`, `Pubsub` -> `PubsubIq`, `Session` -> `SessionIq`, `vCard` (`Vcard`) -> `VcardIq`, `DiscoInfo` -> `DiscoInfoIq`, `DiscoItems` -> `DiscoItemsIq`, `Version` -> `VersionIq`, `Private` -> `PrivateIq`, `Roster` -> `RosterIq`, `Ping` -> `PingIq`, `SI` -> `SIIq`. Otherwise the plain `IQ` is kept (this is how `muc#admin`, `muc#owner`, `jabber:iq:register`, `bytestreams` queries, errors and results reach `IQHandler`). A `<stream:stream>` open element becomes `protocol.client.Stream` when the parser default namespace is `jabber:client`, or `protocol.accept.Stream` for `jabber:component:accept`.

Dispatch is `HandlerStorage.GetInvokers(e.GetType())?.Invoke(this, connection, e)` (`[LSP]:52260`, `[LSP]:52830`, `[LSP]:47235`). `HandlerStorage` is a `SafeDictionary<Type, ProcessElement>` with `Register` replacing existing entries, `Unregister`, and `GetInvokers` returning null when the type has no handler (`[LSP]:63140-63176`). Consequences:

- Unknown stanzas (unregistered type or unhandled IQ shape) are silently dropped: null-conditional invocation does nothing. Exceptions inside handlers are caught per dispatch site and logged via `Func.AppendFile("ProcessStreamElement", ex)` (`[LSP]:52826-52839`).
- `Message` arriving on an unauthenticated connection is caught by `MessageHandler.DropMessageBeforeLogin`: for `type=custom` with `cmd=27` (NOOperation) or `cmd=68` (HeartBeat) it just updates `c.SetLastActiveTime()`; everything else is dropped (`[LSP]:61496-61500`, `[LSP]:61871-61891`).
- The server never sends a generic XMPP `<stream:error>` for unknown stanzas in this dispatch layer; errors are only logged.

### Registered top-level handlers

`HandlerFactory.Init()` registers exactly 18 types (`[LSP]:61343-61420`):

| Registered type | Handler | Behavior |
| --- | --- | --- |
| `protocol.client.Stream` | `StreamHandler` | Sends stream header + features (pre/post auth); processes `tempmsg=FORGOTPASSW...` (`[LSP]:63064-63139`). |
| `protocol.stream.Auth` | `AuthHandler` | SASL PLAIN only; TLS gate; temp-client login; two-way auth code check; forwards to CS with `hostip`/`hostip4`; failures and close (`[LSP]:61181-61341`). |
| `BindIq` | `BindHandler` | Resource bind, JID assignment, adds `sid/nid/deviceid/ismob`, forwards to CS, replies with `<bind><jid>`, triggers offline request on `sync`, optional remote logout (`[LSP]:61422-61488`). |
| `PubsubIq` | `PubsubHandler` | Forwards raw `PubsubIq` to `modCommon.gCSCon.SendToCS(e)`; CS handles favourites (`[LSP]:19612-19618`, `[LSP]:55942-55945`). |
| `SessionIq` | `SessionHandler` | Replies `e.ToResult()` (`[LSP]:63756-63761`). |
| `DiscoItemsIq` | `ServiceDiscoItemsHandler` | Swaps, sets `type=result`, adds `conference` and `streamer` `<item>` elements, sends (`[LSP]:63723-63732`). |
| `DiscoInfoIq` | `ServiceDiscoInfoHandler` | Server/streamer/conference feature lists or routes IQ to a user/room occupant (`[LSP]:63595-63705`). |
| `RosterIq` | `RosterHandler` | Only `type=get`: sets `from=Jid`, `sid=session`, `ValidConnection=true`, sends to CS as `Server_Process` (`[LSP]:63582-63593`). |
| `Presence` | `PresenceAvailableHandler` | MUC entry/exit, status changes, favorites (subscribed/unsubscribed), chatroom/profile presence (`[LSP]:63465-63580`). |
| `protocol.client.Message` | `MessageHandler` | Chat/groupchat/custom/star/normal routing and logging (`[LSP]:61490-62464`). |
| `PrivateIq` | `PrivateHandler` | Removes all query children and replies `e.ToResult()` (empty `<query xmlns="jabber:iq:private"/>`) (`[LSP]:62519-62525`). |
| `PingIq` | `PingHandler` | Replies `iq.ToResult()` and `c.SetLastActiveTime()` (`[LSP]:62501-62518`). |
| `VcardIq` | `VCardHandler` | vCard get/set/result routing, CS forward, device-info cmd 100/101, photo sync, adds `HOSTIP/HOSTIP4/USERID/SESSIONID`, remote third-user vCard (`[LSP]:63763-63942`). |
| `SIIq` | `SIHandler` | Stream initiation / file transfer routing to CS, SS, plugin users, MUC rooms, and file logging (`[LSP]:62527-63063`). |
| `IQ` (plain) | `IQHandler` | muc#admin, muc#owner, register, generic user/room/groupfile/offline IQ routing, switching-server streamhost reply (`[LSP]:63177-63463`). |
| `VersionIq` | `VersionHandler` | Replies `c.Send(iq.ToResult())` only; does not add version fields (`[LSP]:63943-63948`). |
| `StartTls` | `StartTlsHandler` | Sends `<proceed>` and starts TLS (`[LSP]:52386-52404`). |
| `Proceed` | `ProceedTlsHandler` | Loads cert and wraps socket in `SslStream` (`[LSP]:52406-52457`). |

Notes on handler-specific replies:

- `VersionHandler` reply is the original IQ with from/to swapped and `type=result`; if the client sent `<query xmlns="jabber:iq:version"/>`, the same empty query element is echoed. No `<name>`, `<version>` or `<os>` children are added.
- `PingHandler` uses `iq.ToResult()`, so `from` and `to` swap and `id` is preserved.
- `PrivateHandler` strips every child of the private query and returns it; effectively an empty result.

## 3. MessageHandler

### Message types

`MessageType` enumeration values (`[PKT]:7187-7198`): `normal=-1`, `error=0`, `chat=1`, `groupchat=2`, `headline=3`, `custom=4`, `securechat=5`, `securegroupchat=6`, `star=7`. `Message.Type` getter reads attribute `type` case-insensitively; when the attribute is missing `GetAttributeEnum` returns `-1`, which equals `normal` (`[PKT]:5002-5017`, `[PKT]:7225-7242`). The setter removes `type` when value is `normal`.

`MessageHandler.ProcessElement` switches on `msg.Type` (`[LSP]:61505-61856`):

- `chat`: fills `From` from `multiUser.Jid` if absent. Handles `deleted` attr, edit/delete detection, delivery report, echo to sender's other connections, network-id update, typing-from-mobile marker, `SendMessage`, x:event delivery/read/reaction/vote handling, logging (`[LSP]:61507-61607`).
- `securechat`: similar, sends when `body` exists or `se` attr exists; handles x:event receipts, delivery report, `SendMessage` (`[LSP]:61608-61642`).
- `groupchat`: requires `To`. Handles `logmessage`, `deleted`, delete detection, x:event receipts/logging, `cmd=56`, `chatroom` flag routing, `Displayed` handling, `remoteserver` attr, `cmd=82`, local MUC vs remote server, typing/network update (`[LSP]:61643-61821`).
- `securegroupchat`: local room -> `MUC.SendMessageToOccupants`, remote -> `ASActions.SendToRemote` with `from`, `fdname`, `cid` (`[LSP]:61822-61835`).
- `star`: echo to sender's other connections (`multiUser.Send(c, msg)`), defaults `Body` to `""`, logs as `Commands.CAD.Chat` (`[LSP]:61836-61843`).
- `normal`: only if it contains `<x><invite xmlns="http://jabber.org/protocol/muc#user">` (specifically `SelectSingleElement("x")` then `Invite`) calls `MUC.SendInvitation(mUser.Jid, msg, c)`; otherwise dropped (`[LSP]:61844-61849`).
- `custom`: `ProcessData(u, c, msg)` (`[LSP]:61850-61852`).
- `error`, `headline`: no-op (`[LSP]:61853-61855`).

Model accessors on `Message` map to XML: `Body`=`<body>`, `Subject`=`<subject>`, `Html`=`<html xmlns="http://jabber.org/protocol/xhtml-im">`, `XEvent`=`<x xmlns="jabber:x:event">`, `XDelay`=`<delay xmlns="urn:xmpp:delay">`, `XReplace`=`<replace xmlns="urn:xmpp:message-correct:0">`, `Nickname`=`<nick xmlns="http://jabber.org/protocol/nick">`, `Chatstate` = one of `active/inactive/composing/paused/gone` in `http://jabber.org/protocol/chatstates` (`[PKT]:7199-7419`). `Event` children are empty tags: `composing`, `serverdelivered`, `delivered`, `displayed`, `acknowledge`, `acknowledged`, `reacted`, `voted`, `id` (with text), `offline` (`[PKT]:8196-8359`).

### Attributes read or written by MessageHandler

Direct attribute access inside `MessageHandler` (`[LSP]:61490-62464`): `admin`, `atnotification`, `buzz`, `cdest`, `chatroom`, `cid`, `cmd`, `deleted`, `delprocessed`, `dest`, `dname`, `errmsg`, `esid`, `exp`, `fdname`, `fu`, `id` (via `Packet.Id`), `logmessage`, `mobile`, `mt`, `mtable`, `notify`, `otr`, `remoteserver`, `retry`, `rsid`, `se`, `sessionid`, `stodotask`, `tsid`, `ur`, plus address fields `to`, `from`, `type` via typed properties. Constants: `WebAPIConstant.NOTIFY = "notify"`, `WebAPIConstant.OTR = "otr"` (`[LSP]:82359-82365`).

Where the notable ones act:

- `deleted` / `deleted="1"`: removed after echo (or after CS log in delete path depending on `admin` and `errmsg`). Delete/edit detection is `IsDeletedMessage`: message has `<replace>` and empty `body` and company logging enabled (`IsSaveLog`), then sets `deleted="1"` (`[LSP]:62095-62126`). `replace` copies `id` into `GetMessageId` (`[LSP]:62075-62093`, model `[PKT]:10752-10770`).
- `delprocessed`: suppresses repeat delete processing (`[LSP]:61526`, `[LSP]:61676`).
- `admin`: in delete path, bypasses CS log/set session path and echoes stripped message (`[LSP]:61529-61538`, `[LSP]:61676`); groupchat delete path skips when `admin` (`[LSP]:61676`).
- `sessionid`: set on msg in several branches to `c.SessionId` (delete, event receipts, server relayed messages) (`[LSP]:61531`, `[LSP]:61570`, `[LSP]:61588`, `[LSP]:61629`, `[LSP]:61682`).
- `retry`: skips `SendMessage` for chat, skips CS forward for chatroom groupchat (`[LSP]:61559-61562`, `[LSP]:61746-61755`).
- `buzz`: skips chat log (`[LSP]:61603`, `[LSP]:61756`).
- `notify` + `otr="1"`: skips chat log (`[LSP]:61603-61606`, `[LSP]:61756-61759`).
- `otr` on chat event receipts: stops logging read data (`[LSP]:61576-61579`).
- `mtable`: copied from incoming chat/securechat message onto the synthetic `serverdelivered` receipt (`[LSP]:62142-62145`).
- `chatroom`: groupchat messages take the room path; set on sender: sets `fu=u.User_Id`, updates `LastSeenRoomQueue`, forks `Displayed`/`Reacted`/`Voted`; forwards clones to `modCommon.gCSCon.Send` (`[LSP]:61659`, `[LSP]:61718-61761`).
- `remoteserver` on chatroom groupchat: sets `from=multiUser.Jid`, calls `ASActions.SendToPluginUser(msg.To, msg.Clone())`, breaks (`[LSP]:61748-61753`).
- `logmessage` on groupchat: removed, `cid=gCOMPANYID`, `SendToLogServer`, swaps clone and sends to sender's other connections (`[LSP]:61649-61658`).
- `fu`, `stodotask`, `atnotification`, `dest` in groupchat logging (`[LSP]:61722`, `[LSP]:61807`, `[LSP]:62328-62330`, `[LSP]:62400-62445`).
- `rsid` + missing `To` + `dname` in `SendMessage`: creates a plugin user for the missing remote user (`PluginAction.CreatePluginUserForMissingRemoteUser`, `[LSP]:62007-62010`).
- `mobile`: set when `Body == null`, connection `IsMobileClient`, and no `x:event` child (typing notifications; `[LSP]:62447-62463`). `CheckTypingFromMobileDevice` is used for chat and groupchat.
- `sessionid`, `fu`, `stodotask`, `ut`, `file`, `error` etc. are mostly pass-through or added by server. `dt`, `ack`, `rid`, `fdescription`, `indx` are not read by MessageHandler itself: `dt`/`mtable`/`ack`/`offline` are parsed in Log Server side logging helpers (`LSActions`, e.g. `[LSP]:31485-31487`, `[LSP]:31582`, `[LSP]:31897`) and `ChatRoom` form handling (`[LSP]:24205`); `rid`/`fdescription`/`indx` are file-message attributes added by `SIHandler.WriteFileLog` (`[LSP]:62912-62993`).

Delivery receipt shape: for `chat` or `securechat` with non-null `Body`, server sends to the sender (u) a message with `type="chat"`, `from=msg.To`, `to=msg.From`, `<x xmlns="jabber:x:event"><serverdelivered/><id>{messageId}</id></x>`, and `mtable` copied if present (`SendDeliveryReport`, `[LSP]:62128-62156`). `messageId` is `<replace id>` if present else `msg.Id` (`GetMessageId`, `[LSP]:62075-62093`).

`SendMessage` (`[LSP]:61999-62073`): sets `from` from `u.Jid` if missing; if `To == null` returns; computes `modCommon.ServerKey(msg.To.Bare)`; if not `gASKEY` -> `ASActions.SendToRemote(u, serverKey, msg)`; otherwise looks up `LSUserCollection.GetUser(To.Bare)`:

- same user (`u.User_Id == mUser.User_Id`): `mUser.Send(c, msg)` (all other connections of the sender);
- otherwise `mUser.Send(msg)` (all connections of the target);
- if target is `PluginUser`, or `MultiUser` with connections > 0: stop;
- else `SaveDeliveredForOfflineSender`, `ASActions.StoreOfflineMessage`, and if `MultiUser` has 0 all-connections and `UserStatus != ShowType.F`, calls `ASActions.Offline_Process(mUser, SameUser:false, 0, networkID, isMobileClient, deviceID)`.

`MUser.Send(XmppConnection curConn, Element el)` iterates all valid connections except `curConn.SessionId` (when `curConn` is non-null and not `IsTempConnection`), and passes each stanza through that connection's `MessageTuner.Tune(el)` if set (`[OM]:6154-6234`). `Send(string sessionID, Element el)` targets one connection, falling back to broadcast if not found (`[OM]:6236-6280`). `Send(Element)` broadcasts to all valid connections (`[OM]:6154-6187`).

### ProcessData and command dispatch (`mt` and `cmd`)

For `MessageType.custom`, `MessageHandler.ProcessData(u, c, m)` (`[LSP]:61893-61977`):

1. Reads `cmd` as `(Commands.CAD)int` if present.
2. Special-cases `cmd=156` (`VoiceCallRtc`) -> `GroupVideoCalls.TryHandle(u, c, m)` and returns when handled (`[LSP]:61904-61907`).
3. If attribute `mt` is present: reads `mt` as `Commands.MESSAGE_TYPE`, `dest` attr as string, then pre-dispatch:
   - `CAD.Mail (8)`: `multiUser.Send(c, m)`.
   - `CAD.SeenReminder (117)`: `multiUser.Send(c, m)`, return.
   - `CAD.PluginToken (155)`: `c.Send(BuildPluginTokenReply(multiU))` and return; reply is custom `from=to=self Jid`, `mt="5"`, `cmd="155"`, `exp=<expiry>`, body = `WallToken.Issue(loginName, userId).Encrypt()` (`[LSP]:61979-61997`).
   - `CAD.VoiceCallRtc (156)`: `pushFire = true`.
   - `CAD.VoiceChat (56)`: `pushFire = true`, `ASActions.ProcessVoiceMessage(u, c, m)`.
   - Then `ASActions.ProcessData(u, c, mt, dest, cmd, m, pushFire)` and logs unless `notify`+`otr="1"` (`[LSP]:61919-61953`).
4. If `mt` is absent: if `cmd == CAD.GChatLog (82)` sets `tsid = c.SessionId`; calls `SendMessage(u, c, m)` directly; if `cmd == CAD.VoiceChat (56)` also `ASActions.ProcessVoiceMessageDeclinedUser(u, m)` (`[LSP]:61954-61968`).

`ASActions.ProcessData` routes primarily on `mt` (`Commands.MESSAGE_TYPE`, `[LSP]:7589-7661`):

| `mt` value | Name | Action |
| --- | --- | --- |
| 1 | `All_User` | not in switch (falls through, no-op) |
| 2, 12 | `Single_User`, `Local_Single_User` | `SendtoUser(CUser, c, e)` |
| 3 | `Multiple_User` | `SendToRemote((MUser)CUser, e.To.Bare, e)` |
| 5 | `Others` | `OtherProcess(CUser, c, e, dest, cmd)` |
| 13, 26 | `Local_Multiple_User`, `Multiple_User_With_Log` | `SendtoMultiUsers(CUser, dest, cmd, e)` (splits `dest` on `;`, resolves each as user id on `gASKEY`, sends to each) |
| 17 | `OFFLINE_MESSAGE` | `Process_OfflineMessage`: sets `ur="1"`, `cid`, sends to `gLSCon` as `OFFLINE_MESSAGE` |
| 15 | `ViewLog_Request` | sets `ValidConnection=true`, `cid`, default `sid=session`; if `rsid` -> `PluginAction.SendInternalMessage(e)` else `SendToLS(e)` |
| 19 | `STATUS_HISTORY_REQUEST` | `sid=session`, send to CS |
| 25 | `Online_User` | `SendToCS(e)` |
| 4,6,7,8,9,10,11,14,16,18,20-24 | various | ignored here (handled by other components) |

`OtherProcess` handles `mt=5` by `cmd` (`[LSP]:7663-7892`). First it calls `CheckRSIDAndSendInternalMessage` for every command except the explicit early cases: if `sid` absent set `sid=c.SessionId`; if `rsid` present and `from` null set `from=mUser.Jid`, call `PluginAction.SendInternalMessage(e)` and report handled (`[LSP]:7894-7921`). Commands pre-dispatched in `ProcessData` before `OtherProcess`: `Mail (8)`, `SeenReminder (117)`, `PluginToken (155)`, `VoiceCallRtc (156)`, `VoiceChat (56)`; without `mt`, `GChatLog (82)` sets `tsid=session` and sends normally. Inbound CS messages (`LoginChatServer=2`, `LoginFailLocalUser=6`, `TestRemoteServerLoginSuccess`, `RemoteServerLoginSuccess`, `RemoteApplicationServer`) are handled in `CSConnection.Others` (`[LSP]:6667-6733`). Commands with explicit local handlers in `OtherProcess`:

| Numeric `cmd` | Enum name | Route |
| --- | --- | --- |
| 3 | LoginLinkserver | `Login_Linkserver` (remote server handshake from link server, `[LSP]:7672-7673`) |
| 27 | NOOperation | `c.SetLastActiveTime()` (`[LSP]:7669-7671`) |
| 42 | RegisterKey | `ProcessRegisterKey`: updates `c.MobileKey`, `MobileVoiceKey`, `MobileVideoCallPush`, splits `clear`, `voicekey`, `os`, `vcp`, updates `multiUser.RegisterKey` list, sends to CS, removes offline user when `pushconn` (`[LSP]:7939-7996`) |
| 44, 64, 87, 98, 104, 105, 106, 119, 150 | RequestChatRoom, LastStatus, PluginDetails, IPRange, CustomGroups, AddCustomGroups, AddCustomGroupUsers, DepartmentUsers, SortCustomGroups | set `cid`, `SendToCS` (`[LSP]:7805-7816`) |
| 52 | NoUpdateClient | set `cid`, `sid`, `to=from`, `CSConnection.RequestOfflineMessage` (`[LSP]:7678-7683`) |
| 56 | VoiceChat | `ProcessVoiceMessage` (call presence tracking with attrs `K`, `R`, `A`, `C`, `chatroom`); declined-user tracking on messages without `mt` (`[LSP]:8110-8165`) |
| 65, 74, 89 | UnreadMessageExists, ReadMessageID, ActivityLog | set `cid`, `SendToLS` (`[LSP]:7830-7835`) |
| 66 | DownloadFile | `ProcessDownloadFile` (`[LSP]:8167-8231`): sets from/tsid/sid; if save-file log or `drivefile` -> `gSSCon.Send(e)` with `esid`; else `remoteserver` -> `SendToPluginUser`; else `SendtoUser` |
| 68 | HeartBeat | `SendtoUser` for MUsers + `c.SetLastActiveTime()` (`[LSP]:7706-7712`) |
| 69 | TempGroupChats | returns comma-separated room keys (`Body`) from `MUC.GetAllGroupchatKeysForUser` plus user's pending `GroupChats` (`[LSP]:8027-8055`) |
| 70, 71 | OTRRequest, OTRUsers | echo to sender's other connections / sender (`[LSP]:7719-7725`) |
| 76 | SignoutAllDevices | sets `SingoutAllDevices = (Body == "1")` (`[LSP]:7726-7728`, `[LSP]:7998-8011`) |
| 79 | PushNotificationState | `ProcessPushConnectionState` |
| 80 | AddGroupChatUsers | `MUC.AddUsersToMUC` (unless `rsid` and not `rssinglechat` which goes to plugin internal) (`[LSP]:7696-7705`, `[LSP]:73656-73831`) |
| 81 | LeaveGroupChat | empty method (`[LSP]:8013-8025`) |
| 82 | GChatLog | groupchat-only in handler: strips `cmd`, `SendMessage`, logs as `CAD.Chat` (`[LSP]:61793-61803`); on non-groupchat custom it sets `tsid=session` and sends |
| 83 | ClientScreenshot | `ClientScreenshot.ProcessClientScreenshot(e)` |
| 86 | ChatroomNotify | `ProcessChatroomNotify` |
| 100, 101 | RequestDeviceInfo, ResponseDeviceInfo | 100 `SendtoUser`; 101 appends `||nid||ip||ip4||sessionid||tclient` to `Body` and sends (`[LSP]:8494-8514`) |
| 103 | SignoutOtherDevice | `SignoutOtherDevice` |
| 108 | ActiveVoiceChat | returns active voice calls `fromKey|voiceKey|isChatroom;...` (`[LSP]:8057-8108`) |
| 109, 110, 111, 145 | SyncNormalNotes, SyncSharedNotes, NotesHitory, StarNotes | `NotesActions.*` |
| 113 | InviteGroupChatUsers | `MUC.InviteUsersToMUC` (`[LSP]:73877-73918`) |
| 118 | SyncTask | `TaskActions.Process` |
| 120 | VideoConference | `PluginAction.ProcessThirdPartyVideoConference` |
| 122 | VoiceCodecSettings | `ResponseVoiceCodecSettings` |
| 124-132 | DriveFileAction, DriveFiles, DeleteDriveFile, DriveFileVersions, DriveFileAllowedShare, DriveFileMove, DriveFileVersionKey, DriveTrashFiles | `DriveFileActions.*` |
| 134 | Leave | `LeaveActions.Process` |
| 135, 136 | DeviceHistory, ClearDeviceAccessKey | local device methods |
| 137 | Tag | `ProcessTag` |
| 138 | UserCalendar | `UserCalendarActions.Process` |
| 139 | WhoLeave | if `tz` attr non-empty: `from=Jid`, `LeaveActions.CheckAndSendLeavesToAll(UserID(e.To), c, tz)` |
| 140 | SitDwon | `SitDwon` (typo is in enum and method) |
| 142 | PinMessage | `SendToCS(e)` + `SendPinMessageNotify` |
| 143 | ClientSettings | `ClientSettingsActions.Process` |
| 144 | Report | `ReportActions.Process` |
| 146 | TerminalClient | `ProcessTerminalClient` |
| 148 | SyncWorkflow | `WorkflowActions.Process` |
| 151 | SingleChatPinMessage | `SendToCS(e)` |
| 41, 53, 90, 102, 115, 123, 133, 147, 152, 153 | UpdateClient, UpdateClientVersion, DownloadLogs, DownloadUserProfile, DownloadRoomProfile, DownloadCalendarFile, DownloadNotesAsFile, DownloadEventsAsFile, DownloadUsersAsFile, DownloadUserLeavesAsFile | set `cid`, `SendToSS(e)` (`[LSP]:7817-7829`) |
| 18, 19, 21 | FileTransferCancel, LocalFileTransferDone, OfflineFilecancel | return immediately (`[LSP]:7796-7799`) |

Anything else in `OtherProcess` falls through after the optional RSID redirect and the second switch. Enum values not listed here are handled outside `OtherProcess` (CS/LS/SS/plugins) or not at all in this server path.

### CS / LS / SS routing model

`modCommon` holds the static endpoints (`[LSP]:53613-53746`):

- `modCommon.gCSCon` (`CSConnection`): channel to the Chat/Contact Server. `ASListener.ConnectToContactServer()` creates `DirectCSConnection` when `ContactServer` config is empty, otherwise `CSConnection` (`[LSP]:9710-9732`). `CSBaseConnection.Connect` reads `ContactServer`/`ContactServer2`, defaults host `modCommon.gLOCALIPADDRESS` and port `14133` (`LSConfigure.ListenContactServerPort`), connects a raw XMPP client socket and sends handshake byte 30 `"<application-port>^<ASKEY>^<registration-token>"` (`[LSP]:6063-6146`, `[LSP]:6238-6255`). `DirectCSConnection` calls `CSActions.ProcessAnonymousData` in-process (`[LSP]:1586-1667`).
- `modCommon.gSSCon` (`SSConnection`): channel to the Switching Server (file/bytestream relay). Uses `SwitchingServer`/`SwitchingServer2`, defaults `gLOCALIPADDRESS` and `LSConfigure.ListenSwitchingServerPort` (default 14135), SOCKS5 connect (`[LSP]:13674-13731`); handshake byte 30 `"<ASKEY>^<registration-token>"` (`[LSP]:13191-13204`). `DirectSSConnection` exists at `[LSP]:1738-1805`.
- `modCommon.gLSCon` (`LSConnection`): channel to the Log Server (persistent message/chat logs, offline messages, activity log). Uses `LogServer`/`LogServer2`, defaults `gLOCALIPADDRESS` port `14132`, SOCKS5 connect (`[LSP]:5625-5684`); handshake byte 30 `"<ASKEY>^<registration-token>"` (`[LSP]:5729-5743`). `DirectLSConnection` exists at `[LSP]:1669-1736`.
- `modCommon.gLS` (`LSDb`): direct database accessor used by LSP code itself for users, drive files, chat rooms, notes, settings, devices; selected in `main.CheckDbConnection` by `DatabaseType` (`D`=SQLite `ls.cfg`, `C`=SqlCE, `M`=MySQL; `[LSP]:64821-64856` plus callers).
- `modCommon.gASKEY` is the server/company key used in every local JID (`<userid>@<ASKEY>`); `gCOMPANYID`, `gLOCALIPADDRESS` likewise loaded at startup (`[LSP]:53622-53664`).

Link framing `modCommon.XmppPack` (`[LSP]:53987-54065`): `XmppPack(mt, e)` sets attribute `mt=<int MESSAGE_TYPE>` and optional `dest` on the element; with a command it also sets `cmd=<int CAD>`; the string overload creates a `MessageType.custom` message carrying `mt`, optional `dest`, `cmd`, optional `arg1/arg2/arg3`, and `Body=content`.

Typical paths for a logged-in client stanza:

1. **Chat message** (`type=chat`): if target bare JID server key == `gASKEY`, looked up directly in `LSUserCollection` (in-memory online users) and delivered to target `MultiUser` connection(s) (`SendMessage` -> `mUser.Send`). If the target has no connections, `StoreOfflineMessage` and offline processing run; persistent chat history is sent to `gLSCon` through `LogData`/`ChatLog` (`modCommon.ChatLog` sets `cid` and sends to `gLSCon`, `[LSP]:53826-53838`); non-local server keys go through `ASActions.SendToRemote` to a `RemoteAS` connection (`[LSP]:8812-8833`).
2. **Chat logging** (`LogData`, `[LSP]:62273-62398`): `Chat`, `Offlinemail`, `OfflineMsg` mark `ur=1` if recipient has no connections and call `modCommon.ChatLog(companyId, msg)` -> `gLSCon.Send(msg)`. `SecureChat` forwards to LS only when recipient has connections. `ChatRoom` adds `cid`, computes offline at-notification recipients into `dest`, sends to LS. `GroupChat` adds `dest` = `MUC.GetAllOccupantsWithOnlineStatus(roomKey, senderId)` and calls `ChatLog`. `Mail` computes `cdest` from `dest`.
3. **Groupchat local room**: `groupchat` with no `chatroom` attr and room local (`modCommon.GroupServerKey(msg.To.User) == gASKEY`) -> `MUC.SendMessageToOccupants(mUser.Jid, msg, c)` (in-memory list of `MUCUser` per room; broadcasts to each occupant's `XUser.Send`; remote occupants get batched with `rsdest`; see section 6), then `LogData(... Commands.CAD.GroupChat)` -> LS. With `chatroom` attr (persistent ChatRoom subsystem) -> clones forwarded to CS; room server != `gASKEY` -> `ASActions.SendToRemote`.
4. **Non-message commands**: custom message with `mt=5` goes to `ASActions.OtherProcess`, which forwards or executes locally as tabulated above. Local modules that touch persistence call `modCommon.gLS` directly; SS-bound work (downloads, file requests) goes to `gSSCon`; logging/offline history goes to `gLSCon`.
5. **Inbound from servers**: `CSConnection.ProcessData` (`[LSP]:6384-6514`) receives stanzas from CS and dispatches: `Presence` -> `SendtoSingleUser` or `SendtoMultiUsers` when `dest` attr; IQs (incl. `RosterIq`, `VcardIq`, `PubsubIq`, `BindIq`) -> `SendtoSingleUser`/`SendtoMultiUsers`, with special cases: `thirduser` attr -> `PluginAction.SendInternalMessage`; contains `SI` -> `SendToSS`; `dest` attr -> `SendtoMultiUsers`; vCard with `iname2` gets `useronline` attr; `SIIq` -> `SendToSS`. Messages: `groupchat` -> `SendtoMultiUsers(dest)`; `chat/custom/securechat` -> flag/cmd dispatch (`ProcessData(flag, dest, cmd, m)` where flag 2 -> single user, 3 -> multi user, 26 -> multi with log, 25 -> `SendtoMultiUsers(m.To, dest)`, 24 -> single `Others`, 5 -> `Others(dest, cmd, data, m)`); `normal` -> single user or LS offline event. No target connection -> dropped or goes back to LS/offline path depending on branch.
6. **Roster/status from CS**: CS-side `RosterUsers` builds roster result and cmd 46 presence directly into the `ApplicationServer` connection (`[LSP]:58087-58418`, `[LSP]:58762-58853`). In Direct mode `DirectCSConnection.Send(Element)` calls `CSActions.ProcessData(ASCollection.GetApplicationServer(gASKEY), el)` in-process (`[LSP]:1641-1653`).

## 4. IQHandler

`IQHandler.ProcessElement(MUser u, XmppConnection c, IQ iq)` (`[LSP]:63177-63405`) has no outer try/catch; exceptions propagate to `ProcessStreamElement` and are logged. Branches below; the whole method is one if/else chain.

### Query-bearing IQs

1. **`iq.Query.GetType() == typeof(Admin)`** (`<query xmlns="http://jabber.org/protocol/muc#admin">`, `[PKT]:10557-10592`, type mapping `[PKT]:3587-3588`):
   - `text = modCommon.GroupServerKey(iq.To.ToString())`.
   - If `gASKEY.Equals(text)` -> `MUC.RemoveOccupant(u.Jid, iq, c)` and return.
   - Else `iq.From = u.Jid; RemoteASCollection.GetApplicationServer(text).Send(iq)` (remote server room).
2. **`iq.HasTo && iq.Query.Namespace == "http://jabber.org/protocol/muc#owner"`** (`[LSP]:63194-63210`):
   - `iq.From = u.Jid`; `iq.SetAttribute("cid", u.C_Id)`; if no `sid`, `sid=c.SessionId`.
   - If `rsid` present -> `PluginAction.SendInternalMessage(iq)`; else `modCommon.gCSCon.Send(iq)`.
   - The owner config form and save logic live on the CS side, not in this handler (see section 6).
3. **`iq.Query.Namespace == "jabber:iq:register"`** (`[LSP]:63211-63217`):
   - `iq.From = u.Jid`; sets `cid`, `sid=c.SessionId`; sends to CS (`gCSCon.Send(iq)`). CS handles password change/register in `CSActions.ChangeUserPassword` (`[LSP]:55981-55984`).
4. **`iq.HasTo && (type == set || result || error)`** (`[LSP]:63218-63324`): generic routing for IQs with a target:
   - `flag = iq.HasAttribute("chatroom")`.
   - If `iq.HasAttribute("offline")`: `from=u.Jid`, send to SS (`gSSCon.SendToSS(iq)`) and return.
   - If `chatroom`: `resource = iq.To.Resource`; `from = CreateJID(iq.To.Bare, u.Key)`; if query contains `StreamHostUsed` -> `to = CreateJID(resource)`, `groupfile="1"`, `SendToSS`; else if query type is `ByteStream` or contains `StreamHost` -> `SendToCS(iq)`; return.
   - If `iq.To.Server` contains `"groupfile."`: `from = CreateJID(iq.To.Bare, u.Key)`; `StreamHostUsed` -> `to=CreateJID(resource)`, `groupfile="1"`, `SendToSS`; else `ByteStream`/`StreamHost` -> `GroupFileHelper.SendMessageToOccupants(iq)`; return.
   - If `iq.To.Server` contains `"conference."`:
     - local room (`gASKEY.Equals(GroupServerKey(bare))`): resolves `MUC.GetUserFromMUC(iq.To, u.Key)` and `MUC.GetUserFromMUC(iq.To)` (the target occupant found by matching resource to `UserPresence.To.Resource`). If query has `StreamHostUsed`: `from = requesterOccupant.UserPresence.To`, `to = targetOccupant.UserJid`, `groupfile="1"`, `SendToSS` (`[LSP]:63271-63277`). Else if query is `ByteStream` or contains `StreamHost`: `MUC.SendStreamHostsToOccupants(u.Jid, iq)` (`[LSP]:63278-63281`). Else rewrites `from`/`to` occupant JIDs and falls through (`[LSP]:63284-63286`).
     - remote room: `from = u.Jid`, `resource = bare`.
   - Else: `resource = iq.To.Bare.ToString()`; `from = u.Jid`.
   - `xUser = ASAactions.GetXUser(resource, checkConnectionCnt: true)`. If null or `offline` attr -> `gSSCon.SendToSS(iq)` and return.
   - If query has a `StreamHost` and `CompanyLogCollection.IsSaveFile(u.C_Id)` -> `iq.Query.RemoveAllChildNodes()` (strips streamhost info when file logging is on; `[LSP]:63305-63308`).
   - Same user (`xUser.Key == u.Key`): `iq.SetAttribute("sid", c.SessionId)`, `u.Send(c, iq)` (all of the sender's other connections, excluding the current one). Other user: `xUser.Send(iq)` (all target connections).
5. **`else if (!iq.HasTo || iq.To.IsServer)`** (`[LSP]:63325-63328`): `ProcessSwitchingServerElement(u, c, iq, u.Jid)`. This catches server-addressed queries such as `to="streamer.<ip>"` with `type=get` (disco#info or bytestreams query). Note `XElement.HasTo` is implemented as `To != null && !Equals(From, Jid.Empty)` (`[PKT]:6350-6359`), so a present `to` normally makes it true.

`ProcessSwitchingServerElement` (`[LSP]:63407-63463`):

- Calls `iq.Swap()` first so the original `to` becomes `from`.
- If `iq.From.Server == ServiceDiscoItems.Streamer` (i.e. original request was addressed to `streamer.<gLOCALIPADDRESS>`): sets `type=result`, `to=u.Jid`, appends to the query:
  - `StreamHost { host = LSConfigure.SwitchingServer, jid = new Jid(ServiceDiscoItems.Streamer), port = int(LSConfigure.SwitchingServerPort) }` (plain relay; default port 14135).
  - If `c.IsFullSSLConnection`: another `StreamHost` with `port = LSConfigure.ListenSwitchingFullSSLServerPort` (default 14118) and attribute `ssl2="1"`.
  - If `c.IsSSLConnection`: another `StreamHost` with `port = LSConfigure.ListenSwitchingSSLServerPort` (default 14122) and attribute `ssl="1"`.
  - Sends result to connection `c.Send(iq)`.
- Else: `iq.To = u.Jid`, `type=error`, appends `<error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>`, sends.
- Client-side streamhost parsing: after `disco#items` returns the `streamer.*` JID, client sends `disco#info` to the streamer, checks for feature `http://jabber.org/protocol/bytestreams`, then sends `get` with `<query xmlns="http://jabber.org/protocol/bytestreams"/>`; it selects the first streamhost with `ssl2`, else `ssl`, else plain, and reads `host`/`port` (`[CLI]:417-534`).

### IQs without a query

`else if (iq.HasTo && (type == set || result || error))` (`[LSP]:63330-63400`):

- `offline` attr: set `cid=u.C_Id`, `from=u.Jid`, `SendToSS(iq)`.
- `chatroom`: `resource = iq.To.Resource`; `from = CreateJID(iq.To.Bare, u.Key)`; if contains `<error type="cancel">` -> `ASActions.SendToCS(iq)`; if resource non-empty `to=CreateJID(resource)`; `ASActions.SendToSS(iq)`.
- `groupfile.` server: similar; cancel error -> `GroupFileHelper.SendMessageToOccupants(iq)`; `SendToSS`.
- `conference.` server: local room -> resolves requester occupant and target occupant; `from = requester.UserPresence.To`; `to = target.UserJid`; if `<error type="cancel">` -> `MUC.SendCancelFileToOccupants(u.Jid, iq)`; `SendToSS` and return. Remote room -> `from=u.Jid`, `resource=bare`.
- Else `resource = iq.To.Bare.ToString()`, `from=u.Jid`.
- Finally `ASActions.GetXUser(resource)?.Send(iq)`: delivers error/result stanzas to the local user's connections; unknown users are ignored (null-conditional).

`else if (iq.FirstChild != null && iq.FirstChild.TagName.ToLower() == "ping")` -> `c.SetLastActiveTime()` (`[LSP]:63401-63404`). With the typed model, `<iq><ping xmlns="urn:xmpp:ping"/></iq>` is caught earlier as `PingIq` by `CorrectType`, so this branch is a fallback for untyped/low-level ping elements.

There is an `else if (iq.To.Server == ServiceDiscoItems.Streamer && iq.Query.HasTag(typeof(Activate)))` check at `[LSP]:63319-63323` inside the `HasTo` branch but under the `iq.To != null` `if`; it is unreachable when `HasTo` is true in normal traffic, and dereferences `iq.To` when `To` would be null. An `<activate>` set IQ addressed to the streamer JID actually falls into branch 4 (target lookup on `streamer.<ip>` fails, server key resolves empty, then `SendToSS`).

### Non-IQHandler reply shapes (summary)

- **Bind**: `<iq type="result" id=... from=... to=... sid=... nid=... deviceid=... ismob=...><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>user@askey/resource</jid></bind></iq>` (attributes on the result are whatever was on the incoming bind IQ plus added ones; `[LSP]:61445-61468`).
- **Session**: `<iq type="result" ...><session xmlns="urn:ietf:params:xml:ns:xmpp-session"/></iq>`.
- **Ping**: `<iq type="result" ...>[original ping child]</iq>`.
- **Version**: `<iq type="result" ...>[original query child]</iq>` with no version data added.
- **Private**: `<iq type="result" ...><query xmlns="jabber:iq:private"/></iq>` (children removed).
- **Disco items** (`[LSP]:63723-63732`, `[LSP]:63744-63754`): `<iq type="result"><query xmlns="http://jabber.org/protocol/disco#items"><item jid="conrerence.<gLOCALIPADDRESS>" name="Chatroom Service"/><item jid="streamer.<gLOCALIPADDRESS>" name="File Transfer Relay"/></query></iq>`. The literal `conrerence.` misspelling is in the code (`[LSP]:63746`).
- **Disco info** (`[LSP]:63595-63705`):
  - For `To.Bare` without `@` and equal (case-insensitive) to `ServiceDiscoItems.Conference` (the typo JID): adds `<identity type="text" category="conference"/>` and features `vcard-temp`, `http://jabber.org/protocol/muc`, `http://jabber.org/protocol/disco#items`, `http://jabber.org/protocol/disco#info`; replies result.
  - For `ServiceDiscoItems.Streamer`: adds identity `type="bytestreams" category="proxy" name="File Transfer Relay"` and feature `var="http://jabber.org/protocol/bytestreams"`; replies result (`[LSP]:63707-63722`).
  - Any other server JID without `@`: identity `type="im" category="server"`, features `urn:xmpp:time`, `jabber:iq:roster`, `jabber:iq:version`, `jabber:iq:last`, `urn:ietf:params:xml:ns:xmpp-session`, `urn:ietf:params:xml:ns:xmpp-bind`, `urn:ietf:params:xml:ns:xmpp-sasl#c2s`, `urn:ietf:params:xml:ns:xmpp-sasl`, `urn:ietf:params:xml:ns:xmpp-stanzas`, `urn:ietf:params:xml:ns:xmpp-streams`, `msgoffline`, `vcard-temp`, `http://jabber.org/protocol/disco#items`, `http://jabber.org/protocol/disco#info`, `jabber:client`; replies result.
  - JIDs with `@`: if `To.Server` contains `"conference."`: local room resolves requester/target occupants and rewrites From/To occupant JIDs; remote room uses `from=u.Jid`, target `uKey=To.Bare`; then `ASActions.GetXUser(uKey, true).Send(iq)`. Otherwise (`user@...`) `from = ((MultiUser)u).Jid` and `ASActions.GetXUser(To.Bare).Send(iq)` (delivered to target's connections; no offline/error handling in this handler).
- **vCard** (`[LSP]:63763-63819`): always `From = u.Jid`. `get`: sets `sid`, forwards to CS (`SendToCS`), and unless `clientinfo="0"` calls `RequestUserInfo` which sends a custom message `Type=custom To=iq.To From=iq.From mt=5 cmd=100 esid=c.SessionId` to the target (or to self plus a cloned `cmd=101` with `sid` and empty body to `ASActions.ProcessData(... CAD.ResponseDeviceInfo)` when target is self) (`[LSP]:63821-63854`). `set`: forwards to CS; if `Vcard.Photo != null` also `u.Send(c, iq)` to the user's other connections (`[LSP]:63780-63786`). `result`: if `thirduser` attr -> `ProcessThirdUserVCard` (creates remote user entry in `ThirdUserServerCollection`, runs `ToDoTask.DoTask`), else appends children `<HOSTIP>`, `<HOSTIP4>`, `<USERID>`, `<SESSIONID>` to the vCard and forwards to CS (`[LSP]:63787-63809`, `[LSP]:63856-63942`). `vcard-temp` element model: `[PKT]:9765-10078`.
- **Roster**: see section 5.
- **Pubsub**: forwarded to CS; CS answers `SendClientFavouriteUsers` (`[LSP]:55942-55945`).
- **Register**: forwarded to CS; CS `ChangeUserPassword` (`[LSP]:55981-55984`).

## 5. Presence and roster handling

### PresenceAvailableHandler

`Presence` model: `<presence>` with `from`, `to`, `type` (`available` default when attribute absent, else `subscribe/subscribed/unsubscribe/unsubscribed/unavailable/invisible/error/probe`), `<show>` (`away/chat/dnd/xa/lunch/meet/mobile/F`, default `NONE`), `<status>`, `<priority>` (int, default 0), `<nick>`, `<delay>`, `<x xmlns="vcard-temp:x:update"><photo>` (`[PKT]:7420-7632`, `[PKT]:8133-8159`). `Priority` is parsed but never read in `PresenceAvailableHandler`; the presence element is forwarded intact.

`PresenceAvailableHandler.ProcessElement(XUser u, XmppConnection c, Presence e)` casts `u` to `MultiUser` (null check; if u is not a MultiUser the cast can throw and is swallowed by the method's try/catch) (`[LSP]:63465-63538`):

1. **MUC namespace**: if the presence has child `<x>` whose `Namespace == "http://jabber.org/protocol/muc"` (`[LSP]:63476-63494`):
   - If presence has attribute `chatroom`: `from = multiUser.Jid`, `sid = c.SessionId`, `modCommon.gCSCon.Send(e)`; return. This is the persistent ChatRoom subsystem (`ChatRoom.CheckChatRoom`, `[LSP]:55888-55891`).
   - `text = modCommon.GroupServerKey(e.To.User)`. If `gASKEY.Equals(text)` -> `MUC.EnterRoom(multiUser, c, e)`; else `from = multiUser.Jid`, `ASActions.SendToRemote(u, text, e)` (federated room).
2. **Presence with `type` attribute**: `PresenceProccessTypes(cUser, e)` (`[LSP]:63496-63500`, `[LSP]:63540-63580`):
   - `subscribed` and `unsubscribed`: forwarded to CS (`AddUserFavorite` / `RemoveUserFavorite` in `CSActions`, `[LSP]:55917-55922`, `[LSP]:56120-56125`). This is the favorites mechanism, separate from RFC roster subscription.
   - `unavailable`:
     - with `chatroom` attr: `from = cUser.Jid`; if `rsid` attr -> `ASActions.SendToPluginUser(pre.To, pre)` else `gCSCon.Send(pre)` (ChatRoom exit).
     - else if `pre.To.Server` contains `"conference."`: local (`gASKEY.Equals(GroupServerKey(To.User))`) -> `MUC.SendExitMessageToOccupants(cUser.Jid, pre, 0L)`; remote -> `from=cUser.Jid`, `SendToRemote`.
     - else if `profile` attr: forwarded to CS.
     - otherwise ignored (no broadcast to CS).
   - `unsubscribe`: no-op. `subscribe`, `probe`, `invisible`, `error` are not in the switch and are silently ignored here.
3. **Available presence (no `type` attr)** (`[LSP]:63501-63530`):
   - `from = multiUser.Jid`.
   - If `profile` attr present: `gCSCon.Send(e)` and return (profile update notification path).
   - Sets `multiUser.UserStatus = e.Show`.
   - Adds attributes if `c != null`: `nid=c.NetworkID`, `deviceid=c.DeviceID`, `ismob=CBit(c.IsMobileClient)`, `tclient=CBit(c.IsTerminalClient)`.
   - `ShowType.mobile`: sets `c.MessageTuner = new MobileTuneMessage()`, removes the `<show>` child (`e.RemoveTag("show")`).
   - `ShowType.NONE` and `c != null && c.ValidConnection`: `multiUser.SetNetworkID(c.NetworkID, c.SessionId, isSendToCS: true, isSendToCSAlways: false, c.DeviceID, c.IsMobileClient, c.IsTerminalClient)` (`[LSP]:53017-53048`; emits custom message `cmd=99`, `nid`, `nsid`, `tclient`, empty body when network id or terminal flag changes).
   - Sends to CS (`gCSCon.Send(e)`), then `multiUser.Send(c, e)` (all other connections of the same user, excluding current), then `multiUser.RaiseStatusChange(e)` (pushes to CS-side status/favorites handling).

Initial presence therefore carries the user's `show`/`status`, plus server-added device attributes; CS answers with a status/broadcast flow. Presence is not persisted by the presence handler itself.

### cmd 46 batch presence format (built on the CS side)

CS-side `CSActions` builds batch presence messages in `SendPresence` (`[LSP]:58762-58853`) and in the roster-refresh path (`FavoriteUsers`/`RosterUsers`, `[LSP]:58230-58418`). Shape:

```xml
<message type="custom" to="<userKey>" from="...">
  <body>jid1^show1^status1^photo1[^nid1^tclient1]|jid2^...|</body>
</message>
```

Attributes on the custom message: `mt="5"`, `cmd="46"`, `sid="<session>"`; optional `minify="1"` (partial refresh), optional `syncpersonalmessage="1"`, optional `usersasfile` for roster message; `Body` is built by appending each user as `<JID>^<show>^<personal-message>^<photoKey>[^<nid>^<tclient>]` followed by `|`, and the trailing `|` is retained in the body (`[LSP]:58325-58353`, `[LSP]:58370-58389`, `[LSP]:58802-58841`).

- JID uses `CreateJID(userKeyOrId, "om")` (e.g. `123@askey/om`; `[LSP]:58294-58298`, `[LSP]:58802-58806`).
- `show` comes from `modCommon.gOnlineUser.GetOnlineUserStatus(onlineU, user)` (empty if none); status is `PresenceReplaceData(personalMessage)` which escapes `^` to `>K>` and `|` to `>P>` (`[LSP]:58378`, `[LSP]:58813; escape helper at [LSP]:6987/7018-7030 via CSConnection.PresenceReverseReplaceData`). `photo` is `user.UserPhoto.PhotoKey` when present.
- `nid` and `tclient` fields are appended only when `modCommon.gIsEnabledIPRange` is true (`[LSP]:58344-58349`, `[LSP]:58383-58388`).
- Reverse parsing in `CSConnection.ProcessUserPresence` (`[LSP]:6940-7016`): splits the `data` string of a CS `UserPresence` (cmd 46) message on `|`, each entry on `^`: `[0]=userKey -> CreateJID`, `[1]=show` (if `"mobile"` or `"F"` -> `presence.Type=unavailable, Show=mobile`; else available with parsed show or `NONE`), `[2]=status` (reversed `>K>`/`>P>`), `[3]=photo` -> `<x xmlns="vcard-temp:x:update"><photo>`, `[4]=nid`, `[5]=tclient` when IP range enabled; `sid` from the message attribute; `minify` presence (attr `minify`) forwarded verbatim (`[LSP]:6945-6956`). Also `PresenceProccessTypes` and handler-level `presence.Type` absent path above cover live presence updates.

### Roster resolution and result shape

`RosterHandler` accepts only `type=get` (`[LSP]:63582-63593`): sets `From = ((MultiUser)u).Jid`, `sid = c.SessionId`, `c.ValidConnection = true`, and calls `modCommon.gCSCon.SendToCS(Commands.MESSAGE_TYPE.Server_Process, e)` (24). `set`/other types are not forwarded by this handler.

CS-side `CSActions.RosterUsers` (`[LSP]:58087-58418`) builds the result IQ:

- Request attributes read: `sid`, `userupdateddate`, `groupupdateddate`, `refreshdate`, `manualrefresh` (values 2/3 special), `usersasfile`, `minify`, `syncpersonalmessage`, `downloadofflinefile`, `nofiledownload`, `userscount`.
- `arg.IQ.Query = new Roster()` (`<query xmlns="jabber:iq:roster">`).
- Result attributes set on the IQ: `fullrefresh = CBit(flag5)`, optional `usersasfile="1"` (or immediate result with `usersasfile="2"` in extended max-users mode), `userupdateddate = <standard date>`, `groupupdateddate`, `refreshdate`, optional `manualrefresh=<n>`; then `arg.User.Send(arg.IQ.ToResult())` unless `manualrefresh==2` or `usersasfile` early return (`[LSP]:58354-58369`, `[LSP]:58219-58225`).
- Each returned roster entry is a `protocol.iq.RosterItem` (`<item>` in `jabber:iq:roster`; model `[PKT]:9639-9728`, base `Item` with `jid`/`name` at `[PKT]:6101-6137`):
  - `jid` = `CreateJID(user.UserKey or user.UserID, "om")`
  - `name` = `user.DisplayName`
  - `subscription="both"` (hardcoded `SubscriptionType.both`)
  - optional `pk="<UserPhoto.PhotoKey>"`
  - optional `hd="1"` when `user.IsHidden`
  - child `<group><user.GroupName></group>` (always added, even if empty)
  - optional `pmsg="<PersonalMessage>"` when the user is offline (per `gOnlineUser.IsOfflineUser` and no valid push key) and entry was refreshed
- Right after the roster result, unless `manualrefresh==2` (and for normal roster get), CS sends the cmd 46 batch presence message described above through `SendChatroomRequest`/favorites (`[LSP]:58370-58408`).
- The client's `DiscoItems`/roster handling: client `BindResult` then `SessionIq`, then sends IQ get with `<query xmlns="http://jabber.org/protocol/disco#items"/>` to `ServerJId` (`[CLI]:392-415`); roster itself is requested through `XMPPClient` roster IQ with `syncpersonalmessage="1"` on the roster refresh path (`C:\GithubRepos\REA-output\decompiled-om\OM.Client\OM.Client\XMPPClient.cs:701`).

`Presence`/roster ordering: the server does not require roster get before presence; `RosterHandler` only sets `ValidConnection=true` when it sees the roster get, while bind `sync` also sets `ValidConnection=true` and triggers offline history retrieval.

## 6. MUC and ChatRoom

Two room subsystems share the `conference.` domain:

- **MUC in-memory group chat**: `MUC` (`[LSP]:72741-75454`), `MUCCollection` (`[LSP]:63950-64342`), `MUCGroupChat` (`[LSP]:64343-64701`), `MUCUser` (`[LSP]:64702-64759`). State lives in `MUCCollection._groupChat` keyed by room bare JID (`pre.To.BareJid.ToString()`), with `UserList`, `MessageList`, `MessageCount`, `IsSecureChat`, `OwnerUserID`, `Subject`, `Title`, `PluginID` (`IsFixedRoom` when PluginID non-empty), `Icon`, `IsRSSingleChat`, `RemoteServerID`.
- **ChatRoom persistent chat rooms**: `ChatRoom` (`[LSP]:23867-...`), backed by `modCommon.gLS` (`GetChatRoomByRoomKey`, `AddChatRoom`, `AddChatRoomUser`, ...). Presence enters it via presence with `chatroom` attr and `<x xmlns="muc">` (routed to CS by `PresenceAvailableHandler`, `[LSP]:63478-63483`), or IQ/groupchat messages carrying `chatroom` attr. Its muc#owner form logic is described below.

### Room JID conventions

- `MUC.CONFERENCE = "conference."` (`[LSP]:72783`); room JID server is `conference.<gLOCALIPADDRESS>` (client test fixture `a_133839@conference.59.90.88.195/Kavitha` in `AutoSendMessage.cs:119`).
- Local part is `<ASKEY>_<roomKey>` for local rooms; `modCommon.GroupServerKey(data)` returns the text before the first `_` and is compared with `modCommon.gASKEY` (`[LSP]:54211-54218`, e.g. `[LSP]:72855-72856`, `[LSP]:63185-63186`). `ChatRoomKey(data)` returns the text after the first `_` (`[LSP]:54220-54229`); `ServiceDiscoItems.Conference` mis-spells the advertised service as `conrerence.<ip>` (`[LSP]:63746`).
- Occupant JID is `room@conference.<ip>/<displayName>`: `MUCUser.UserJid` is the full user JID (`user@askey/resource`) with `UserKey = UserJid.Bare`, `DisplayName = pre.To.Resource` (`[LSP]:64742-64758`). The room-facing "from" for an occupant is stored in `MUCUser.UserPresence.To` (room/nick). `GetUserKeyFromMUC`/`GetUserFromMUC` resolve an occupant from a room JID by matching `UserPresence.To.Resource` (`[LSP]:74594-74669`). `IsThirdUser` (`TH` prefix user key) and `IsPluginUser` (`T` prefix localpart) are tracked flags; `UserJid` strips `"TH"` for third users (`[LSP]:54257-54279`, `[LSP]:64726-64740`).

### Join / create presence

Inbound `<presence to="room@conference.<ip>/<nick>"><x xmlns="http://jabber.org/protocol/muc"/></presence>` hits `PresenceAvailableHandler` rule 1 -> `MUC.EnterRoom(multiUser, c, pre)` (`[LSP]:72802-72845`):

- Removes `rssinglechat` attr (sets flag); if `remoteserver` attr: looks up `ThirdUserServerCollection.GetThirdUserByName(mUser.RemoteServerID, pre.To.Resource)`; if missing queues `ToDoTask.Add(pre.To, pre, c, pre.To, needVcardInfo:true)` and returns (the vCard result path later retries); otherwise sets optional `uname` attr and maps `pre.To` resource to `thirdUser.LocalDisplayName`; if `MUCCollection.CheckUserExists(...)` returns already present.
- Else if `mUser.RemoteServerID > 0` and `pre.To.Resource != mUser.Display_Name`: rewrites resource to `mUser.Display_Name`.
- Calls `EnterRoom(uJid=mUser.Jid, c, pre, pluginID:"", title:"", subject:"", icon:null, isRSSingleChat, rsDest:pre.GetAttribute("rsdest"))` (`[LSP]:72836`, `[LSP]:72847-72921`).
- `EnterRoom` key = `pre.To.BareJid`; `flag = !CheckGroupChatExists(key)` means room newly created in memory. Looks up `mUser = LSUserCollection.GetUser(uJid.Bare)` for `cId`, `RemoteServerID`; `owner="1"` attr on presence marks owner; `uname` attr becomes `MUCUser.UserName`.
- `MUCCollection.Add(cId, pre, uJid, ..., amOwner, isRSSingleChat, remoteServerID, parentUID, userName)` creates `MUCGroupChat` if absent and adds a `MUCUser` with `UserKey=ukey.Bare`, `UserPresence=pre` (`[LSP]:63968-64024`, `[LSP]:64416-64447`). Duplicate bare user is not re-added unless it's a `remoteserver`/third-user key formed as `TH<ukey.Bare>`.
- Sends existing occupants to new occupant (`SendExistingOccupantsToNewOccupant`), new occupant to existing occupants + self echo (`SendNewOccupantToExsitingOccupant`) (`[LSP]:72894-72895`, `[LSP]:73008-73311`).
- If room was just created (`flag`): `InviteOtherDeviceUser` sends a message from the room JID to the joiner with `<x xmlns="http://jabber.org/protocol/muc#user"><invite to="<joiner>"/></x>` so other devices of the same user open it (`[LSP]:72938-72968`); if presence has `recent` attr, `SendAddGroupChatRequest(uJid, pre.To, c)` sends custom `cmd="80"` from room to user and calls `AddUserToMUC` (`[LSP]:73598-73654`).
- History replay: `SendHistoryMessageToNewOccupant` exists (`[LSP]:74173-74236`): sends `<Title>`/`subject` message via `SendTitleMessage` (`type=groupchat`, `id=SubjectMessageID`, `from=room`, `to=user`, child `<Title>` with title text, `<subject>`, attr `pluginid`), iterates `groupChat.MessageList`, and ends with custom `cmd="78"` (`EndGCHistoryMessage`) message from room bare JID. Note the bug in the `c == null` branch at `[LSP]:74194-74198` (`if (c == null) { message.SetAttribute("sid", c.SessionId); ... }` would NRE); whether `EnterRoom` actually invokes this method is not visible in the chunks read here. I did not find a call inside `EnterRoom`; mark as uncertain whether history replay is triggered elsewhere.

Presence broadcasts:

- **Existing occupants to new occupant** (`[LSP]:73008-73117`): clones each occupant's stored `UserPresence`, sets `From = occupant.UserPresence.To` (room/nick), `To = new uJid` (user JID), forces the `<x>` namespace to `http://jabber.org/protocol/muc#user`, adds `<item affiliation="owner|member" role="participant"/>` (`AdminItem` defaults tag `item`), optional `sid` attr, optional `newuser="1"` attribute when the joiner is new and the occupant is owner. If the join presence has `minify` attr, instead sends ONE custom message `Type=custom From=room bare To=user mt="5" cmd="112"` with optional `owner`, `rssinglechat="1"`, `rsid`, `sid`, and `Body` = occupant nicknames joined by `";"` (`[LSP]:73038-73069`). cmd 112 is `CAD.GroupChatUsers`.
- **New occupant to existing occupants** (`[LSP]:73119-73311`): clones join presence, sets `From = pre.To` (room/nick), attribute `ukey = joiner bare JID`, `<x>` namespace to `muc#user`, adds `<item affiliation="owner|member" role="participant"/>`. Sends to each existing occupant at `occupant.UserJid` (`To`). Then echoes to the joiner with `To = joiner bare/room?` (`uJid = uJid.BareJid`), adds `<status code="110"/>`, optional `sid`, `To = uJid`. Remote-server occupants are grouped; their `rsdest` lists are built from display names separated by `";"`; third-user entries are accumulated with `";"` as well. For non-local/remote rooms `SendNewOccupantToExsitingOccupant` similarly forwards with `rsdest`. `AdminItem` model: attributes `affiliation` (`none/owner/admin/member/outcast`), `role` (`none/moderator/participant/visitor`), `nick` (getter `Nickname` reads attribute `nick`), optional `<reason>`, optional `<actor jid>` (`[PKT]:10221-10612`).

### Exit and kick

- Client sends `<presence type="unavailable">` to room JID without `chatroom` attr: `PresenceProccessTypes` local room branch calls `MUC.SendExitMessageToOccupants(cUser.Jid, pre, 0L)` (`[LSP]:63548-63576`, `[LSP]:73935-74171`). It resolves the leaving occupant by `UserKey` (or by resource/display name for third-user/remote), builds a presence clone with `From = leaving occupant's UserPresence.To`, `<x xmlns="http://jabber.org/protocol/muc#user"><item affiliation="member" role="none" jid="<leaver JID>"/></x>`, sends it to every other occupant (`To = occupant.UserJid`), then sends a copy to the leaver with `<status code="110"/>`, `To = leaver`, removes user from `MUCCollection` (`RemoveUser` also drops empty rooms or owner-only rooms with `MessageCount == 0`, `[LSP]:64099-64102`), removes associated third/plugin users. If the room does not exist (`groupChat == null`), forwards an unavailable presence with `localserveronly="1"` and `cid` to CS (`[LSP]:74152-74161`). Remote `chatroom` unavailable presence goes to plugin user or CS instead (`[LSP]:63549-63559`).
- Moderation/kick via `muc#admin` query (`IQHandler` branch 1 -> `MUC.RemoveOccupant`, `[LSP]:74401-74486`): reads target nick from the query item (`AdminItem.Nickname`, i.e. `nick` attribute; note lobby item model uses `nick`, and `[LSP]:74417-74419` looks up the occupant by matching `UserPresence.To.Resource` to `adminItem2.Nickname`). Builds unavailable presence `From = target.UserPresence.To`, `To = new Jid(target.UserKey)`, `<x xmlns="muc#user"><item jid="<target>" affiliation="none" role="none"><actor jid="<requester>"/></item><status code="307"/></x>`, sends it to the removed user, then to every remaining occupant with `To = remaining.UserJid`, sends `<iq type="result" id=... from=room bare to=requester>` to requester, removes occupant from the room. If the room is not loaded in memory: queues `ToDoTask.Add("MSG_" + roomBare, iq.Clone())`, sends custom `cmd="80"` add-room request, returns (`[LSP]:74407-74413`). When the removed user is offline, `SaveToActivityLog` updates the CS-side group list with custom `cmd="255"` (`RemoveUserGroupChat`, `[LSP]:74488-74514`).
- `MUC.AddUsersToMUC` handles `cmd=80` from client: `Body` = comma-separated `"displayname||userkey"` entries, optional `owner` attr (user id to mark owner), optional `missingUsers` (semicolon-separated display names), `rssinglechat`, `rsid`, `isnewgc` (adds `minify` on synthetic joins). It synthesizes join presences (`<x xmlns="http://jabber.org/protocol/muc"/>`) and calls `EnterRoom` for each, queues pending messages under `"MSG_" + bare`, and sends invitations for remote users via custom `cmd="113"` -> `InviteUsersToMUC` (`[LSP]:73656-73831`, `[LSP]:73877-73918`).
- Invitations: `MessageType.normal` carrying `<x><invite .../></x>` goes to `MUC.SendInvitation(uJid, msg, c)` (`[LSP]:74303-74372`). It rewrites `msg.From = room JID`, `msg.To = invite.To`, moves inviter into `invite.From`, strips `invite`'s `to` attribute; if the room is `IsRSSingleChat` sets `rssinglechat="1"` and `rsid`; delivers to invitee's connected client or offline-invites via `OfflineUserAutoInvite` + adds group chat to user's list. `InviteUsersToMUC` builds one `<message to=roomBare><x xmlns="muc#user"><invite to=invitee from=room/nick/></x></message>` per target (from a `cmd=113` Body of semicolon-separated `"displayname||userkey"`), sets `dname` and optional `chatheader`.

### Room message broadcast

Local `groupchat` messages (`MessageHandler` lines `[LSP]:61718-61820`) reach `MUC.SendMessageToOccupants(uJid, msg, c)` (`[LSP]:73313-73567`):

- Key = `msg.To.BareJid`. If room not in `MUCCollection`, for non-null Body calls `SendAddGroupChatRequest(uJid, msg.To, msg, c)` (auto-joins missing sender; for event/ack messages with recognizeable Event flags also tries add request) (`[LSP]:73544-73557`).
- Sets `groupChat.IsSecureChat` true for `MessageType.securegroupchat`, false otherwise (`[LSP]:73328-73338`).
- Finds sender `MUCUser` by `UserKey == uJid.Bare`; if absent and sender is a real `MultiUser` with non-null Body, triggers `SendAddGroupChatRequest` and returns (`[LSP]:73345-73361`).
- Chatstate-only messages are not echoed to sender (`[LSP]:73362-73365`).
- Message clone: if `msg.To` has no resource, `message.From = sender.UserPresence.To` (room/nick); if `msg.To` has a resource, `message.From = message.To` (allows explicit room/nick from) (`[LSP]:73366-73377`).
- `rssinglechat` rooms set `rssinglechat="1"` and `rsid` on the clone (`[LSP]:73378-73385`).
- Iterates `groupChat.UserList` ordered by `RemoteServerID` (local first). For each occupant:
  - If `IsThirdUser`: appended to `rsdest` name list and skipped.
  - Else `ASActions.GetXUser(occupant.UserKey)`; if null and local `ServerKey == gASKEY`, creates an offline `MultiUser` entry in `LSUserCollection` (`[LSP]:73442-73446`).
  - If occupant has `RemoteServerID > 0`: names are batched per remote server; when the server id changes, the collected clone gets `rsdest="<name1>;<name2>;"` (no trailing trim? `Remove(len-1,1)` trims the last `;` after `AppendFormat("{0};")`; `[LSP]:73451-73472`) and is sent to the plugin/remote relay user (`mUser2`/`mUser3`) instead of directly to the occupant. `msg.HasAttribute("rsdest")` also filters recipients by name list (`[LSP]:73411-73425`).
  - Otherwise `message.To = occupant.UserJid; xUser.Send(message)` (`[LSP]:73487-73493`); missing `XUser` leads to `MUCCollection.RemoveUser` (`[LSP]:73495`).
- For local non-secure groupchat messages with non-empty `Body` (or a `<replace>` delete-marker with empty body), adds a clone to `groupChat.MessageList` (`AddMessage` increments `MessageCount` and resets `LastMessageTime`; `MessageTimerElapsed` clears room state and marks expired when the room timer fires; `[LSP]:73532-73542`, `[LSP]:64641-64696`) and the handler logs `Commands.CAD.GroupChat` via LS with `dest = MUC.GetAllOccupantsWithOnlineStatus(roomBare, senderUserID)` (`[LSP]:61804-61811`, `[LSP]:62333-62342`).
- `MUC.GetAllOccupantsWithOnlineStatus(gcKey, currentUserID)` returns `"{userId}-{1|0};..."` excluding `currentUserID`; value 1 for remote users and locally connected `MultiUser` with connections > 0 (`[LSP]:74546-74592`).
- `SetTitle` updates `groupChat.Subject` and sends `SendTitleMessage` to every occupant: `Type=groupchat`, `Id=SubjectMessageID`, `From=room`, `To=occupant.UserJid`, `<Title>` child with title, `<subject>` child with subject, attr `pluginid`; if Icon present attaches `Photo` (`[LSP]:72970-73006`, `[LSP]:74238-74301`).
- Secure groupchat uses `MessageType.securegroupchat` -> same broadcast path (`[LSP]:73328-73334`), no logging (`MessageHandler` case `securegroupchat` has no LogData call).

### Room config form (`muc#owner`)

`IQHandler` forwards `muc#owner` IQs to CS (`gCSCon.Send`), or `PluginAction.SendInternalMessage` if `rsid`, adding `cid` and default `sid` (`[LSP]:63194-63210`). CS dispatch in `CSActions.ProcessData` (`[LSP]:55989-56003`): `type=get` -> `ChatRoom.SendRequestChatRoomForm(user, iq)`, `type=set` (without a `destroy` child) -> `ChatRoom.SaveCharRoomForm(user, iq)`.

- Request handling `SendRequestChatRoomForm` (`[LSP]:~24000-24047`) calls `MakeChatRoomForm(roomBare, userId, isRemoteServer)` (`[LSP]:24049-24193`). The reply is built with:
  - `IQ.Type = IqType.set` (the code sets `set`, not `result`!)
  - attributes: `dt = UTCFormatDate(UpdatedDate)`, `leaveroom = CBit(LeaveRoom)`, `adminonlychat = CBit(AdminOnlyChat)`, `pkey = PhotoKey`, `pinmsg = PinMessage`, optional `notify = CBit(isNotify)` (the requester's value if they are listed), optional `remoteserver="1"`.
  - `From = request.To` (room), `To = request.From`, `id` copied, `sid` copied.
  - Query `<query xmlns="http://jabber.org/protocol/muc#owner">` containing `<x xmlns="jabber:x:data" type="submit">` with `FORM_TYPE` field value `"http://jabber.org/protocol/muc#roomconfig"` and fields:
    - `muc#roomconfig_roomname` -> room name
    - `muc#roomconfig_roomowners` -> each owner value is `UserKey` (or `UserKey||UserDisplayName||UserLoginName` for remote server) where role `"O"`
    - `muc#roomconfig_roomadmins` -> values where role `"A"`
    - `muc#roomconfig_roommembers` -> values where role `"M"`
    - (`MakeChatRoomForm` sets `isNotify` from whichever role list contains the requester.)
- Save `SaveCharRoomForm` (`[LSP]:24195-24350`): reads outer IQ `cid` (`companyID`), `dt` (falls back to Now if year 1/1900), `sid`, `notify`, `adminonlychat`, `leaveroom`, `pkey`; parses `<x><field>` children for `muc#roomconfig_roomname`, `muc#roomconfig_roomowners`, `muc#roomconfig_roomadmins`, `muc#roomconfig_roommembers` (each `<value>` converted with `modCommon.UserID(value)`); updates `modCommon.gLS.AddChatRoom`, `UpdateChatRoomPhotoKey`, removes users not in list, `AddChatRoomUser` with roles `O`/`A`/`M`, `UpdateChatRoomPhotoKey`/profile delete when `pkey` empty. Replies with `<iq type="result" id=... from=room to=requester sid=...>` and broadcasts updated form via `SendChatRoomFormToAll` (`[LSP]:24332-24340`). `destroy` on set is ignored here; deletion uses other commands (`DeleteChatRoom` cmd 96 etc.).
- Note this form is implemented by the legacy `ChatRoom` class (persistent rooms), not by the in-memory `MUC` class. The MUC presence handler never responds with a muc#owner config form itself.

## 7. SI and file-transfer handling

### SIHandler (`SIIq`)

Registered for any IQ containing `<si xmlns="http://jabber.org/protocol/si">`; `SI` carries `id`, `mime-type`, `profile`, optional `<feature xmlns="http://jabber.org/protocol/feature-neg">` and `<file xmlns="http://jabber.org/protocol/si/profile/file-transfer">` (file attrs `name`, `size`, `hash`, `date`, child `<desc>`, optional `<range>`; `[PKT]:11132-11225`, `[PKT]:11303-11401`). `SIHandler.ProcessElement` (`[LSP]:62527-63063`):

Attributes read from the outer IQ (`SIIq`): `downloadfile`, `retryfile`, `synclog`, `uploadprofile`, `calendar`, `drivefile`, `uploadroomprofile`, `otr`, `screenshot`, `serverfirst`, `thirduser`, `silent`, `remoteserver`, `rsid`, `hash`, `orghash`, `chatroom`, `offline`, `sid`, `tsid`, `esid`, `nodevice`, `fdescription`, `rid`, `indx`, `dest`, `enckey` (removed), `alreadyexists`; also typed `Type`, `To`, `From`. Server-set attributes: `fdname = mUser.Display_Name`, `cid = u.C_Id`; adds `offline=true` when `synclog || screenshot || uploadprofile || uploadroomprofile || calendar || drivefile` (also `serverfirst`/`remoteserver2` for remote-server file logging case) (`[LSP]:62541-62581`).

Flow:

- **Remote logging server augmentation**: if sender `RemoteServerID > 0`, company `IsSaveFile`, not `silent`, no `remoteserver` attr, and SI has a `File`: sets `serverfirst=1`, `remoteserver2=1` (`[LSP]:62563-62567`).
- **Drive duplicates**: `drivefile` without `alreadyexists`/`rsid`: sets `From = jid`; `DriveFileActions.CheckFileAlreadyExists` may send error and return (`[LSP]:62568-62575`).
- **Size limit**: if `modCommon.gFileSizeLimit > 0` and SI file `Size` exceeds it (`Actions.IsExceedFileSizeLimit`), sends IQ error `from=e.To`, `to=u.Jid`, `id=si.Id`, `type=error`, `<error code=NotAllowed type=cancel><forbidden/>...` with message `"Denied: Size > {limit}mb"`, attrs `filekey=hash` and optional `orghash`; if `hash` present and target is a normal user, also sends `SendDeliveredEvent(..., isFile:true, isError:true)` (`[LSP]:62582-62589`, `[LSP]:62800-62832`).
- **Chatroom attribute (`chatroom`)**: removes `enckey`; on `Type=set`: if `remoteserver` attr validates `CheckRemoteServerChatRoomConnectionExists` (error `RemoteServerNotFound`, code NotFound, type cancel, message `"Remote Server not connected"`, attrs `filekey`, optional `orghash`) then `SendToSS` with `From=jid`; otherwise `From = CreateJID(e.To.Bare, u.Key)` and `ASActions.SendToCS(e)`. On `Type=result`: `From = CreateJID(e.To.Bare, u.Key)`; if `e.To.Resource != null` `To = CreateJID(e.To.Resource)`; `SendToSS`. Marks `isChatRoom=true`, skips generic routing (`[LSP]:62590-62622`, `[LSP]:62834-62866`).
- **`groupfile.` server**: removes `enckey`, `From = CreateJID(e.To.Bare, u.Key)`, if result strips To to resource-only JID, `SendToSS`; skip generic routing (`[LSP]:62625-62637`).
- **`conference.` server**: if `uploadroomprofile` or `drivefile` attr -> `From=jid`, `gSSCon.SendToSS(e)` directly; else local room (`gASKEY == GroupServerKey(bare)`): on `set`, if room missing or task pending -> sets `From=jid`, `sid=session`, `ToDoTask.Add(bare, e)`, `ToDoIntervalTask` retries `DoTask` every 10s, sends add-groupchat request (`cmd=80`) and returns; else `From = requesterOccupant.UserPresence.To`, `MUC.SendFileRequestToSS(jid, e)` (attaches `dest` list of occupants with online/offline flags and sends to SS), `toUsers = MUC.GetAllOccupantsWithOnlineStatus(...)`. On `result`: if `offline` attr -> `From=mUser.Jid`, `gSSCon.SendToSS(e)`; else `From = requesterOcc.UserPresence.To`, `To = targetOcc.UserJid`, `SendToSS`. Remote room: `From=jid`, `uKey=bare`, `flag=true`. Marks `flag17` to skip generic routing (`[LSP]:62638-62694`).
- **Normal target** (`else`): `uKey = e.To.Bare`, `From = jid` (`[LSP]:62695-62699`).
- **Generic delivery** (`!flag17`, `[LSP]:62701-62781`):
  - If `!flag16` and `hash` attr present: `ASActions.SendDeliveredEvent(u, hash, e.To, e.From, isFile:true)` (synthetic chat `serverdelivered` receipt with `ut`, `file="1"`; `[LSP]:62704-62707`, `[LSP]:8706-8738`).
  - `xUser = ASActions.GetXUser(uKey, checkConnectionCnt:true)` (requires local target with connections >0; remote server resolves to RemoteAS connection).
  - If target online and no `offline` attr: removes `fdname`; if target is self:
    - if multi-connection count > 1 or company `IsSaveFile`: if SI has `File`: reads `sid` attr, replaces `sid=session`, and either `tsid=oldsid` + `SendToSS` when (saveFile || serverfirst) && !otr, or `((MUser)xUser).Send(oldSid, e)` (other device by session); if no sid, sets `esid=session`; when (saveFile || serverfirst) && !otr: if `GetConnectionCount()==1` sets `offline="1"` and `nodevice="1"`, then `SendToSS`; else `((MUser)xUser).Send(c, e)` (other connections). If no `File` child and `sid` attr present: `((MUser)xUser).Send(sid, e)`. If not multi-connection and not saveFile: `RejectFile` sends IQ error `from=u.Jid`, `id=si.Id`, type=error, condition `NotAcceptable` code `NotFound` type `modify`, attr `filekey=hash` (`[LSP]:63038-63062`).
    - if target is another user: if (`serverfirst` attr or `Type == set`) && `!otr` -> `ASActions.SendToSS(e)`; else `xUser.Send(e)` (`[LSP]:62762-62769`).
  - If target offline/unknown: if `sid` attr present -> `tsid = sid`, `sid = session`; sets `offline=true`; `modCommon.gSSCon.SendToSS(e)` (file stored offline by SS) (`[LSP]:62771-62780`).
- **Retry**: `retryfile` attr -> `SendFileToSameDevice` sends SI back to the sender's own connection if SI has a `File` (`[LSP]:62782-62785`, `[LSP]:62868-62884`).
- **Logging**: unless `flag || retryfile || downloadfile || otr || synclog || screenshot || uploadprofile || uploadroomprofile || calendar || drivefile || silent`, calls `WriteFileLog(...)` (`[LSP]:62786-62789`, `[LSP]:62886-63036`). `WriteFileLog` builds text `"[File: {name} - {ceil(size/1024)}KB]"`: for group files (`isGroupFile`) creates a `MessageType.groupchat` message with `Id = hash` (or `orghash`), `To = CreateJID(e.From.Bare, displayName)`, `From = multiUser.Jid`, `Body=text`, attrs `fi="1"`, optional `chatroom="1"`/`dest`/`cid`/`fdescription`/`rsid`/`rid`, sends to `gLSCon` (LS), and optionally copies into `MUC.AddMessage`; otherwise sends to offline target `tUser.Send(e)` when target is a `MultiUser` with 0 connections, and calls `modCommon.ThreadChatLog(new LogMessage { ... IsFile = true, MessageID = hash/orghash, IsOffline, FileDescription, RemoteServerID = rsid, ReplyMessageID = rid })`. Message ID uses `orghash` if present else `hash`.

`WriteFileLog` truncation: duplicate group-file entries with `indx > 1` are skipped (`[LSP]:62921-62934`).

### Bytestream IQs and streamhosts

Plain IQs with `<query xmlns="http://jabber.org/protocol/bytestreams">` containing `streamhost`, `streamhost-used`, or `activate` (`[PKT]:10772-11039`) route through `IQHandler`:

- `get` to `streamer.<gLOCALIPADDRESS>` -> local `StreamHost` list via `ProcessSwitchingServerElement` (section 4). Each `<streamhost jid="streamer.<ip>" host="<LSConfigure.SwitchingServer>" port="<port>" [ssl="1"|ssl2="1"]/>`; SSL/full-SSL entries are added depending on `c.IsSSLConnection` / `c.IsFullSSLConnection` (`[LSP]:63414-63440`). File relay ports are the Switching Server listener ports (`SwitchingServerPort` default 14135, `ListenSwitchingSSLServerPort` 14122, `ListenSwitchingFullSSLServerPort` 14118; `[LSP]:65590-65594`).
- `set/result/error` with target: offline attr -> SS; chatroom attr:
  - `streamhost-used` -> `from` requester room occupant, `to` becomes raw resource JID with `groupfile="1"`, `SendToSS`;
  - `ByteStream` or `streamhost` -> `SendToCS(iq)`.
- `groupfile.` server: `streamhost-used` -> `groupfile="1"` + `SendToSS`; `ByteStream`/`streamhost` -> `GroupFileHelper.SendMessageToOccupants(iq)` (`[LSP]:692-?` not read in detail; method `[LSP]:14794`).
- `conference.` server: local room `streamhost-used` -> occupant-to-occupant with `groupfile="1"` -> `SendToSS`; `ByteStream`/`streamhost` -> `MUC.SendStreamHostsToOccupants(u.Jid, iq)` (sets `From = requester.UserPresence.To`, sends clone of IQ to every other occupant's `UserJid`; `[LSP]:75374-75414`). Remote room rewritten to bare room key.
- Other target: local online target receives IQ (`xUser.Send`), offline -> `gSSCon.SendToSS`; if target device is the same user `Send(c, ...)`/sid handling and `sid` set. `CompanyLogCollection.IsSaveFile` strips query children of any `streamhost`-bearing query before delivery (`[LSP]:63305-63308`).
- `activate` set IQ to `streamer.*` actually falls to the "other target" branch (remote key empty, no `XUser`, offline -> `SendToSS`); the special local result branch at `[LSP]:63319-63323` is dead under normal `HasTo` checks as noted.
- Query-less error stanzas with `<error type="cancel">` addressed to `conference.` local rooms call `MUC.SendCancelFileToOccupants(u.Jid, iq)` which forwards the IQ to all other occupants with `To = occupant.UserJid` (`[LSP]:63384-63388`, `[LSP]:75416-75453`).
- For inside-room SI file offers, still on the SI path: `MUC.SendFileRequestToSS(uJid, IQ e)` builds a `dest` attribute on the IQ sent to SS: per occupant `"{userKey}|O;"` if locally online or non-MultiUser, `"{userKey}|F;"` if plugin/offline, third users accumulated as `"{displayName}^^"`, grouped remote occupants as `"{userKey}|O|{names^^...};"` / `"|F;"`, then `SendToSS(e)` (`[LSP]:75159-75300`). Legacy `ChatRoom` has parallel `SendFileRequestToSS`/`SendStreamHostsToOccupants` methods (`[LSP]:24782`, `[LSP]:24856`) used by `CSActions` for `chatroom`-tagged IQs (`[LSP]:55977-55988`).

### Identity strings and service advertisement

- `ServiceDiscoItems.Init()` (`[LSP]:63744-63754`):
  - `Conference = $"conrerence.{modCommon.gLOCALIPADDRESS}"` (literal misspelling `conrerence.`), element `<item jid="conrerence.<ip>" name="Chatroom Service"/>`.
  - `Streamer = $"streamer.{modCommon.gLOCALIPADDRESS}"`, element `<item jid="streamer.<ip>" name="File Transfer Relay"/>`.
- `ServiceDiscoInfoElements.Init()` (`[LSP]:63707-63722`):
  - `<identity type="bytestreams" category="proxy" name="File Transfer Relay"/>`
  - `<feature var="http://jabber.org/protocol/bytestreams"/>`
- `conference.<ip>` identity (when queried via disco#info): `<identity type="text" category="conference"/>` with features `vcard-temp`, `http://jabber.org/protocol/muc`, `disco#items`, `disco#info` (`[LSP]:63603-63621`).
- Client discovery order: `disco#items` to `ServerJId` -> finds item whose Jid starts with `"streamer."` -> `disco#info` to it -> checks feature `http://jabber.org/protocol/bytestreams` -> `get` bytestreams query to streamer JID -> takes `host`/`port` from `streamhost` (prefer `ssl2`, then `ssl`) (`[CLI]:417-534`).

## 8. Uncertain and not-found items

- **Byte-level XML serialization and attribute ordering** of all replies is inferred from `Element`/`BaseStream.ToString()`; no capture was available. In particular the exact placement of `xmlns` defaults and the unclosed stream header were not observed live.
- **StartTLS on 14121 when `gSSL=False`**: `StartSSLListen()` checks `modCommon.gSSL` (`[LSP]:10028`), so with `SSL=False` the 14121 listener is not started by `ASListener` (only 14120 if `NonSSL=True`, and 14119 is also gated by `gSSL`). The task description treats 14121 as the default client port; in code its existence depends on the `SSL` config default `True` (`[LSP]:65360`).
- **Roster result and cmd 46 are built by CSActions**, not by `RosterHandler` or `PresenceAvailableHandler` on the LSP/AS side. In a split deployment they arrive over the `gCSCon` connection and are forwarded by `CSConnection.ProcessData`; exact timing relative to bind and `sync` was not observed. In Direct mode `DirectCSConnection` invokes `CSActions` in-process (`[LSP]:1641-1653`).
- **History replay on room join**: `SendHistoryMessageToNewOccupant` exists and emits `cmd="78"` at the end (`[LSP]:74173-74236`), but I did not find a call to it in `EnterRoom` or `PresenceAvailableHandler` in the regions read; whether it is invoked from an unread path or dead is unresolved. Also `[LSP]:74194-74198` has an obvious null-dereference bug in its `c == null` path.
- **`MUC` room creation/title history**: `SendTitleMessage` exists, but the exact trigger that populates `MUCGroupChat.Title`/`Subject` outside the plugin entry points (`EnterRoom` overload with pluginID/title/subject at `[LSP]:42365`) was not traced.
- **`muc#owner` form described is the legacy `ChatRoom` DB form** (`[LSP]:23867+`, `[LSP]:24049-24350`), reached through IQHandler forwarding to CS. I found no config-form builder for the in-memory `MUC` class.
- **Duplicate/overlapping IQ routing paths**: `IQHandler` and `CSActions.ProcessData` both contain `muc#owner`, `jabber:iq:register`, SI/bytestream branches; which side observes a stanza depends on `gCSCon`/Direct vs separate deployment. The doc records both sides.
- **`iq.HasTo` quirk**: `XElement.HasTo` compares `From` against `Jid.Empty`, not `To` (`[PKT]:6350-6359`). With normal stanzas where `to` is present and `from` is absent/null it still evaluates true; exact behavior when `from=""` or `from` equals `Jid.Empty` was not exercised.
- **`Activate` handling** to the streamer JID: special-cased branch at `[LSP]:63319-63323` is effectively unreachable under the surrounding `if (iq.To != null)`/`HasTo` chain, and normal `HasTo` routing sends it toward SS; the actual SS-side activation handling was not in scope (`[LSP]:13149+`, `[LSP]:722xx`).
- **Exact `MUser.Send(c, ...)` semantics for temp connections** depend on `IsTempConnection` (`[OM]:6197-6234`); where `IsTempConnection` is set was not traced.
- **Third-party log/remote-server attributes** (`rsid`, `rssinglechat`, `rsdest`, `remoteserver2`, `serverfirst`, etc.) have deeper handling in `PluginAction`/`RemoteAS`/`ToDoTask` which was not read beyond the call sites named above.
- **`dt`, `ack`, `mtable`, `rid`** are listed in the task prompt as MessageHandler attributes but are not read by `MessageHandler` except `mtable` on delivery receipts; they appear in LS-side log parsing (`[LSP]:31485-33004`) and ChatRoom form code (`[LSP]:24205`, `[LSP]:24068`). Marked accordingly rather than cl