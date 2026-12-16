# 04 — Server flows

What the server must do for each client-visible flow, read from the decompiled official server and client plus
our Go client. Anything not provable from those sources is marked **unknown**. Related notes: `OM-PROTOCOL.md`,
`OM-FEATURES.md`, `OM-STORAGE.md`, `OM-HISTORY.md`, `OM-CONSTANTS.md`.

## 0. Evidence key, roles, conventions

| Alias | File |
| --- | --- |
| `S` | `C:\GithubRepos\REA-output\server-decompiled\OM.OMLinkServerPro\OM.OMLinkServerPro.decompiled.cs` |
| `D` | `C:\GithubRepos\REA-output\server-decompiled\OM.OMLSDB\OM.OMLSDB.decompiled.cs` |
| `A` | `C:\GithubRepos\REA-output\decompiled-om-complete\OutputMessenger\OutputMessenger\Actions.cs` |
| `CR` | `C:\GithubRepos\REA-output\decompiled-om-complete\OutputMessenger\OutputMessenger\ChatRoom.cs` |
| `FM` | `C:\GithubRepos\REA-output\decompiled-om-complete\OutputMessenger\OutputMessenger\frmMain.cs` |
| `SASL` | `C:\GithubRepos\REA-output\decompiled-om-complete\OM.Client\OM.Client\SaslHandler.cs` |
| `XC` | `C:\GithubRepos\REA-output\decompiled-om-complete\OM.Client\OM.Client\XMPPClient.cs` |
| `SC` | `C:\GithubRepos\REA-output\decompiled-om-complete\OutputMessenger\OutputMessenger\SyncClientSettings.cs` |
| `RPH`/`DPH` | `C:\GithubRepos\REA-output\decompiled-om-complete\OutputMessenger\OutputMessenger\RoomProfileHelper.cs` / `DownloadProfileHelper.cs` |
| `G` | `C:\GithubRepos\om-reciever\outpost-phoenix\xmpp.go` |

The official product is one process that starts four logical roles (`MainListener.Start` `S:65234-65315`): the
client-facing XMPP front ("AS": `ASListener` `S:9640-9692`, `ASActions` `S:7459`), the chat core ("CS":
`CSListener` on ContactPort `S:55652-55665`, `CSActions` `S:55713`), the log/offline store ("LS": `LSActions`
`S:30918`), and the file relay ("SS": `SSListener` `S:72231-72311`, `SSActions` `S:68501`). Direct in-process
connections are used when the matching `*Server` config key is empty (`S:9714-9724`). outpost-server can
collapse all four into one process; the role notes below show where each rule lives.

Ports (`LSConfigure` defaults, `S:65583-65614`): ApplicationPort 14121 (client XMPP, plain + STARTTLS, `isFullSSL=false`, `S:10032`), SSLApplicationPort 14119 (direct TLS, `isFullSSL=true`, `S:10094`), plain-AS listen 14120 (`S:9950`), ContactPort 14133 (CS), LogPort 14132 (LS), SwitchingNonSSLPort 14135, SwitchingPort 14122 (TLS), SSLSwitchingPort 14118, WebAPIPort 14125. Official `OM.Client` starts with `Constants.IS_FULL_SSL = true` and probes direct TLS on port 14121 with a 2-second timeout before falling back to plaintext + STARTTLS (`OM.Client.decompiled.cs:2417-2430,4461`). To avoid port collisions with Output Messenger Server (`14118-14135`), `outpost-server` defaults to `127.0.0.1:15121` (plain + STARTTLS).

Server persistence (`D`, EF/SQLite `LSDb`, plus CSV/XML stores):

| Store | Contents | Evidence |
| --- | --- | --- |
| `om_user_master`, `om_user_photo`, `om_user_status`, `om_company_user`, `om_group_*` | users, photos, status history, per-user client-settings JSON | `D:3755-3850`, `D:3661-3690`, `D:3601-3616` |
| `om_chat_room`, `om_chat_room_user` | persistent rooms and membership (`role` O/A/M, `is_notify`, `leave_room`, `admin_only_chat`, `pin_message`, `photo_key`) | `D:3496-3542` |
| `om_offline_message` | offline/undelivered stanzas as XML text (`from_id`, `to_id`, `message`, `is_update_client`) | `D:3559-3574`, `D:14004-14157`, written `S:32704-32755` |
| CSV log files | chat history, read log, activity log, starred log via `CsvLog` + `IStoreLog` (`MonthlyStoreLog`/`DailyStoreLog`) | `S:30010-30460`, `S:30918` |
| XML files | legacy offline message files under `gOFFLINEPATH/<userid>` | `S:60055-60196`, `S:7040-7075` |

Wire conventions: most custom traffic is `<message type='custom' mt='5' cmd='N' ...><body>...</body></message>`
(`mt='15'` for history, `mt='2'` for single/group routing). Other `mt` values map to `Commands.MESSAGE_TYPE`:
15=ViewLog_Request, 17=OFFLINE_MESSAGE, 2=Single_User, 3=Multiple_User, 13/26=multi-user with log, 25=multi
dest. Presence text escaping: `^`→`>K>`, `|`→`>P>` (`S:58978-58985`; reverse `S:7018-7038`). Message ids are
opaque; the server generates none for chat, it echoes the client's `<message id>`.

## 1. Login

### 1.1 Stream open and features

- Client opens `<stream:stream to='<host>' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'
  version='1.0'>` (`G:515-521`, `XC:464`).
- Pre-auth reply (`StreamHandler` `S:63064-63121`): `<stream:stream id='<sid>' from='<echo of to>' version='1.0'
  xml:lang='en'>` with `<stream:features>` containing `<mechanisms
  xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>` (no DIGEST-MD5), `<register
  xmlns='http://jabber.org/features/iq-register'/>`, and `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`
  when TLS is available. If `gRequireTLSBeforeLogin` and TLS not started, auth is refused with a custom SASL
  failure (`S:61194-61202`).
- Post-auth features: `<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>` and `<session
  xmlns='urn:ietf:params:xml:ns:xmpp-session'/>` (`S:63116-63120`). Official client sends bind, then session,
  then disco#items (`SASL:145-155`, `358-415`). Our Go client waits for features and sends bind, session,
  roster, presence (`G:596-662`).

### 1.2 SASL PLAIN

Client sends `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'
[notwowayauth='1'][deviceid][deviceinfo][keepmesignedin='1'][tclient='1'][sso='1'][os='win^<ver>'][twowayauthcode='1']>base64</auth>`
(`SASL:104-137`, `218-264`). Payload is `\0<username>\0<password>`; leading NUL is empty authzid
(`SASL:228-262`). Go sends only `mechanism='PLAIN' notwowayauth='1'` (`G:563-568`).

Server path:
1. `AuthHandler` (`S:61185-61305`) base64-decodes the element (`Element.TextBase64`,
   `OM.Packet.protocol\Element.cs:48-61`) and splits on NUL: `[0]` authzid, `[1]` login, `[2]` password/access
   key or SSO blob, `[3]` optional login type `RS/RSU/RST/RSC/CV` (remote-server federation) else temp-client
   login (`S:61206-61232`). Adds `hostip`, `hostip4`, optional `tclient`, forwards the whole `<auth>` to CS as
   `SendToCS(Others, sessionId, e)` (`S:61277-61284`).
2. CS `Login_Process` (`S:56582-57031`): `sync` attr on auth prefixes returned user key with `T` (`S:56592`,
   `56923-56926`, `6773-6776`); `os='win^<clientver>'` is checked against latest version (`S:56771-56794`);
   `ValidateLogin(login, password, ..., deviceID)` (`S:56808`); two-way-auth branches (`S:56983-57018`);
   IP-range network id (`S:56796-56811`); login throttling (`S:56802-56814`); failure replies
   `LoginFailLocalUser` codes `A` (bad creds), `IP`, `T`, `S`, license limit, or `CE||Required Two Way
   Authentication` plus args email, code, `uid||deviceid||deviceinfo||keepmesignedin` (`S:56951-57018`).
3. Success: CS sends `LoginChatServer` with a 65-field (`0..64`) `^`-joined settings blob (`S:56858-56921`). The official client requires at least 50 fields (`FM:10116-10122` indexes up to `49` unconditionally and throws `IndexOutOfRangeException` on length 49). Field map (0-based; matches `FM:9970-10122` and `D:19951-20107`): 0 companyID, 1 userID, 2 userKey (`<uid>@a`), 3 loginName, 4 displayName, 5 groupName, 6 gender, 7 email, 8 mobilePhone, 9 personalMessage, 10 empty, 11 companyName, 12 role (A admin, M manager), 13 blockFile, 14 push keys + flattened client-settings field 0, 15-24 flattened client settings (15 idle minutes, 16 change-password, 17 change-email/phone, 18 remote desktop, 19 voice, 20 video, 21 confidential, 22 display-mobile-online, 23 change-profile-picture, 24 disable-signout), 25 UTC now, 26 server assembly version (`3.0.16.0`), 27 save-file-on-server, 28 buzz, 29 previous-groupchat-message, 30 serverless-communication, 31 save-log-on-server, 32 acknowledgement, 33 disallow-paste, 34 create-room, 35 edit/delete, 36 IP-range enabled, 37 networkID, 38 hide-profile, 39 display-all-tab, 40 chat-background, 41 SSL-VoIP, 42 record-voice, 43 disable-exit, 44 SSL-WebAPI, 45 WebAPI port, 46 manager-for-all, 47 log/file-storage-local, 48 deviceID, 49 accessKey, 50 Title (stored as `notes` on server, read as `Title` on client), 51 donot-file-auto-download, 52 edit/delete minutes, 53 disable-personal-message, 54 custom department names, 55 create-groupchat, 56 UTC offset, 57 workflow, 58 AI assistants, 59 group-video max, 60 live captions, 61 group-voice max, 62 archive log days, 63 archive file days, 64 photoKey.
4. Front `CSConnection.LoginSuccessUser` (`S:6756-6903`) promotes the connection from `UnauthUser` to `MultiUser`, parses `cid`/`uid`/`userKey`, applies reply attrs (`nid`, `deviceid`, `ismob`, `mobilekey`, `sync`, `rsid`), then `MultiUser.UserAuthenticated` (`S:52555-52572`) sends `<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl' Detail='<^ blob>' [mcnt='N']/>` (`mcnt` = pending push count for mobile; namespace set in `OM.Packet.decompiled.cs:8522-8529`) and resets the parser. Client reads the blob from the **Detail attribute** (`SASL:186-193`). Note for `outpost-phoenix\xmpp.go`: read `Detail` attribute first and fall back to chardata only if absent.
5. Client reopens the stream (`SASL:193`) and binds. Failures produce `<failure
   xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` with `not-authorized` (bad creds) or `custom-error` with the text
   above (`S:56984-57017`, `SASL:195-208`).

### 1.3 Bind

- Official client: `<iq type='set' id='bind_1'><bind
  xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>om</resource></bind></iq>` (`XC:264`, `SASL:149-154`);
  username suffix `/remotelogout` adds `remotelogout='1'` (`SASL:85-89`, `150-153`). Go sends the same without
  extra attrs, preferring `om` (`G:605-643`).
- `BindHandler` (`S:61422-61488`): requires authenticated `MultiUser`; reads `sync`/`remotelogout` (regular
  official login does not set `sync` on bind; the server's `sync` path is the server-side "other instance"
  flow); sets `from=<userKey>@a`, adds `sid=<sessionId>`, `nid`, `deviceid`, `ismob`; forwards to CS
  (`SendToCS(Others, u.Key, e)`) where `UpdateUserResource` (`S:57252-57298`) saves status and, when `sync=1`,
  sends the initial `cmd=46` snapshot (`S:58762-58853`). Empty resource becomes `om`; resource `om` selects the
  `OMTuneMessage` tuner. JID is `<key>/<resource>` e.g. `58@a/om`. Reply is the IQ result with
  `<bind><jid>...</jid></bind>` plus echoed attrs. Binding with `sync` makes the front request offline messages
  immediately (`cmd=10`, `S:61469-61475`, builder `S:7040-7075`). `remotelogout=1` signs out the user's other
  connections and clears access keys (`S:61476-61479`, `S:9459-9481`).

### 1.4 Session, disco, first roster, first presence

- Send `<iq type='set' id='sess_1'><session xmlns='urn:ietf:params:xml:ns:xmpp-session'/></iq>`; reply `<iq
  type='result' .../>` (`SessionHandler` `S:63756-63761`).
- Official client then queries disco#items (server JID), then disco#info and bytestreams on the discovered
  streamer (Section 7); Go discovers asynchronously (`G:3031-3103`).
- Roster request: official sends `<iq type='get' id='...' userupdateddate='<ts>' groupupdateddate='<ts>'
  refreshdate='<ts>' minify='1' syncpersonalmessage='1'
  [usersasfile='1'][nofiledownload='1'][userscount='N']><query xmlns='jabber:iq:roster'/></iq>` (`XC:690-723`;
  refresh adds `manualrefresh='1'` `XC:726-746`). Go sends empty dates, `minify='1'`, `syncpersonalmessage='1'`
  (`G:659-660`).
- `RosterHandler` forwards to CS with `sid` (`S:63582-63593`); CS `RosterUsers` (`S:58087-58418`) replies `<iq
  type='result'><query xmlns='jabber:iq:roster'>` with `<item jid='<uid>@a/om' name='<display>' subscription='both'
  [pk='<photoKey>'][hd='1'][pmsg='<personalMessage>']><group><groupName></group></item>` per favorite user
  (`S:58294-58315`; `<group>` is a child element, not an attribute) and result attrs `fullrefresh`, `userupdateddate`, `groupupdateddate`, `refreshdate`
  (`[usersasfile]`, `[manualrefresh]`) (`S:58354-58368`). (Client also consumes `pinmsg`, `rank`, `title` attrs
  if present, `A:358-375`; not emitted in this block — source unknown.) Then it sends the **cmd 46 snapshot**
  to the requester (`S:58370-58404`): `<message type='custom' mt='5' cmd='46' sid='<sid>'
  [minify='1'][syncpersonalmessage='1']><body>jid^show^pmsg^photoKey[^nid^tclient]|...</body></message>` (`^`
  fields, `|` records; `show` from `GetOnlineUserStatus`, e.g. `F`, empty, `away`, `dnd`, `mobile`). Immediately
  after cmd46 the server calls `SendChatroomRequest` (`S:58405-58408`), pushing **cmd 44**.
- **cmd 44 room list** (`S:58623-58690`): `<message type='custom' mt='5' cmd='44' sid='<sid>' cid='<companyID>'
  [downloadofflinefile][nofiledownload][noofflinefile]><body>roomKey|updatedISO|photoKey|lastSeenISO,roomKey|...</body></message>`,
  then broadcasts the user online (`SendOnlineUserToAll`). On a client-initiated cmd44, LS sends offline
  messages first via `RequestOfflineMessage` (`S:7077-7095`).
- First presence: official sends `<presence [to]>[<show>away|dnd|...</show>]<status>...</status></presence>`
  (`A:8669-8691`; `Presence.cs`); Go sends `<presence><priority>5</priority></presence>` (`G:662`).
- Go also sends at login: DM pin sync `<message type='custom' mt='5' cmd='151' sessionid='<sid>' mode='GET'
  syncdate=''/>` and room list sync `<message type='custom' mt='5' cmd='44' sessionid='<sid>'/>` (`G:664-674`;
  official `A:6131-6158`, `A:13124-13148`).

## 2. Presence

- `PresenceAvailableHandler` (`S:63465-63538`): (1) presence containing `<x
  xmlns='http://jabber.org/protocol/muc'>` is MUC traffic: with `chatroom` attr forwarded to CS
  (`S:63476-63482`); else if target server key is local → `MUC.EnterRoom` (`S:63485-63490`), else remote
  relay. (2) presence with `type` attr → `PresenceProccessTypes` (`S:63540-63580`): `unavailable` to
  `conference.` exits room (`S:63561-63571`), `profile` attr broadcasts profile;
  `subscribe`/`unsubscribed`/`unsubscribe` forwarded to CS. (3) available: sets `MultiUser.UserStatus = show`,
  stamps `nid`/`deviceid`/`ismob`/`tclient`, `show=mobile` drops `<show>` and selects the mobile tuner,
  `show=NONE` updates network id; forwards presence to CS (`S:63496-63528`) and to the user's own other
  connections (`S:63529`).
- CS `ChangeStatus` (`S:59025-59124`): if not API/profile presence, updates online status from `<show>`, stores
  `<status>` as personal message (`S:59098-59105`), broadcasts via `SendToOnlineUsers` (`S:59111`), records
  status history in `om_user_status` (`SaveUserStatus` `S:59181-59210`). Status token normalisation
  (`S:59212-59226`): dnd→Busy, away→Idle, lunch→Lunch, meet→Meeting, xa→Stepped Out, F→Offline,
  mobile→Mobile, else Online. API presence (`api='1'`) or `profile` attr uses the stored/override status
  branch (`S:59066-59096`), and `UpdateOfflineStatus` stores `F` on invisible (`S:59126-59152`).
- Broadcast targets (`SendToOnlineUsers` `S:59735-59780` + `SendToAllUsers` `S:59824-59859`): every online user
  of the company except the subject (`CollectionOnlineUser.GetOnlineUserList` `S:25003-25035`), plus remote
  servers. Presence payload built in `SendOnlineUserToAll`/`ProcessUserPresence` (`S:57300-57351`,
  `S:6940-7016`): `<show>`, `<status>`, optional `<x xmlns='vcard-temp:x:update'><photo>photoKey</photo></x>`,
  attrs `nid`, `tclient`, optional `nsid`/`sid`. Client maps `<photo>` to `VcardUpdate.Photo` and reads
  `nid`/`tclient`/`sid` (`A:545-553`, `10072-10079`); Go parses the same (`G:1603-1700`).
- Mobile/offline: last disconnect sends `type='unavailable' show='mobile'` while push registration remains
  (`S:8302-8326`); CS `UserLogout` saves status `"F"` and broadcasts unavailable (`S:57353-57408`).
  `show='mobile'` maps to `ShowType.mobile`; CS `ProcessUserPresence` turns `F`/`mobile` in stored status into
  `unavailable` + `show=mobile` for recipients (`S:6964-6986`). `invisible` stores `F` (`S:59126-59152`).
- cmd 46 initial snapshot is the batch described in 1.4. Official parses `|` then `^`, sets `bulk='1'`, optional
  `syncpersonalmessage`, status with `>K>`/`>P>` unescape, `<photo>`, `nid`/`tclient` (`A:10012-10095`); Go
  mirror `G:1758-1828`.
- Priority: client maps `Presence.Priority` to `<priority>` tag (`OM.Packet.protocol.client\Presence.cs`); Go
  sends `<priority>5</priority>` on login/status changes (`G:3918-3946`). The decompiled server never reads
  `<priority>` in `PresenceAvailableHandler`; no other use found (**unknown** for other paths).
- Presence escaping as in §0; record separators `|` and field separator `^` for cmd46; ordinary presence uses
  child tags.

## 3. Direct messages (type='chat')

### 3.1 Normal online delivery

Client sends `<message id='<mid>' to='<uid>@a' type='chat'
[rid][ack='1'][rsid][buzz='1']><body>text</body></message>` (`G:2595-2645`; official sends the analogous stanza,
no `from` on outgoing).

`MessageHandler` case `chat` (`S:61490-61869`):
1. Sets `msg.From = multiUser.Jid` if absent; stamps `cid`.
2. Delete branch: `replace` child with empty body → `deleted`/`delprocessed` handling (`S:61512-61538`,
   `IsDeletedMessage` `S:62095-62126`), offline file cleanup, log-server copy.
3. `SendDeliveryReport(u,msg)` sends the **server-delivered** receipt to the sender on any chat/secure message
   with a body (`S:62128-62156`): `<message type='chat' to='<sender>' from='<recipient>'><x
   xmlns='jabber:x:event'><serverdelivered/><id>mid</id></x></message>` (copies `mtable` if present).
4. Stamps network/session via `SetNetworkID`, marks connection valid.
5. `CheckTypingFromMobileDevice`: body-less mobile message gets `mobile='1'` (`S:62447-62463`).
6. `SendMessage(u,c,msg)` (`S:61999-62073`): remote domain → remote relay. Resolve recipient in
   `LSUserCollection` by bare JID. Self → send to own connections; else `mUser.Send(msg)` to recipient's
   connections. If recipient has no connection/offline or is a plugin user, store via offline process
   (`StoreOfflineMessage`, `Offline_Process`; `S:62042-62064`).
7. x:event children (`S:61563-61602`): `<displayed/>`, `<acknowledge/>`, `<acknowledged/>` echo to the user's
   other connections and are logged to LS as read data (`LogReadData` `S:62204-62227`) unless `otr`;
   `<reacted/>`/`<voted/>` likewise echoed then logged with react/vote flags.
8. Logging: `LogData(new LogUserMessage(u,msg,Chat,...))` (`S:62273-62398`); for `Chat` calls
   `modCommon.ChatLog` → `gLSCon.Send(msg)` (`S:53826-53830`). LS `LogMessage` appends CSV history and mirrors
   to both sides (`S:31424-31514`, `SaveMessageLog` `S:31877-32001`). If recipient offline, message is marked
   `ur='1'` (`S:62310-62313`) and treated as unread.

### 3.2 Offline recipient and replay

- LS `LogOfflineMessage` stores undelivered stanza XML in `om_offline_message` (`S:32704-32755`;
  `AddOfflineMessage` `D:14070-14105`): `from_id`, `to_id`, `message`, `message_date`, `is_update_client=false`;
  LS `SendLogMessage` merges offline rows into history responses (`S:33144-33148`). Legacy file store also
  exists (`SaveOfflineMsg` `S:60055-60089`, `SendOfflineMessage` `S:60143-60196`).
- Replay: on `sync` bind the front automatically sends `cmd=10` to LS (`S:61469-61475`, `S:7040-7075`);
  otherwise client requests `cmd 10` (`OfflineMsg`). LS `SendOfflineMessage` (`S:32819-32849`) reads
  `GetOfflineMessage(dest, isUpdateClient:false)` and sends each stored stanza back (removes `dest`, adds
  `sid`), then echoes the request as end marker.
- `BindHandler` forwards bind to CS with `sid/nid/deviceid/ismob`; CS adds mobile pending count as `<success
  mcnt>` (`S:52555-52566`).

### 3.3 Delivery receipts and read-state

- Receipts are body-less `type='chat'` (or groupchat) messages with `<x xmlns='jabber:x:event'>` children:
  `<delivered/>`, `<displayed/>`, `<serverdelivered/>`, `<acknowledge/>`, `<acknowledged/>`, `<reacted/>`,
  `<voted/>` (`OM.Packet.protocol.x\Event.cs`; Go senders `G:2786-2850`; official `MessageAcknowledgement.cs`).
- Server: `SendDeliveryReport` emits `<serverdelivered/>` to the sender on accept; recipient's `<delivered/>` is
  relayed to the sender via `SendMessage` and saved by LS (`SaveDeliveredForOfflineSender` `S:62182-62202`);
  `<displayed/>`/ack events are echoed to own devices and persisted to LS (`LogReadData`/`LogGroupReadData`
  `S:62204-62271`; LS `LogReadMessage`/`SaveReadMessage` `S:31544-31717`). Body-less events are not stored as
  new offline chats, only read state.
- **cmd 74 read sync** (`A:4531-4568`; Go `G:681-697`): `<message type='custom' mt='5' cmd='74'
  mid='<firstID>[|<ackUID>]' amid='<comma IDs>' rmtype='S|R|A' [dt='<lastReadUTC>'] [chatroom='1']/>`. LS
  `SendReadLogMessage` (`S:33581-33775`) replies `<message type='custom' cmd='74' rmtype='<rmtype>'
  matched='0|1' [sid][chatroom='1']><body>id|readUTC|userID,id|readUTC|userID,...</body></message>`;
  `rmtype='GA'` is group-ack; room rows use `id|readUTC|...` (`S:33677-33729`). Official `UpdateReadMessages`
  parses commas/pipes and uses `matched` to gate unread updates (`A:4674-4755`).
- **cmd 65 unread-exists**: LS `CheckUnreadMessageExists` (`S:32757-32769`) replies with `available='1'` if
  offline logs exist for the user.
- **cmd 89 activity log**: Go `RequestActivityLog` sends `cmd='89'
  mid='<type>|<messageID>|<userID>|<groupKey>|<updatedDate>' [dt]` (`G:751-770`). LS `SendActivityLogMessage`
  (`S:33777-33980`) replies custom `cmd='89' matched='0|1' [lastsyncid][sid][chatroom='1']` with comma records
  `type|messageID|utcTime|userID|groupKey|tableName[,extra]` (`S:33914`, `33945`); Go parses `|` fields per
  comma (`G:1728-1753`).

### 3.4 Reactions, votes, pin, edit, delete, quote, ack, buzz

- Reaction: `<message to='...' type='chat|groupchat' rm='<emoji>'><x
  xmlns='jabber:x:event'><reacted/><id>mid</id></x></message>` (Go `G:2761-2784`). Server MessageHandler echoes
  to sender devices and relays to the peer, logging with `IsReactedMessage`; stored form
  `<display>||<emoji>||<yyyy-MM-dd HH:mm:ss>` (OM-FEATURES §3). Vote uses `<voted/>` + `vm` attr
  (`S:61598-61600`). Rooms require `chatroom='1'`.
- Edit (XEP-0308): `<message type='chat|groupchat' [rid][mtable]><body>new</body><replace
  xmlns='urn:xmpp:message-correct:0' id='<origID>'/></message>` (`G:2737-2758`). `GetMessageId` resolves
  `replace/@id` (`S:62075-62093`); LS `SaveMessageLog` sets `IsEdit` (body present) or delete (empty body)
  (`S:31943-31957`).
- Delete/unsend: same stanza with empty `<body>` and `<replace id>` (`G:2707-2735`). Server flags
  `deleted`/`delprocessed`, logs, deletes offline file if any (`S:61512-61538`, `62095-62126`); `admin` messages
  bypass (`S:61529-61535`).
- Reply/quote: `rid='<parentID>'`; server persists `reply_message_id` (`S:31890-31893`) and returns `rid` in
  history rows (`S:33253-33256`).
- Acknowledgement-required: `ack='1'` on message; server logs ack prompt (`S:31495-31498`) and clients answer
  `<acknowledge/>`/`<acknowledged/>` events (Section 3.3).
- Buzz: `buzz='1'` + body `BUZZ!` (`S:61603` excludes buzz body from certain logging; Go `G:2647-2672`).
- Pin, DM **cmd 151**: official `SetPinMessage` (`A:12368-12440`) sends `<message id type='custom' mt='5'
  cmd='151' chatroom='0' [rsid] to='<peer>' from='<me>'><body>JSON</body></message>`; `RequestPinMessage` sends
  `sessionid`, `mode='GET'`, `syncdate=''` (`A:6131-6158`). Front forwards cmd151 to CS (`S:7872-7874`); CS
  `SendSingleChatPinMessage` (`S:60587-60619`) GET → `GetPinMessages` (`S:60621-60654`) returns `<message
  type='custom' mt='5' cmd='151' syncdate='..' syncdate2='..'>` with JSON array
  `[{pin_id,user_id,pin_user_id,Message,modified_date},...]`, or add → `AddUserPinMessage` + echo to sender
  session with `mode='Add'`. Go parses both (`G:1852-1924`).
- Pin, room **cmd 142**: official sends `<message type='custom' mt='5' cmd='142' [chatroom='1'][rsid]
  to='<room>'><body>JSON</body></message>` with no `from` (`A:12285-12348`). Front forwards to CS and emits a
  room notify via `SendPinMessageNotify` (`S:7875-7877`, `S:9417-9457`: groupchat message `rightnotify='1'` body
  `<nick> pinned a message`/`unpinned a message`). CS `ChatRoom.SendChatRoomMessage(..., isPinMessage:true)`
  updates `om_chat_room.pin_message` (`S:24473-24483`).

### 3.5 `cmd` dispatch on custom messages

`MessageHandler` dispatches `mt` first: `mt='5'` → `ProcessData` → `OtherProcess` switch (`S:7663-7892`);
`mt='15'` → history; `mt='17'` → offline request (`S:7612-7614`, `8656-8674`). `mt` routing (`S:7593-7652`):
25 CS, 2/12 single user, 3 remote relay, 5 OtherProcess, 13/26 multi-user with log, 15 ViewLog, 17 offline, 19
status history to CS. `mt` absent: `cmd='82'` GChatLog special path (`S:61793-61802`), else `SendMessage` and
logging. Custom command numbers implemented: 10 offline request, 44 room list, 45 room deleted, 46 presence
batch, 61 end-of-log marker, 62 search history, 65 unread-exists, 74 read sync, 80 add group-chat users, 81
leave group chat, 82 GChatLog, 89 activity log, 100/101 device info relay, 102 profile photo download, 112 room
presence minify, 113 invite users, 114 room photo changed, 115 room profile download, 142 room pin, 143 client
settings, 151 DM pin. Unknown custom commands are ignored without error (no default reply in `OtherProcess`).

## 4. Group chat / rooms (MUC)

Two room-like structures exist: persistent chat rooms keyed `<room>@conference.<host>` handled by `ChatRoom` +
CS tables `om_chat_room`/`om_chat_room_user` (`S:23867`, `D:3496-3542`), and MUC rooms handled by
`MUC`/`MUCCollection` for `conference.` JIDs with in-memory occupancy (`S:63950`, `S:72741`). Persistent room
stanzas carry `chatroom='1'`.

### 4.1 Join / create / leave

- Join: `<presence to='<roomBare>/<Nick>'
  [chatroom='1'][chatroomname='<name>'][owner='1'][rssinglechat][rsid]><x
  xmlns='http://jabber.org/protocol/muc'/></presence>` (`G:2335-2376`, `2440-2460`; official
  `SendAddingToGrupChat` `A:8779-8810`).
- Front: `<x>` in muc namespace + `chatroom='1'` → CS (`S:63476-63482`); without `chatroom`, local server key
  → `MUC.EnterRoom` (`S:63485-63490`); else remote.
- CS `ChatRoom.CheckChatRoom` (`S:23895-23940`): checks name conflicts, answers presence with `<x
  xmlns='muc#user'><item affiliation='member' role='moderator'/></x>` (or `<error
  type='cancel'><conflict/></error>`).
- `MUC.EnterRoom` (`S:72787-72921`): sends existing occupants' presence to newcomer (`S:73008-73117`) and new
  occupant to others (`S:73119-73311`): `<presence from='<room>/<nick>'><x xmlns='muc#user'><item
  affiliation='owner|member' role='participant'/></x></presence>`; with `minify='1'` the server instead sends
  one custom `cmd='112'` message with body `nick1;nick2;...` (`S:73038-73070`). First occupant with `owner='1'`
  becomes `OwnerUserID` (`S:64009-64012`, `72882-72890`). New room invites the user's other devices
  (`S:72938-72967`). Occupant-to-newcomer presences may add `<status code='110'/>`.
- Add/invite/leave: **cmd 80** `AddGroupChatUsers` → `MUC.AddUsersToMUC` (`S:7696-7705`, `73656+`; official
  `A:7633-7634`); **cmd 113** `InviteGroupChatUsers` → `MUC.InviteUsersToMUC` (`S:7735-7737`, `73877+`;
  official `A:7677-7678`; Go `G:2512-2550`). Leave = presence `type='unavailable'` to the room (Go
  `G:2554-2593`) or **cmd 81** `LeaveGroupChat` (`S:7729-7731`).

### 4.2 Room messages

- Client sends `<message id='<mid>' to='<roomBare>[/<Nick>]' type='groupchat' [chatroom='1'][remoteserver='1'
  rsid][rid][ack][buzz][croomname][atnotification]><body>text</body></message>` (Go `G:2603-2645`; typing = same
  with empty body and no body child, Go `G:2852-2894`).
- `MessageHandler` case `groupchat` (`S:61643-61821`):
  - With `chatroom='1'`: stamps `fu='<senderUID>'`, records last-seen (`LastSeenRoomQueue`), forwards clone to
    CS and logs as ChatRoom (`S:61718-61760`). CS `ChatRoom.SendChatRoomMessage` (`S:24473-24491`) loads
    `om_chat_room_user`, sets `rname`, fans out to every member's connections via `SendMessageToAll`
    (`S:24515-24573`, `24631-24685`) with sender's occupant `from` (`room@conference.../Nick` or user JID),
    `chatroom='1'`, `rname`, `dest`; remote members go to remote servers. Sender's own copy/echo is delivered to
    its connections.
  - Without `chatroom`: local server key → `MUC.SendMessageToOccupants` (`S:61797-61811`, `73318+`): rewrites
    `from` to occupant room JID, stamps `rssinglechat`/`rsid` if applicable, skips sender's initiating
    connection, relays to all occupants; logged as GroupChat (`S:61810`).
  - `<message type='groupchat'>` with `logmessage` attr → swaps from/to, sends to log server and back
    (`S:61649-61658`). `cmd='82'` GChatLog → logs as chat and relays (`S:61793-61802`).
- Event children in groupchat: receipts (`<serverdelivered/>`), read (`<displayed/>`), acks, reactions/votes
  echoed to room/occupants and sender devices (`S:61687-61755`); edit/delete via `<replace>` consumed by logging
  (`S:31943-31957`). Room read/ack sync uses **cmd 74** with `rmtype='GA'`/`chatroom='1'` (`CR:1144-1270`,
  `1422-1435`; Go `G:789-798`); room activity uses **cmd 89** with `chatroom='1'` (`CR:1231-1265`).

### 4.3 Room config form (muc#owner)

- GET: `<iq type='get' id='OM_<hex>' from='<me>' to='<roomBare>' [rsid]><query
  xmlns='http://jabber.org/protocol/muc#owner'/></iq>` (`CR:573-599`; Go `G:774-787`).
- Front `IQHandler` forwards muc#owner IQ to CS with `cid`, `sid` (`S:63194-63210`). CS
  `SendRequestChatRoomForm`/`MakeChatRoomForm` (`S:24011-24193`) answers `<iq type='set' id='<same>'
  from='<room>' to='<me>' [sid][notify='0|1'][leaveroom][adminonlychat][pkey][pinmsg][remoteserver][dt]><query
  xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'><field
  var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>` plus fields
  `muc#roomconfig_roomname` (one value), `muc#roomconfig_roomowners`, `muc#roomconfig_roomadmins`,
  `muc#roomconfig_roommembers`; each member field has one `<value>` per user (`<userKey>` or
  `<userKey>||<displayName>||<loginName>` for remote server users) (`S:24057-24182`). DB-derived attrs: `dt`
  (ISO UTC updatedDate), `leaveroom` 0/1, `adminonlychat` 0/1, `pkey` room photo key, `pinmsg`, `notify` for
  requesting user, `remoteserver`.
- SET: client sends `<iq type='set' id from to='<roomBare>' dt='<UTC>'
  [notify][adminonlychat][leaveroom][pkey]><query xmlns='http://jabber.org/protocol/muc#owner'><x
  xmlns='jabber:x:data' type='submit'>` with those four fields (`CR:962-1031`; Go `G:2385-2439`). CS
  `SaveCharRoomForm` (`S:24195-24350`) stores room + roles O/A/M, `leave_room`, `admin_only_chat`, `pkey`;
  replies `<iq type='result' id from=room to=user [sid][pkey]>`; removes users absent from lists with exit
  messages (`S:24352-24379`); broadcasts updated form to all members (`S:24381-24470`). Official
  `ChatRoom.CreateChatRoom` consumes it (`CR:182-347`): `pkey`, `pinmsg`, `adminonlychat`, `leaveroom`, `dt`,
  `notify`, `remoteserver`, `rsid`, names from member values.
- Delete/leave: presence `type='unavailable' chatroom='1' to='<room>' [rsid]` (`CR:536-571`); CS
  `ChatRoom.DeleteChatRoom` sends custom `cmd='45' dest=<roomKey>` and exit notifications (`S:23984-24009`).
- Room photo/list: **cmd 44** reply carries `photoKey` (1.4). **cmd 114** room photo changed: CS
  `ChatRoomProfileHelper.ProcessDownloadProfile` sends `<message type='custom' mt='3' cmd='114' to='<room>'
  from='<room>/<uploader>'><body><newPhotoKey></body></message>` (`S:47867-47899`); Go handles `G:1830-1840`;
  official `RoomProfileHelper.ProcessRoomProfile` (`RPH:216-240`) triggers download if file missing. **cmd 115**
  request: `<message type='custom' mt='5' cmd='115' [rsid]><body>roomKey1,roomKey2,...</body></message>`
  (`RPH:242-272`; Go `G:4072-4107`); front routes `DownloadRoomProfile` to SS (`S:7821-7822`); SS
  `ChatRoomProfileHelper.RequestDownloadRoomProfile` (`S:47903-47957`) zips stored room photos as
  `<roomKey>@D@<photoKey>` and pushes the zip via SI with `downloadroomprofile='1'` (Section 7).

## 5. History sync

- Request: official `Actions.RequestCentralLogOnly` (`A:4826-4885`) sends `<message type='custom' mt='15'
  from='<me>' [mcnt='1'][synclog='1'][mid='<id>'][amid='<comma
  ids>'][tdt='<UTC>'][mday='<n>'][offline='1'][os='win'][dt][sdt][edt][tmsg][orderby][filter_type][rsid]/>`;
  rooms add `chatroom='1'` and `mid` is `roomKey|lastMsgID||lastDate|updatedDate;...` (`CR:802-960`), per-room
  history uses `tmsg` and `filter_type` (`CR:1033-1060`). Login default: `mday=1` when no local cursor; cursor
  `LastSyncMessageID ` goes in `mid`; if present with other cursors also `amid`/`tdt` (`A:4833-4867`). Go sync
  request: `mt='15' mcnt='0' synclog='1' mday='<days>' os='win' offline='1' [mid][tdt]` (`G:2955-2967`), starred
  request `mt='15' mtype='star' [mid][tdt]` (`G:2944-2953`).
- Routing: front `ASActions.ProcessData` case `mt=15` validates session, adds `cid`/`sid`, forwards to LS
  (`S:7615-7630`). LS `ProcessData` (`S:31086-31123`): `filter_type='star'` or `mtype='star'` →
  `SendStarredMessage`, else `SendLogMessage`.
- `SendLogMessage` (`S:32905-33579`) parses `mid`/`amid` (`;` list; rooms pipe fields
  `roomKey|msgID|...|date|updatedDate`), `mday`, `dt`, `sdt`, `edt`, `mcnt`, `synclog`, `tmsg`, `orderby`,
  `filter_type`; reads CSV logs by id cursor/date window (`CsvLog.ReadLog` `S:33085`, `33108`), merges offline
  rows (`S:33144-33148`), short-circuits for `mcnt`; then streams `<message type='chat'>` rows (`S:33246-33498`)
  carrying `id`, `<body>`, and attrs: `order_id`, `rid`, `matched`, direction-dependent `from`/`to` (`S` = sent:
  from self, to peer; `R` = received: from sender's server JID), `dname`, `todname`, `sid`, `f=bare`
  (conversation key), `dt` UTC, `mtable`, `peer='1'`, `rsid`, `offmsg='1'`, `fi='1'`/`fdescription`, `ack='1'`,
  `call='1'`, `ishtml='1'`, `cmd='11'|'62'`, room rows with `gckey`/`chatroom='1'`/`rightnotify='1'`, event rows
  with `<x>` (`displayed`/`reacted` + `rm`/`voted` + `vm`), edit/delete via `<replace id>`. Ends with custom
  `<message type='custom' cmd='61' tcnt='<count>' matched='0|1'
  [synclog='1'][searchlog='1'][mcnt='1'][lastmsgid='<id>'][lastsyncid='<cursor>'][sid]
  [lastmsgid='room|id|count|matched;...']>` (`S:33518-33569`).
- Starred sync: `SendStarredMessage` (`S:33982-34097`) reads starred CSV log (`CsvLog.ReadStarredMessage`
  `S:29099-29190`) by `mid`/`tdt`; emits `<message type='star' id='<mid>' from='<source>' to='<me>'
  mtype='<origType>' [chatroom='1'][dt][dt2][fi='1']><body>message</body></message>` rows; ends with custom
  `<message type='custom' cmd='61' tcnt='<n>' matched='0|1' mtype='star' [sid]/>` (`S:34073-34089`). Client
  `StarredMessagesHelper` handles rows; Go `G:1926-1941`, `2944-2953`; `cmd 61` ends the batch.
- Client cursors (`LastSyncMessageID `, `LastSyncActivityMessageID `, `ChatroomMessageUpdatedDate`,
  `ReadMessageUpdatedDate`, `RefreshDate`, etc., `OM-HISTORY.md` §5) are opaque echoes in later requests.
  Server persistence: CSV logs via `CsvLog` (`S:26975-27230`, `28000-29200`) + `om_offline_message`;
  `MonthlyStoreLog`/`DailyStoreLog` (`S:30010-30460`) choose folder layout. **Unknown:** exact CSV column order
  and folder names were not traced end-to-end; a SQL table with the wire fields above is equivalent as long as
  the rows/markers match.

## 6. Settings and profile

- **Client settings cmd 143** (`ClientSettingsActions.Process` `S:1138-1229`): official request `<message
  type='custom' mt='5' cmd='143' mode='GET' syncdate='<lastDate>'><body/></message>` (`SC:46-64`). Modes also
  include `GETPRESETMESSAGES`, `GETESCAPEMESSAGES`, `GETCUSTOMSTATUSES`, `GETHIDEUSERSDEPARTMENTS`,
  `GETREACTEMOJI`, `GETCHATAPPEARANCE`, `GETDISPLAYOPTIONS`, `ADD`, `ADDMULTIPLE`, `ADDPRESETMESSAGES`,
  `ADDESCAPEMESSAGES`, `ADDCUSTOMSTATUSES`, `ADDHIDEUSERSDEPARTMENTS`, `ADDHIDEUSERS`, `ADDHIDEDEPARTMENTS`,
  `ADDREACTEMOJI`, `ADDCHATAPPEARANCE`, `ADDDISPLAYOPTIONS` (`S:1144-1218`). GET returns the stored
  `om_company_user.client_setttings` JSON (or a delta by section sync date) on the swapped message with
  `syncdate='<server>' syncdate2='<client>'` (`S:1231-1305`). ADD updates JSON, bumps `SyncDate`, stamps
  `syncdate`/`sessionid`, returns empty-body echo to the user's other connections (`S:1307-1495`). Shape
  `ClientSetttingsDetails` (`S:1497-1530`): `PresetMessages[{Message,Shortcut,InstantSend}]`,
  `EscapeMessages[string]`, `CustomStatus[{Status,ReplyMessage,ChatWindow}]`, `HideUsers[long]`,
  `HideDepartments[string]`, `ReactEmojis`, `ChatAppearance`, `DisplayOptions`, `SyncDate`.
- **vCard get/set** (`VcardIq`; `VCardHandler` `S:63763-63819`): Go `FetchVCard` sends `<iq type='get'
  to='<bare>'><vCard xmlns='vcard-temp'><filter
  xmlns='vcard-temp-filter'><NICKNAME/><GROUPNAME/><GENDER/><USERNAME/><HOSTNAME/><HOSTIP/><MOBILE_PHONE/><EMAIL/><TITLE/><PHOTO/><PHOTOKEY/></filter></vCard></iq>`
  (`G:3948-3984`). Front forwards GET/SET to CS (`S:63772-63786`); CS `SendUserProfile` (`S:57669-57940`)
  replies `<iq type='result' id from to><vCard xmlns='vcard-temp'>` with
  `<NICKNAME>displayName</NICKNAME><GENDER/><GROUPNAME/><MOBILE_PHONE/><EMAIL/><TITLE>notes</TITLE><USERNAME>systemUserName</USERNAME><HOSTNAME/><HOSTIP/><HOSTIP4/><USERSTATUS>F</USERSTATUS>[<PHOTOKEY>][<PHOTO>base64</PHOTO>]`
  plus attrs `sid`, optional `gckey`, `remoteusername`, `err` when missing; `<filter>` is an **exclusion** list — any tag listed in `<filter>` is omitted from the response (`S:57733-57883`). SET (`S:57530-57635`) reads `EMAIL`, `MOBILE_PHONE`, `TITLE`,
  `USERNAME`, `HOSTNAME`, optional `<PHOTO>`; updates profile, broadcasts result to online users
  (`S:57609-57613`), may write `<PHOTO>` to `Photos\<cid>\<photoKey>.jpg` + `om_user_photo` (`S:57578-57607`).
- **Personal message presence**: `<status>` updates `om_user_master.personal_message` (`S:59098-59100`).
- **Profile photo upload/download**: upload = SI offer to own JID with `uploadprofile='1'` + `silent='true'`
  (room avatar `uploadroomprofile='1'`), official `FileTransfer.Init(... isUploadProfile/isUploadRoomProfile)`
  (`RPH:201-214`; Go `G:4109-4145+`). Front `SIHandler` marks these IQ `offline` and forwards to SS
  (`S:62544-62580`). SS attaches `UserProfileHelper.ProcessDownloadProfile` /
  `ChatRoomProfileHelper.ProcessDownloadProfile` (`S:70379-70425`, `70493-70539`); when the `<sid>@D@<photoKey>`
  file lands it copies `Photos\<cid>\<photoKey>.jpg`, writes `om_user_photo` + thumbnail, or room folder, and
  broadcasts (room: `cmd 114`; user: company update) (`S:48495-48536`, `47867-47901`).
- **Download all user profile photos cmd 102** (`DPH:122-149`): `<message type='custom' mt='5'
  cmd='102'><body>uid1,uid2,...|-1</body></message>`; front routes `DownloadUserProfile` to SS (`S:7820`); SS
  zips `<uid>_<key>.jpg`, replies to the message with the zip filename and pushes it as a silent SI file;
  official `DPH:151-230` unzips and extracts photos per user. **cmd 115** room photo download is in 4.3.

## 7. Files (SI and relay)

- **SI offer**. Sender sends IQ set with `<si xmlns='http://jabber.org/protocol/si'
  profile='http://jabber.org/protocol/si/profile/file-transfer' id='<sid>'><file
  xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='<name>' size='<bytes>'
  [desc]><range/></file><feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data'
  type='form'><field var='stream-method'
  type='list-single'><option><value>http://jabber.org/protocol/bytestreams</value></option></field></x></feature></si>`
  (Go `G:3185-3210`; official `OM.File.dll`). IQ attributes: `hash` (initial key = `sha1(sid + from + to)` per
  Go `G:3189`), `messageid`, `indx`, optional `dt`, `chatroom='1'`/`chatroomkey`, `fdescription`, `ack`, `rsid`,
  `rid`, `fileid`, `phash` (`G:3158-3240`).
- Front `SIHandler` (`S:62527-62998`): rewrites `fdname='<sender displayName>'`, adds `cid`, marks
  internal/offline cases (`offline` attr); routes:
  - single recipient: resolves `XUser` by bare JID; same-user multi-connection uses `sid`/`esid` to target a
    connection or saves; otherwise `xUser.Send(e)` (`S:62708-62770`);
  - offline recipient: sets `offline='1'` + `sid`, forwards to SS (`S:62771-62780`); SS stores in file queue and
    later emits server-side SI offer (`OfflineFileRequest`; answer selects bytestreams with `offline='true'`,
    `sid`, `S:70600-70650`; `SendSiIq`/`GetSiIq` `S:70941-71230`);
  - rooms (`chatroom='1'` or `conference.`/`groupfile.` server): forwards to CS/SS with `chatroom='1'`; fan-out
    via `MUC.SendStreamHostsToOccupants`/`ChatRoom.SendFileRequestToSS` (`S:24782-24805`, `S:63262-63283`,
    `S:62593-62622`); SS produces per-member SI IQs;
  - over `gFileSizeLimit`: IQ error `forbidden`/`not-allowed` with `filekey` (`S:62800-62832`).
- **Bytestream / streamhost**: client sends `<iq type='set' id='bs_x' [to='<target>']
  [offline='true'][chatroom='1']><query xmlns='http://jabber.org/protocol/bytestreams' sid='<sid>'><streamhost
  jid='streamer.<host>' host='<ip>' port='<p>'/>...</query></iq>` (Go `G:3253-3262`). Front `IQHandler`
  (`S:63177-63328`) relays between users; for `to=streamer.*` (server JID) `ProcessSwitchingServerElement`
  (`S:63412-63462`) answers with `<streamhost jid='streamer.<host>' host='<SwitchingServer>'
  port='<SwitchingServerPort>'/>` plus optional `ssl='1'`/`ssl2='1'` entries. SS `SendStreamHosts`
  (`S:70696-70750`) produces the same with `ssl='1'` at `ListenSwitchingSSLServerPort`.
  `<streamhost-used>`/`<activate>` handled at `S:63319-63323`, `63234-63243`.
- **Disco**: disco#items to server domain lists `conference.<host>` ("Chatroom Service") and `streamer.<host>`
  ("File Transfer Relay") (`S:63723-63755`). disco#info for `streamer.<host>` returns identity `category='proxy'
  type='bytestreams' name='File Transfer Relay'` + feature `http://jabber.org/protocol/bytestreams`
  (`S:63707-63722`); for `conference.<host>` conference features (`S:63599-63622`); for server domain
  bind/session/vcard-temp/msgoffline/disco/etc. (`S:63629-63678`). Official login flow: disco#items →
  `streamer.*` → disco#info checks bytestreams → `<iq type='get' to='streamer.*'><query
  xmlns='http://jabber.org/protocol/bytestreams'/></iq>` → reads `<streamhost host port [ssl|ssl2]>`
  (`SASL:417-541`); Go `discoverStreamHost` (`G:3031-3103`).
- **Relay data path (SS "Switching Server")**: socket ports `SwitchingNonSSLPort` 14135 (plain), `SwitchingPort`
  14122 (TLS), `SSLSwitchingPort` 14118 (full TLS) (`S:65590-65594`, listeners `S:72240-72311`). Go/live
  evidence: relay host/port comes from streamhost list; Go accepts plain SOCKS5 on the advertised port and the
  OM `SSLFileRouter` handshake on 14122 (`G:3270-3366`, `3395-3415`). Handshake (Go `G:3627-3666`; server
  `SSActions.ProcessConnection` `S:68846-68995`):
  1. SOCKS5 greeting `05 01 00`, reply `05 00`.
  2. CONNECT with ATYP=domain carrying routing token: sender registers `sha1(sid+from+to)`; receiver token is
     `hash||<toBare>||<displayName>||<from>||<text>||<origName>||<newHash>||<chatroomBit>||<encKey>||<messageID>`
     (Go `G:3521-3556`). Server splits `||`, pairs both sides by hash (`S:68850-68985`), replies `05 00 ...`.
  3. Raw bytes on paired sockets (no extra framing in plain mode). Encrypted files (`enc` attr not `0`, enckey
     16 bytes) are AES-128-CBC, key constant derived via `raga` and IV=enckey (`G:3357-3380`). SS attaches
     `SyncLog`/profile/calendar/room-profile hooks for `synclog`/`download...` flags (`S:70485-70539`).
  4. Receiver confirms `<iq type='result' ...><query
     xmlns='http://jabber.org/protocol/bytestreams'><streamhost-used jid='...'/></query></iq>`; Go adds `hash`,
     `offline='true'`, `chatroom='1'`, `newhash` (`G:3679-3696`); server
     `ProcessUsedStreamHost`/`SendOfflineFileToLU` (`S:70782-70791`).
- **Offline file accept**: offline SI offer carries `offline='true'` and optionally `userofflinefile='true'`
  (`S:71158-71167`); recipient accepts via the same streamhost flow. Late/rejected: error IQ
  `cancel`/`not-acceptable` with `filekey` (`S:63038-63062`) or `cmd 57` late request (`S:68997-69034`).
- **Group files**: `conference.`/`groupfile.` SI uses `chatroom='1'`/`groupfile='1'`; server rewrites from/to
  and fans streamhosts to occupants (`S:63246-63261`, `14794-14828`, `GroupFileHelper`). Byte-level groupfile
  pairing beyond routing/cancel hooks was not traced (**unknown**).

## 8. Minimal server scope

One process + one store is enough; smallest handler set per client:

(a) Official desktop client — login, DMs, room messages:
1. Stream open/features (`PLAIN`, `register`, `starttls`; post-auth `bind`, `session`), SASL PLAIN decode →
   `ValidateLogin` → `<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl' Detail='65-field blob'/>` (official client requires >=50 fields, `FM:10116-10122`; official server sends 65 fields `0..64`, `S:56858-56921`),
   bind (reply JID + `sid`), session result.
2. Roster result items (`jid`,`name`,`subscription='both'`,`group`,`pk`, optional `hd`/`pmsg`) + result attrs
   (`fullrefresh`, dates); `cmd 46` presence batch; `cmd 44` room list; initial presence + broadcast; `cmd 143`
   GET/ADD; vCard GET/SET.
3. Chat: deliver `type='chat'` to online recipient connections, send `<x><serverdelivered/><id>` to sender, echo
   `<delivered/>`/`<displayed/>`/`<acknowledge/>`/`<acknowledged/>`/`<reacted/>`/`<voted/>`, `<replace>`
   edit/delete, `rid`, `buzz='1'`; store offline messages and replay on `cmd 10` (or on bind `sync`); `cmd 74`
   read sync reply (cmd 89 optional); `cmd 151` DM pin GET/Add and `cmd 142` room pin (+ notify).
4. Rooms: presence join (`<x muc/>`, optional `chatroom='1'`) → occupancy presence broadcasts + occupant list
   (`cmd 112` for minify) + `groupchat` fan-out with own echo; `muc#owner` GET form and SET save + broadcast;
   leave/delete; optional room sync (`mt=15 chatroom='1'` + `cmd 61`), room list `cmd 44`, `cmd 102/114/115`
   only if profile/room photos are wanted.
5. History: `mt=15` log reply (`<message type='chat'>` rows + `cmd 61` end), starred (`mtype='star'` +
   `type='star'` rows + `cmd 61`); persist rows with fields in §5 / OM-STORAGE §3.

(b) Outpost Phoenix Go client (`outpost-phoenix\xmpp.go`, alias `G`):
1. Same stream/SASL/bind/session/roster/presence path; server sends `<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl' Detail=...>` (and `outpost-phoenix\xmpp.go` reads `Detail` first, falling back to chardata).
2. Go expects: roster `<iq>` result, `cmd 46` batch, `cmd 44` room list, `cmd 151` GET reply, `cmd 114`
   room-photo broadcast, `cmd 74/89` replies, `type='star'` rows, room join presence broadcasts, `groupchat`
   messages with `fu`/`rname`/`chatroom`, empty `groupchat` typing echo, `<x>` event children, and SI IQ with
   `<streamhost>`/bytestreams + SOCKS5 relay for files (`G:1151-1600`, `1603-2283`, `2595-2967`, `3031-4260`).
   It sends the same chat/edit/delete/reaction/ack/read-receipt/typing/pin/room-config stanzas documented above
   (`G:2335-2593`, `2385-2439`, `2595-2953`).
3. Minimal Go-compatible server = all of (a) except mail/plugin/calendar/drive/notes/voice/plugin user commands;
   ignore unknown `cmd` silently (official front does; `S:7663-7892` has no default response).

## 9. Unknowns to close with one capture

| Item | Where it bites |
| --- | --- |
| CSV log column order/folder names in `CsvLog.WriteLog` | §5 persistence if logs are imported/exported |
| Groupfile multi-party relay beyond routing/cancel | §7 |
| `cmd 143` GET when no stored settings exists (empty body vs defaults) | §6; official `SC:297-305` resends ADD when `syncdate` empty |
| `<priority>` use server-side | §2; no server read found |
| Offline row deletion/order after `cmd 10` replay (delete method exists `D:14051-14053`) | §3.2 |
| `cmd 112` exact member-list construction | §4.1 (`S:73038-73068`) |
