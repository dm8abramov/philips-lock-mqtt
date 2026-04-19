# Philips Home Access / Lock Gateway Notes

Date: 2026-04-19

## Current summary

We are investigating a Philips Home Access lock/gateway.

Known local network details:

- Gateway IP: `192.168.0.64`
- Gateway MAC: `68:53:77:14:f0:7f`
- Gateway serial number: `2T5C244110330`
- Lock serial number: `61A2243910501`
- MAC vendor/OUI: `Bouffalo Lab (Nanjing)`
- Router: Keenetic Giga at `192.168.0.1`
- Mac/laptop: `192.168.0.2`

The gateway has no useful open TCP services on LAN. It appears to work via
outbound cloud MQTT/TLS only.

## Cloud endpoint

Packet capture showed the gateway connecting to:

- `54.189.218.176:48890`
- TLS certificate identity: `mqtt-sea.idlespacetech.com`
- Certificate organization: `Idlespacetech`

The traffic is MQTT over TLS on a non-standard port.

## Router DNAT setup

Keenetic SSH was initially unavailable, but Telnet worked. Firmware:

- KeeneticOS: `5.00.C.8.0-1`
- Device: `Keenetic Giga (KN-1012)`

Important: Keenetic `ip nat` is not the right command for this case. Static
DNAT/port mapping is configured with `ip static`.

Working DNAT rule:

```text
ip static tcp 54.189.218.176 255.255.255.255 48890 192.168.0.2 48890
system configuration save
```

Meaning:

- Original destination: `54.189.218.176:48890/tcp`
- New destination: `192.168.0.2:48890/tcp`

Rollback:

```text
no ip static tcp 54.189.218.176 255.255.255.255 48890 192.168.0.2 48890
system configuration save
```

Note: this rule does not filter by source IP. It redirects all LAN traffic to
`54.189.218.176:48890`, but in practice this is expected to be only the gateway.

## Local TLS/MQTT probe

Probe path:

```text
/Users/daabramov/projects/lock-gateway-probe/tls_mqtt_probe.py
```

Start command:

```sh
cd /Users/daabramov/projects
python3 lock-gateway-probe/tls_mqtt_probe.py \
  --cert lock-gateway-probe/mqtt.crt \
  --key lock-gateway-probe/mqtt.key \
  --port 48890
```

The probe sends MQTT `CONNACK`, `SUBACK`, `PUBACK`, and `PINGRESP`. It logs
CONNECT, SUBSCRIBE, PUBLISH, plaintext JSON, and ASCII-hex encrypted payloads.
Default output is compact. Add `--verbose-payloads` only when full payload hex,
text, and encrypted 16-byte blocks are needed.

Add `--interesting-only` in relay mode to suppress routine `PUBACK`, `PING`,
status sync, and `eventResponse` chatter. This is useful when looking for real
cloud commands sent to `/call`.

Fake broker mode:

```sh
cd /Users/daabramov/projects
python3 lock-gateway-probe/tls_mqtt_probe.py \
  --cert lock-gateway-probe/mqtt.crt \
  --key lock-gateway-probe/mqtt.key \
  --port 48890
```

Relay mode, used when the mobile app must still control the gateway through the
real cloud:

```sh
cd /Users/daabramov/projects
python3 lock-gateway-probe/tls_mqtt_probe.py \
  --cert lock-gateway-probe/mqtt.crt \
  --key lock-gateway-probe/mqtt.key \
  --port 48890 \
  --relay-upstream-host 54.189.218.176 \
  --relay-upstream-port 48890 \
  --relay-server-name mqtt-sea.idlespacetech.com \
  --insecure-upstream-tls
```

`--insecure-upstream-tls` is required because the real server certificate chains
to a private Idlespacetech CA that Python does not trust.

The gateway accepted a self-signed TLS certificate for
`CN=mqtt-sea.idlespacetech.com`. No effective CA validation/certificate pinning
was observed for this MQTT connection.

## MQTT findings

Observed MQTT CONNECT:

- Protocol: MQTT 3.1.1 / level `4`
- TLS: TLS 1.2, `ECDHE-RSA-AES256-GCM-SHA384`
- Client ID: `wf:2T5C244110330`
- Username: `2T5C244110330`
- Password: empty
- Keepalive: `60`

`2T5C244110330` is the gateway serial number. It is used as MQTT username, in
topics, and as `wfId` in JSON payloads.

`61A2243910501` is the lock serial number. It is used as `esn` in lock/gateway
events and as `sn` in command parameters such as `queryPartsAttr`.

Gateway subscribes to command topic:

```text
/orangeiot/2T5C244110330/call
```

Gateway publishes encrypted reports:

```text
/orangeiot/2T5C244110330/encreport
```

Details:

- QoS: `1`
- Payload is ASCII hex.
- Hex-decoded payload is usually `224` bytes.
- Repeated aligned 16-byte blocks appear across reports, suggesting AES-ECB or
  independently encrypted 16-byte fields rather than normal random-IV
  CBC/CTR/GCM.
- Reports arrive roughly every 3 seconds while connected.

Gateway also publishes plaintext events:

```text
/orangeiot/2T5C244110330/event
```

Example plaintext event:

```json
{"func":"checkParts","eventparams":[{"esn":"61A2243910501"}],"msgtype":"event","devtype":"gateway","eventtype":"gwBleEvent","msgId":456,"wfId":"2T5C244110330","timestamp":"1776554120"}
```

Observed in relay mode after app/device activity:

```json
{"func":"opeBle","esn":"61A2243910501","eventparams":{"eventType":1,"eventSource":4,"eventCode":2,"userID":1,"appID":0},"msgtype":"event","devtype":"gateway","eventtype":"gwBleEvent","wfId":"2T5C244110330"}
```

Then status events showed:

```json
{"func":"bleAction","eventparams":{"openStatus":1,"power":24,"partsState":1,"timeZone":"+03:00"}}
```

Confirmed context from user: this was a manual physical unlock/open action, not
a remote app command. Therefore `opeBle` with `eventCode: 2` plus following
`openStatus: 1` is a lock-originated operation/status report for manual opening.

Observed successful remote unlock from the mobile app:

```text
cloud -> gateway /call func=queryPartsAttr
gateway -> cloud /reply func=queryPartsAttr
cloud -> gateway /call func=setLockBle
gateway -> cloud /reply func=setLockBle
gateway -> cloud /event func=opeBle eventCode=2 eventSource=8 userID=1
gateway -> cloud /event func=opeBle eventCode=1 eventSource=255 userID=255
```

Full relevant compact log:

```text
[02:40:54] cloud -> gateway PUBLISH topic=/orangeiot/2T5C244110330/call qos=0 json func=queryPartsAttr msgId=1156389174 timestamp=1776555654 wfId=2T5C244110330
[02:40:54] gateway -> cloud PUBLISH topic=/orangeiot/2T5C244110330/reply qos=1 id=11 json msgtype=response func=queryPartsAttr msgId=1156389174 timestamp=1776555654 wfId=2T5C244110330
[02:41:08] cloud -> gateway PUBLISH topic=/orangeiot/2T5C244110330/call qos=0 json func=setLockBle msgId=612795191 timestamp=1776555668 wfId=2T5C244110330
[02:41:08] gateway -> cloud PUBLISH topic=/orangeiot/2T5C244110330/reply qos=1 id=12 json msgtype=response func=setLockBle msgId=612795191 timestamp=1776555668 esn=61A2243910501 wfId=2T5C244110330
[02:41:09] gateway -> cloud PUBLISH topic=/orangeiot/2T5C244110330/event qos=0 json msgtype=event func=opeBle eventtype=gwBleEvent msgId=605 timestamp=1776555668 esn=61A2243910501 wfId=2T5C244110330 eventparams={"appID": 0, "eventCode": 2, "eventSource": 8, "eventType": 1, "userID": 1}
[02:41:14] gateway -> cloud PUBLISH topic=/orangeiot/2T5C244110330/event qos=0 json msgtype=event func=opeBle eventtype=gwBleEvent msgId=609 timestamp=1776555672 esn=61A2243910501 wfId=2T5C244110330 eventparams={"appID": 0, "eventCode": 1, "eventSource": 255, "eventType": 1, "userID": 255}
```

Current interpretation:

- `queryPartsAttr` is a preflight/status query before remote control.
- `setLockBle` is the cloud command used for remote lock/unlock via gateway BLE.
- Successful remote unlock is followed by `opeBle eventCode=2 eventSource=8`.
- Manual physical open was previously `opeBle eventCode=2 eventSource=4`.
- `eventCode=1 eventSource=255 userID=255` happened a few seconds later and may
  be auto-lock/lock-state transition/system action; confirm with another run.

Observed full remote unlock payload from `log.txt`:

```json
{
  "func": "setLockBle",
  "userId": "6839a614949c5e2129e1f118",
  "msgId": "1354185607",
  "wfId": "2T5C244110330",
  "versionType": "",
  "tenant": null,
  "timestamp": "1776555960",
  "encrypt": "D2w4uVJ4wdbuM3lk8TgI3wS50ABXVhPwfs6PytS04lJMk7Gc10jmgcxHEzpJgA9XK6+5nlerzBVGqPjFP7d4rMRfX0DqjEjassqkmbwMPtWZQl+hde+SwbBaSegNiVHxDoanet8iG/wqB4h2A4RJuhnJOZVNUO5vSaMed2dHE5VK1OKvtYmIxiZmmN7mgnZyxt6092HPrMzN0V1LwsPfJh3snKLQ5pIHx2uw7uWs4/injaXdni6IBFd6eayP2UlSi4KXmZoSwu1xFeQcpFEJ1JeqT0vhuSeFfFq2gn2XvMV6EP8Zjh6EfoxvJxEU8nAw",
  "clientId": "app:6839a614949c5e2129e1f118"
}
```

The gateway response exposed the decrypted/semantic command parameter:

```json
{"func":"setLockBle","code":200,"esn":"61A2243910501","params":{"dooropt":1},"msgtype":"response","wfId":"2T5C244110330"}
```

So `dooropt: 1` corresponds to the successful remote unlock/open command in this
run. The `encrypt` field is base64 and decoded to 240 bytes.

Fresh successful remote unlock captured at `2026-04-19 11:23`:

```json
{
  "func": "setLockBle",
  "userId": "6839a614949c5e2129e1f118",
  "msgId": "597740154",
  "wfId": "2T5C244110330",
  "versionType": "",
  "tenant": null,
  "timestamp": "1776586992",
  "encrypt": "D2w4uVJ4wdbuM3lk8TgI345qwo/O1JGUL0TMsNGx4WI4m0hSBhl/6ILWB2jhrGBNFCCjcpkl3jr3beBs6xqAhNt5/rbZQ9F2YGJaCY6gt5bJY7z/TM7dYJ8hJvlaXomaJxpdXxs3ewQfOi2EEbWi6JuPxqNCn1Ru21t4CHObZPHbzgCi2Qleh7T5y+Sz1d5aeEz428ilJ+kx13HT54Q0XwvkM0ufvtB7oqwVSrDhCB4/+4SRw863tHroR6TRbDDyqkdGrF5Eoqw5b7ZvvU6YgKEwAbNgGMet1WKIjAXUaqKPuvrAhlEk+SdmdB4Z4wqC",
  "clientId": "app:6839a614949c5e2129e1f118"
}
```

The gateway replied:

```json
{"msgId":597740154,"userId":"6839a614949c5e2129e1f118","func":"setLockBle","code":200,"esn":"61A2243910501","params":{"dooropt":1},"msgtype":"response","wfId":"2T5C244110330","timestamp":"1776586992"}
```

Block comparison between the older successful `setLockBle.encrypt` and this
fresh one:

- Both base64 strings decode to exactly `240` bytes, i.e. `15` 16-byte blocks.
- Block `0` is identical in both commands:
  `0f6c38b95278c1d6ee337964f13808df`.
- Blocks `1..14` all differ.

This does not look like whole-message random-IV CBC, because the first 16-byte
block would normally vary. Current stronger hypothesis: the command is a
deterministically encrypted block protocol, likely AES-family, with a stable
first plaintext/header block and per-command freshness in later blocks.

Fresh `/encreport` after the `11:22` reconnect:

```text
334aead9ba2da3b41f0937076d1fd5659ee7b9b59ac6b86928bd3612eada1ace933afdae1869da67b7df66e930e5251787d2577bcd0cbe0c4b73c475e5939980283cf4fe2f5b86fa5fd812aa8494b01f2d59509a6ade56c6640067ac515e4799ee4ef33dae94049b2e0c734cae472ca9b99ec02b8aeb5686d4ab97f508fa81512cc8680acd9f3def8a25ba668198afacb690355ea2afa1a8dd6171096abef4cdc4e53838ea090b2b30e71a27d7817a8464ad5c3f5f64d60b8eeb19b857fc23a5fec0e6eb4668405f9af45ad0796ca5b747fd9f7274fff7019cf6140815e26980
```

Compared to older `/encreport` samples, blocks `0..2` stayed identical:

```text
334aead9ba2da3b41f0937076d1fd565
9ee7b9b59ac6b86928bd3612eada1ace
933afdae1869da67b7df66e930e52517
```

The rest changed. This again suggests independently encrypted fixed-size
fields, not a single random-IV stream over the whole report.

Additional live run at `2026-04-19 11:29` captured four more successful
`setLockBle` commands, all returning `params: {"dooropt": 1}`:

```text
msgId=1229491544 timestamp=1776587345 group=A
msgId=1548913682 timestamp=1776587373 group=A
msgId=918290778  timestamp=1776587393 group=B
msgId=369745899  timestamp=1776587404 group=B
```

Across six known `setLockBle.encrypt` samples:

```text
block 00 unique=1/6
block 01 unique=6/6
block 02 unique=6/6
block 03 unique=2/6
block 04 unique=2/6
block 05 unique=2/6
block 06 unique=2/6
block 07 unique=6/6
block 08 unique=2/6
block 09 unique=2/6
block 10 unique=2/6
block 11 unique=2/6
block 12 unique=2/6
block 13 unique=2/6
block 14 unique=6/6
```

This is much stronger evidence against CBC/CTR/GCM over the whole message:
blocks after changed earlier blocks still repeat exactly across commands.
The command body appears block-addressable. Current model:

- block `00`: stable protocol/header block;
- blocks `01`, `02`, `07`, `14`: per-command changing material, likely
  timestamp/counter/nonce/check/signature;
- blocks `03..06` and `08..13`: stable encrypted command body blocks, observed
  as two reusable groups (`A` and `B`) even though the semantic reply is
  `dooropt: 1` in both groups.

Helper script for this analysis:

```sh
python3 src/analyze_setlock_blocks.py docs/notes.md logs/live-relay-current.log
```

Observed timing in `log.txt`:

- `02:46:00` cloud sent `queryPartsAttr`.
- `02:46:00` gateway replied `code:200`.
- `02:46:00` cloud sent `setLockBle` with encrypted payload.
- `02:46:01` gateway replied `code:200`, `params: {"dooropt":1}`.
- `02:46:02` gateway emitted `opeBle eventCode=2 eventSource=8 userID=1`.
- `02:46:02` status showed `openStatus=2`.
- `02:46:07` gateway emitted `opeBle eventCode=1 eventSource=255 userID=255`.
- `02:46:07` status showed `openStatus=1`.

This confirms the user's report: remote unlock succeeded and then the lock
auto-closed/auto-locked shortly after.

Replay experiment status:

- Fake broker without startup cloud responses produced `queryPartsAttr code=201`.
- Adding `reportRandomCode` and event responses was still too early if replay
  was sent before startup sync completed.
- Waiting for startup `keyListBle` with `eventparams.c` made
  `queryPartsAttr code=200`.
- With `--fresh-outer`, replay then sent old `setLockBle.encrypt` but changed
  outer `msgId`/`timestamp`; gateway did not emit `setLockBle` reply or
  `opeBle eventCode=2`.

Next replay check: run the same startup-complete flow without `--fresh-outer`,
so the exact captured outer `msgId`/`timestamp` and captured `encrypt` are sent
together. If that still fails, simple replay is very likely blocked by
nonce/session/time data inside `encrypt`.

## What we know

- Local MQTT MITM works.
- The gateway can be kept connected by responding correctly to MQTT control
  packets.
- The gateway command topic is known.
- Some gateway data is plaintext JSON.
- Status/report data is encrypted but has a block structure.

## What we still want to learn

- How to decrypt `/orangeiot/2T5C244110330/encreport`.
- What payloads the cloud sends to `/orangeiot/2T5C244110330/call`.
- What lock/unlock/status commands look like.
- Where the encryption key comes from: APK, gateway firmware, cloud response, or
  derivation from identifiers such as gateway serial number / `wfId` / `esn`.
- Whether the lock can be controlled locally without the vendor cloud.

## Next useful experiment

Keep DNAT and the local probe running, then open the Philips Home Access mobile
app and perform one clear action at a time:

- open device screen;
- refresh status;
- trigger a safe action;
- only later, test lock/unlock if safe.

Watch for messages sent to:

```text
/orangeiot/2T5C244110330/call
```

If `/call` is plaintext JSON, local control is likely straightforward. If it is
encrypted, inspect the APK for the crypto algorithm and key derivation.

## APK notes kept for later

Analyzed file:

- `Philips+Home+Access_4.12.1_apkcombo.com.xapk`
- Package: `com.conex.philips`
- Version analyzed: `4.12.1`

Decompiled with `jadx` into:

```text
/Users/daabramov/projects/philips-lock-mqtt/apk-analysis/jadx
```

`assets/index.android.bundle` was also searched for the same MQTT/API strings;
no relevant hits were found. The relevant logic is in Java/Kotlin decompiled
code, not in the React Native bundle.

Useful strings/endpoints found:

- `SendWifi`
- `NetworkSetup`
- `xMP2P_CMD_WIFI_CONFIG`
- `xMP2P_CMD_GET_WIFILIST`
- `xMP2P_CMD_CTRL_MQTT`
- `https://app.cone-x.com:8090/`
- `tcp://mqtt-sg-app.cone-x.com:5883`
- `tcp://mqtt.idlespacetech.com:28883`
- `philips-home-access.appspot.com`
- `reportRandomCode`
- `queryPartsAttr`
- `setLockBle`

HTTP API path used by the app for remote open/close:

- Open: `POST https://api.idlespacetech.com:443/v3/device/open-device`
- Close: `POST https://api.idlespacetech.com:443/v3/device/close-device`

Relevant decompiled chain:

- `DeviceDetailActivity.C4(...)` and `PhilipsDeviceDetailActivity.x4(...)`
  call `fc7.C(wifiID, doorOpt, num)`.
- `fc7.C(...)` builds `SetLockOpenCloseReq` with:
  - `esn`: gateway serial number / Wi-Fi device id
  - `userNumberId`: numeric user id, observed app path used `0`
- If `dooropt == 1`, it calls `nb5.t0().C2(...)`.
- Otherwise it calls `nb5.t0().z2(...)`.
- `nb5.C2(...)` maps to Retrofit method `c90.A1(...)`.
- `c90.A1(...)` is annotated as `/v3/device/open-device`.
- `nb5.z2(...)` maps to Retrofit method `c90.t2(...)`.
- `c90.t2(...)` is annotated as `/v3/device/close-device`.

Important implication: for this device/app path, the mobile app does not build
the MQTT `setLockBle` payload directly. The app sends an encrypted HTTP request
to the vendor API. The vendor backend then publishes MQTT:

```text
queryPartsAttr -> setLockBle
```

HTTP request encryption/signing:

- Retrofit methods use the pseudo-header `encrypt_data`.
- Interceptor `ho1` removes/uses that header.
- It adds `reqTime`, sorts JSON keys recursively, signs the sorted JSON with
  RSA/SHA256 using an embedded private key, then wraps the final JSON as:

```json
{"encryptData":"<rsa-public-key-encrypted-json>"}
```

HTTP headers added by the interceptor include:

- `k-tenant: philips`
- `k-version: ""`
- `k-signv: 1.0.0`
- `k-language: <app language>`
- `User-Agent: System: Android ...`

Observed embedded API host constants:

- `nb5.m = https://api.idlespacetech.com:443`
- `nb5.n = https://things.idlespacetech.com`

Old/plain app MQTT code also exists, but it appears to be for other paths or
older models:

- `cr6.x = "setLock"`
- `cr6.S = "setLockBle"`
- `WifiLockDoorOptPublishBean` has `params.dooropt`.
- `fc7.g(byte[] pwd, Object src)` serializes JSON and encrypts it with
  `AES/ECB/PKCS5Padding`, key `pwd`, then base64-encodes it.

This old MQTT `setLock` path is not the same as the observed cloud command:

- Old app MQTT topic style: `/<userId>/rpc/call`
- Observed gateway topic style: `/orangeiot/<gatewaySN>/call`
- Observed command function: `setLockBle`
- Observed encrypted field: JSON property `encrypt`, base64, 240 bytes decoded.

APK crypto helpers worth revisiting:

- `fc7.g(...)`: JSON -> AES/ECB/PKCS5Padding -> base64
- `fu3`: AES/ECB/NoPadding helper, includes `old encrypt error`
- `s11`: hard-coded list of ten 16-byte AES keys used in BLE/protocol helpers
- `x10`: AES/CBC/PKCS5Padding helper for HTTP/security wrappers
- `eb5`: embedded RSA keys and HTTP sign/encrypt helpers

Current APK conclusion:

- The APK explains why changing only outer MQTT `msgId/timestamp` does not make
  replay valid: the real command probably carries its own encrypted command
  body generated server-side, not by the app at MQTT level.
- For local control we likely need either:
  - reproduce the server-side `setLockBle.encrypt` algorithm/key material; or
  - call the same vendor HTTP API and let cloud generate `setLockBle`; or
  - extract enough local device secrets to build an equivalent command.

Likely model:

- Lock itself likely uses BLE.
- Gateway bridges BLE lock traffic to cloud MQTT/TLS.
