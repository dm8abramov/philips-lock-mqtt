# Protocol investigation

Historical observations from April 2026. Debugging tools have been removed;
current usage is documented in [README](../README.md). Paths to old captures
are relative to the project root.

## Known Device

- Lock model: Philips EasyKey DDL610-5HBS
- Gateway model: Philips DDL205
- Gateway IP: `192.168.0.64`
- Gateway MAC: `68:53:77:14:f0:7f`
- Gateway serial number: `2T5C244110330`
- Lock serial number: `61A2243910501`
- MAC vendor/OUI: `Bouffalo Lab (Nanjing)`
- Router: Keenetic Giga `192.168.0.1`
- Local Mac: `192.168.0.2`
- Cloud endpoint: `54.189.218.176:48890`
- TLS server name: `mqtt-sea.idlespacetech.com`

The gateway has no useful open TCP services on LAN. It appears to work via
outbound MQTT over TLS only. Packet capture showed TLS certificate organization
`Idlespacetech`.

Cloud `wifiList` metadata confirms two related devices:

- Lock entry: `wifiSN=61A2243910501`, `productModel=DDL610-5HBS`,
  `deviceType=LOCK`, internal model `B6100`, BLE MAC `C071AA10039E`,
  software `V1.43.007`, firmware `V1.43.008`, `masterSn=2T5C244110330`.
- Gateway entry: `wifiSN=2T5C244110330`, `productModel=DDL205`,
  `deviceType=GATEWAY`, internal model `SGAHA-2T5`, MAC
  `68:53:77:14:F0:7F`, BLE MAC `68537714F080`, gateway version `V1.02.011`,
  IP `192.168.0.64`.
- Both records use tenant `philips`, data center `north-america`, timezone
  `Europe/Moscow`, app/user numeric id `0`, and report `online=1`.
- The lock record includes status fields such as `power=24`, `openStatus=1`,
  `magneticStatus=2`, `partsState=1`, `gwLedStatus=1`, and `gwPowerStatus=1`.
- The response also contains sensitive account and credential-like fields
  (`adminName`, `uid`, `adminPwd`, `password1`, `password2`); do not commit raw
  values for those fields.

The full raw cloud response is kept locally in
`private/cloud-wifilist-sensitive.json`. The `private/` directory is ignored by
Git and is intended for sensitive dumps only.

## Captured Topics

Observed MQTT CONNECT:

- Protocol: MQTT 3.1.1 / level `4`
- TLS: TLS 1.2, `ECDHE-RSA-AES256-GCM-SHA384`
- Client ID: `wf:2T5C244110330`
- Username: `2T5C244110330`
- Password: empty
- Keepalive: `60`

- Gateway subscribes: `/orangeiot/2T5C244110330/call`
- Gateway publishes events: `/orangeiot/2T5C244110330/event`
- Gateway publishes replies: `/orangeiot/2T5C244110330/reply`
- Gateway publishes encrypted reports: `/orangeiot/2T5C244110330/encreport`

The topic path segment `2T5C244110330` is the gateway serial number. It also
appears as MQTT username and as `wfId` in JSON payloads.

The value `61A2243910501` is the lock serial number. It appears as `esn` in lock
events and as `sn` in command parameters.

`/encreport` details:

- QoS is `1`.
- Payload is ASCII hex.
- Hex-decoded payload is usually `224` bytes.
- Reports arrive roughly every 3 seconds while connected.
- Payload decrypts with AES-128-ECB using the same gateway key as
  `setLockBle.encrypt`: cloud metadata `password1 + password2`, interpreted as
  hex bytes from `private/cloud-wifilist-sensitive.json`.
- The observed startup report decrypts to an `encryptevent` JSON payload with
  `func=reportRandomCode` and `eventparams.randomCode`.

Example plaintext event:

```json
{"func":"checkParts","eventparams":[{"esn":"61A2243910501"}],"msgtype":"event","devtype":"gateway","eventtype":"gwBleEvent","msgId":456,"wfId":"2T5C244110330","timestamp":"1776554120"}
```

## Remote Unlock Flow

Observed successful remote unlock over MQTT:

```text
cloud -> gateway /call  func=queryPartsAttr
gateway -> cloud /reply func=queryPartsAttr code=200
cloud -> gateway /call  func=setLockBle encrypt=<base64>
gateway -> cloud /reply func=setLockBle code=200 params={"dooropt":1}
gateway -> cloud /event func=opeBle eventCode=2 eventSource=8 userID=1
gateway -> cloud /event func=opeBle eventCode=1 eventSource=255 userID=255
```

Interpretation:

- `queryPartsAttr` is a preflight/status query before remote control.
- `setLockBle` is the real remote control command.
- `dooropt: 1` is the successful remote unlock/open command.
- `eventCode=2 eventSource=8` means app/cloud-originated unlock/open.
- `eventCode=2 eventSource=4` was observed for manual physical unlock/open.
- `eventCode=1 eventSource=255` shortly after was observed during auto-close or
  auto-lock.

Gateway responses expose the semantic command parameter:

```json
{"func":"setLockBle","code":200,"esn":"61A2243910501","params":{"dooropt":1},"msgtype":"response","wfId":"2T5C244110330"}
```

MQTT `setLockBle.encrypt` is base64 over `240` encrypted bytes. It decrypts with
AES-128-ECB. The key is the gateway cloud metadata `password1 + password2`,
interpreted as hex bytes, from `private/cloud-wifilist-sensitive.json`.
The decrypted payload is JSON:

```json
{
  "msgtype": "request",
  "func": "setLockBle",
  "params": {
    "dooropt": 1,
    "userNumberId": null,
    "offlinePwd": "<sensitive one-time code>"
  },
  "userId": "<app uid>",
  "wfId": "2T5C244110330",
  "esn": "61A2243910501",
  "timestamp": "<unix timestamp>"
}
```

The phone-to-cloud HTTP request is a separate encrypted layer:

```text
POST https://api.idlespacetech.com/v3/gateway/set-lock-open
body: {"encryptData":"<base64>"}
```

Captured HTTP `encryptData` values decode to `384` bytes and do not share
16-byte blocks with MQTT `setLockBle.encrypt`. The backend appears to decrypt
the app request and generate the MQTT command for the gateway.

## Observed Lock and Gateway Events

From `logs/tls-mqtt-relay-20260419-162059.log`:

| Action | MQTT events |
| --- | --- |
| Open lock page in app | `cloud -> gateway /call func=queryPartsAttr`; `gateway -> cloud /reply func=queryPartsAttr`; `gateway -> cloud /event func=bleAction openStatus=1 power=24 ...` |
| Open from app | `cloud -> gateway /call func=setLockBle`; `gateway -> cloud /reply func=setLockBle`; `gateway -> cloud /event func=opeBle eventType=1 eventSource=8 eventCode=2 userID=1`; `gateway -> cloud /event func=bleAction openStatus=2` |
| Auto close/lock after open | `gateway -> cloud /event func=opeBle eventType=1 eventSource=255 eventCode=1 userID=255`; `gateway -> cloud /event func=bleAction openStatus=1` |
| Open with fingerprint | `gateway -> cloud /event func=opeBle eventType=1 eventSource=4 eventCode=2 userID=1`; `gateway -> cloud /event func=bleAction openStatus=2` |
| Doorbell | `gateway -> cloud /event func=opeBle eventType=1 eventSource=255 eventCode=32 userID=255` |
| Alarm after invalid fingerprints / blocked state | `gateway -> cloud /event func=alarmBle alarmCode=1 clusterID=257`; `gateway -> cloud /event func=opeBle eventType=3 eventSource=255 eventCode=1 userID=255` |
| Gateway button | `gateway -> cloud /event func=opeRecord eventType=5 eventSource=255 eventCode=2 userID=255`; `gateway -> cloud /event func=gwInf powerStatus=0` |

Correction (2026-10-25): the previous interpretation swapped doorbell and invalid
fingerprints. A physical doorbell press reported by the user produced type 1 /
source 255 / code 32 / user 255 / app 0. This agrees with the original action
sequence below and `logs/tls-mqtt-relay-20260419-162059.log`: code 32 arrives at
16:24:21 (line 74), followed by the alarm pair at 16:24:32 (lines 84–85), after
repeated invalid fingerprints. These are observations for this device, not an
official exhaustive protocol specification. The alarm pair does not establish
the number of failed attempts, the lockout duration or all possible alarm causes.

`opeRecordBle.eventparams` is base64 over compact 9-byte records:
`eventType eventSource eventCode userID appID timestamp_be32`.

## Gateway outlet (2026-10-25)

The user initially observed that the physical button seemed to switch the outlet
and LED, then confirmed on 2026-10-25 that the outlet operates as interpreted below.
After a press, `gwInf.powerStatus=0` was received while the gateway remained
connected and answered lock status requests. `ledStatus=1` was reported alongside
`powerStatus=0`, so these fields must not be treated as interchangeable.
The button itself is labelled neutrally in the journal: its archived type 5 /
code 2 record does not establish the current outlet state or toggle direction.

The UI interprets `powerStatus` 0/1 as outlet off/on. This mapping is confirmed by
the user's physical check on this gateway; other values remain unknown. This
confirmation does not establish the meaning of `ledStatus` or a remote control
command. Only fresh `gwInf` power fields update the outlet report time.
Partial gateway reports preserve the last value; new sessions clear it.

No outlet write command was found in the saved MQTT captures. The user also
reports that the Philips app has no outlet switch, only the hardware button.
The public [Philips Home Access research map](https://github.com/rsheptolut/philips-home-access/blob/main/research/FINDINGS.md)
does not document a gateway outlet MQTT command either. This does not prove that
firmware cannot support one. No guessed command is sent or exposed in the UI.

## Current Knowledge Gaps

What we know:

- Local MQTT MITM works.
- The gateway can be kept connected by responding correctly to MQTT control
  packets.
- The gateway command topic is known.
- MQTT `setLockBle.encrypt` can be decrypted and re-encrypted locally with the
  gateway `password1 + password2` AES-128-ECB key.
- MQTT `/encreport` can be decrypted with the same gateway key. The observed
  startup report is `func=reportRandomCode` and carries
  `eventparams.randomCode`.
- In real cloud sessions, the cloud acknowledges `reportRandomCode` using the
  same `msgId` as the encrypted event and an empty `eventparams` object.
- The same observed `randomCode` appeared in multiple sessions with different
  `offlinePwd` values, and one `offlinePwd` was accepted twice in one session.
  `offlinePwd` is derived from `gatewaySN + randomCode + floor(timestamp / 20)`,
  uppercased, SHA-256 hashed, first four digest bytes interpreted little-endian,
  modulo `1000000`, zero-padded to six digits.
- Delaying a real `setLockBle` by 5s and 10s still succeeded, while 30s/60s
  delay captures did not show a successful gateway reply. The command or
  `offlinePwd` likely has a short TTL on the order of tens of seconds.
- `queryPartsAttr` is emitted when the app opens the lock detail page and causes
  the gateway to publish plaintext `bleAction` status fields such as
  `openStatus`, `power`, `autoLockTime`, and bell/disturb settings.
- `opeBle` and `opeRecordBle` operation events identify open/close/alarm/error
  events using `eventType`, `eventSource`, and `eventCode`. `opeRecordBle`
  stores compact base64 records with 9-byte entries.
- Gateway button/power state is visible through `opeRecord` and `gwInf`, with
  `powerStatus=0` after the gateway power button was pressed.
- Some gateway data is plaintext JSON.

What we still want to learn:

- Whether close/lock uses the same `setLockBle` shape with a different
  `dooropt`.
- How the phone-to-cloud `encryptData` envelope is generated.

## APK Notes

Analyzed file:

- `Philips+Home+Access_4.12.1_apkcombo.com.xapk`
- Package: `com.conex.philips`
- Version analyzed: `4.12.1`
- Decompiled path: `apk-analysis/jadx`

`assets/index.android.bundle` was searched for the same MQTT/API strings; no
relevant hits were found. The relevant logic is in Java/Kotlin decompiled code,
not in the React Native bundle.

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

HTTP API paths observed/found for remote open/close:

- iOS observed open path: `POST https://api.idlespacetech.com:443/v3/gateway/set-lock-open`
- Open: `POST https://api.idlespacetech.com:443/v3/device/open-device`
- Close: `POST https://api.idlespacetech.com:443/v3/device/close-device`

Relevant decompiled chain:

- `DeviceDetailActivity.C4(...)` and `PhilipsDeviceDetailActivity.x4(...)` call
  `fc7.C(wifiID, doorOpt, num)`.
- `fc7.C(...)` builds `SetLockOpenCloseReq` with `esn` as gateway serial number
  / Wi-Fi device id and `userNumberId`; observed app path used `0`.
- If `dooropt == 1`, it calls `nb5.t0().C2(...)`; otherwise it calls
  `nb5.t0().z2(...)`.
- `nb5.C2(...)` maps to Retrofit method `c90.A1(...)`.
- `c90.A1(...)` is annotated as `/v3/device/open-device`.

## Local unlock validation

Confirmed successful local unlock on 2026-04-19 with the real cloud disconnected:
the local broker generated a fresh offline password, received `setLockBle code=200`,
observed `opeBle eventSource=8 eventCode=2`, and the lock opened. The flow acknowledges
`reportRandomCode` using its message ID, waits for startup `keyListBle` with `c`,
queries `queryPartsAttr`, then sends the freshly encrypted `setLockBle`.

Readiness correction (2026-10-25): waiting for `keyListBle.c` was an experimental
sequence marker, not a demonstrated protocol requirement. After reconnect, the
gateway can continue publishing lock events and status without sending access
lists. In `logs/remote-unlock-full.log`, `queryPartsAttr` already succeeds at
02:46:00, before `keyListBle.c` at 02:46:04. The UI now allows status queries as
soon as the gateway subscribes to the command topic. Unlock additionally requires
the current connection's acknowledged `reportRandomCode`, followed by a successful
status preflight. Access-list synchronization is informational and never substitutes
for the current random code; it is not required for readiness.

After deploying this correction on 2026-10-25, the gateway reconnected, supplied
the current random code, and answered the local status query successfully. The
UI showed both controls enabled, `openStatus=1` and battery 84%. No physical
unlock was issued during this recovery check.

## Capture action sequence

The capture `logs/tls-mqtt-relay-20260419-162059.log` recorded these actions in order:

1. Open the lock page in the app.
2. Unlock through the app.
3. Unlock with a fingerprint.
4. Ring the doorbell.
5. Enter invalid fingerprints repeatedly until blocked.
6. Press the gateway power button.
