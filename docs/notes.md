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

Likely model:

- Lock itself likely uses BLE.
- Gateway bridges BLE lock traffic to cloud MQTT/TLS.
