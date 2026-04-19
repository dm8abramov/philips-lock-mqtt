# Philips Lock MQTT

Local MQTT/TLS probe and relay for a Philips Home Access gateway.

## Known Device

- Gateway IP: `192.168.0.64`
- Gateway MAC: `68:53:77:14:f0:7f`
- Gateway serial number: `2T5C244110330`
- Lock serial number: `61A2243910501`
- Router: Keenetic Giga `192.168.0.1`
- Local Mac: `192.168.0.2`
- Cloud endpoint: `54.189.218.176:48890`
- TLS server name: `mqtt-sea.idlespacetech.com`

## Router DNAT

On Keenetic CLI:

```text
ip static tcp 54.189.218.176 255.255.255.255 48890 192.168.0.2 48890
system configuration save
```

Rollback:

```text
no ip static tcp 54.189.218.176 255.255.255.255 48890 192.168.0.2 48890
system configuration save
```

## Run Relay

Use this mode when the mobile app must keep working through the real cloud:

```sh
cd /Users/daabramov/projects/philips-lock-mqtt
python3 src/tls_mqtt_probe.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --relay-upstream-host 54.189.218.176 \
  --relay-upstream-port 48890 \
  --relay-server-name mqtt-sea.idlespacetech.com \
  --insecure-upstream-tls
```

Less noisy mode for command hunting:

```sh
cd /Users/daabramov/projects/philips-lock-mqtt
python3 src/tls_mqtt_probe.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --relay-upstream-host 54.189.218.176 \
  --relay-upstream-port 48890 \
  --relay-server-name mqtt-sea.idlespacetech.com \
  --insecure-upstream-tls \
  --interesting-only
```

Full payload dump:

```sh
cd /Users/daabramov/projects/philips-lock-mqtt
python3 src/tls_mqtt_probe.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --relay-upstream-host 54.189.218.176 \
  --relay-upstream-port 48890 \
  --relay-server-name mqtt-sea.idlespacetech.com \
  --insecure-upstream-tls \
  --verbose-payloads
```

## Run Fake Broker

This accepts the gateway locally but does not connect to the real cloud:

```sh
cd /Users/daabramov/projects/philips-lock-mqtt
python3 src/tls_mqtt_probe.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890
```

## Captured Topics

- Gateway subscribes: `/orangeiot/2T5C244110330/call`
- Gateway publishes events: `/orangeiot/2T5C244110330/event`
- Gateway publishes replies: `/orangeiot/2T5C244110330/reply`
- Gateway publishes encrypted reports: `/orangeiot/2T5C244110330/encreport`

The topic path segment `2T5C244110330` is the gateway serial number. It also
appears as MQTT username and as `wfId` in JSON payloads.

The value `61A2243910501` is the lock serial number. It appears as `esn` in lock
events and as `sn` in command parameters.

## Remote Unlock Flow

Observed successful remote unlock:

```text
cloud -> gateway /call  func=queryPartsAttr
gateway -> cloud /reply func=queryPartsAttr code=200
cloud -> gateway /call  func=setLockBle encrypt=<base64>
gateway -> cloud /reply func=setLockBle code=200 params={"dooropt":1}
gateway -> cloud /event func=opeBle eventCode=2 eventSource=8 userID=1
gateway -> cloud /event func=opeBle eventCode=1 eventSource=255 userID=255
```

Interpretation:

- `setLockBle` is the real remote control command.
- `dooropt: 1` was the successful remote unlock/open command.
- `eventCode=2 eventSource=8` means app/cloud-originated unlock/open.
- `eventCode=1 eventSource=255` shortly after was observed during auto-close/auto-lock.

More details are in [docs/notes.md](docs/notes.md).

## Replay Experiment

Experimental fake broker for testing whether a previously captured `setLockBle`
command can be replayed without the real cloud:

```sh
cd /Users/daabramov/projects/philips-lock-mqtt
python3 src/replay_unlock_experiment.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890
```

Behavior:

- accepts gateway MQTT/TLS connection;
- responds to CONNECT/SUBSCRIBE/PUBLISH/PING;
- after the gateway subscribes to `/orangeiot/2T5C244110330/call`, sends the
  captured `queryPartsAttr`;
- then sends the captured `setLockBle` with the old encrypted payload.

Variant without the preflight query:

```sh
cd /Users/daabramov/projects/philips-lock-mqtt
python3 src/replay_unlock_experiment.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --skip-query
```

Recommended replay variants:

```sh
# Best next replay test: mimic cloud event responses, wait for query code=200,
# mimic reportRandomCode, and refresh only outer msgId/timestamp while keeping
# old encrypt.
python3 src/replay_unlock_experiment.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --respond-random-code \
  --respond-events \
  --wait-startup-complete \
  --wait-query-reply \
  --fresh-outer
```

Exact captured payload replay, after startup completion:

```sh
python3 src/replay_unlock_experiment.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --respond-random-code \
  --respond-events \
  --wait-startup-complete \
  --wait-query-reply
```

```sh
# Send queryPartsAttr, wait for its reply, then send old setLockBle.
python3 src/replay_unlock_experiment.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --wait-query-reply
```

```sh
# Same, but replace only outer msgId/timestamp. The captured encrypt is unchanged.
python3 src/replay_unlock_experiment.py \
  --cert certs/mqtt.crt \
  --key certs/mqtt.key \
  --port 48890 \
  --wait-query-reply \
  --fresh-outer
```

Use this only when the DNAT rule is active and the gateway is expected to connect
to the local Mac. The experiment intentionally does not modify the working relay
script.
