# Repository Guidelines

## Project Structure & Module Organization

This repository contains Python tools for probing, relaying, and replaying MQTT/TLS traffic from a Philips Home Access gateway.

- `src/` contains executable Python scripts. Main entry points are `tls_mqtt_probe.py`, `capture_delay_mitm.py`, and `replay_unlock_experiment.py`.
- `scripts/` contains local helper scripts, currently `generate-cert.sh`.
- `certs/` stores the local TLS certificate and key used by the probe.
- `README.md` is the canonical place for run instructions, investigation notes, and protocol observations.
- `logs/` is for captured runtime logs. Most logs are ignored by Git; keep committed samples intentional.
- `requirements.txt` documents that the project currently has no third-party Python dependencies.

## Build, Test, and Development Commands

- `python3 -m py_compile src/*.py` checks all Python files for syntax errors.
- `sh scripts/generate-cert.sh` creates `certs/mqtt.crt` and `certs/mqtt.key` for local TLS interception.
- Run the relay with logging:

```sh
mkdir -p logs
LOG="logs/tls-mqtt-relay-$(date +%Y%m%d-%H%M%S).log"
python3 src/tls_mqtt_probe.py --cert certs/mqtt.crt --key certs/mqtt.key --port 48890 \
  --relay-upstream-host 54.189.218.176 --relay-upstream-port 48890 \
  --relay-server-name mqtt-sea.idlespacetech.com --insecure-upstream-tls 2>&1 | tee "$LOG"
```

Use the full command variants in `README.md` for fake broker, verbose relay, and replay experiments.

## Coding Style & Naming Conventions

Use Python 3 standard-library APIs only unless a dependency is clearly justified and added to `requirements.txt`. Follow the existing style: 4-space indentation, `snake_case` functions and variables, small parsing helpers, and explicit `flush=True` for live terminal logs. Keep protocol parsing byte-oriented and avoid ad hoc text parsing when `struct`, `json`, or typed byte operations are clearer.

## Testing Guidelines

There is no formal test suite yet. Before committing, run:

```sh
python3 -m py_compile src/*.py
```

For behavior changes, run the relevant mode from `README.md` and capture a fresh timestamped log under `logs/`. When adding tests later, prefer focused `pytest` tests under `tests/` with names like `test_parse_publish_json_payload`.

## Commit & Pull Request Guidelines

Git history is minimal and uses short imperative summaries such as `init` and `all`. Prefer concise, present-tense commit messages that describe the change, for example `avoid duplicate verbose JSON payload output`.

Pull requests should include the purpose, affected scripts, exact commands run, and any relevant log filename. Note router/DNAT assumptions when a change depends on live gateway behavior.

## Security & Configuration Tips

Treat certificates, captured payloads, serial numbers, IPs, and logs as sensitive. Do not commit new private keys or ad hoc captures unless they are intentionally sanitized samples. Use timestamped log files so runs are reproducible without overwriting prior evidence.
