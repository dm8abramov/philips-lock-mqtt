# Repository Guidelines

## Project Structure

This project provides a local web UI and MQTT/TLS broker for a Philips Home Access
gateway. The executable entry point is `src/local_lock_ui.py`.

- `src/lock_protocol.py` contains MQTT framing, encryption and Philips command helpers.
- `src/telemetry.py` allowlists telemetry, decodes historical records and deduplicates events.
- `src/web/` contains the browser UI, served locally without external resources.
- `tests/` contains standard-library unittest checks for control, HTTP and telemetry.
- `scripts/generate-cert.sh` creates local TLS certificates for initial setup.
- `scripts/package-ha.py` builds a private HA directory with local gateway secrets.
- `scripts/build-plugin.py` builds the distributable HACS/HA plugin ZIP.
- `custom_components/philips_easykey/` is the Home Assistant integration.
- `hacs.json` contains HACS repository metadata.
- `README.md` documents current setup and operation; `docs/protocol.md` preserves research findings.
- `private/`, `certs/` and `logs/` contain sensitive local configuration and historical captures.

## Commands

- `make ui` runs the application (also the default make target).
- `make compile` checks Python syntax.
- `make test` runs unit tests without physical lock commands.
- `make certs` generates TLS certificate files; do not regenerate existing keys unnecessarily.
- `make dist` (or `make plugin`) builds `dist/philips_easykey.zip` for HA/HACS.

Before committing, run `make compile` and `make test`. Do not run physical unlock
commands as part of automated tests. Debugging/replay scripts have been removed;
use the application entry point and protocol module for current work.

## Coding Style

Use Python 3 standard-library APIs unless a dependency is clearly justified and
added to `requirements.txt`. Follow the existing style: 4-space indentation,
`snake_case` functions and variables, small parsing helpers, and explicit
`flush=True` for live terminal logs. Keep protocol parsing byte-oriented.

## Changes and Review

Use concise, present-tense commit messages. Describe the purpose, affected
behavior and checks run. Note router/DNS assumptions when live behavior depends
on gateway routing. Keep research observations separate from confirmed current
behavior; do not expose unverified lock commands in the UI.

## Sensitive Data

Treat certificates, captured payloads, serial numbers, IPs and logs as sensitive.
Do not commit new private keys or raw credential captures. Never include keys,
random codes or offline passwords in the web API or journal. Preserve timestamped
captures without overwriting evidence. Keep the web UI bound to loopback.
