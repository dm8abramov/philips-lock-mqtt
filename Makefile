SHELL := /bin/sh

CERT ?= certs/mqtt.crt
KEY ?= certs/mqtt.key
PORT ?= 48890
UPSTREAM_HOST ?= 54.189.218.176
UPSTREAM_PORT ?= 48890
SERVER_NAME ?= mqtt-sea.idlespacetech.com
GATEWAY_IP ?= 192.168.0.64
LOG_DIR ?= logs
PRIVATE_WIFILIST ?= private/cloud-wifilist-sensitive.json

.PHONY: compile certs logs relay relay-interesting relay-verbose fake replay decrypt-encreport decrypt-setlock

compile:
	python3 -m py_compile src/*.py

certs:
	sh scripts/generate-cert.sh

logs:
	mkdir -p $(LOG_DIR)

relay: logs
	LOG="$(LOG_DIR)/tls-mqtt-relay-$$(date +%Y%m%d-%H%M%S).log"; \
	python3 src/tls_mqtt_probe.py \
	  --cert "$(CERT)" \
	  --key "$(KEY)" \
	  --port "$(PORT)" \
	  --relay-upstream-host "$(UPSTREAM_HOST)" \
	  --relay-upstream-port "$(UPSTREAM_PORT)" \
	  --relay-server-name "$(SERVER_NAME)" \
	  --allow-client-ip "$(GATEWAY_IP)" \
	  --insecure-upstream-tls 2>&1 | tee "$$LOG"

relay-interesting: logs
	LOG="$(LOG_DIR)/tls-mqtt-relay-interesting-$$(date +%Y%m%d-%H%M%S).log"; \
	python3 src/tls_mqtt_probe.py \
	  --cert "$(CERT)" \
	  --key "$(KEY)" \
	  --port "$(PORT)" \
	  --relay-upstream-host "$(UPSTREAM_HOST)" \
	  --relay-upstream-port "$(UPSTREAM_PORT)" \
	  --relay-server-name "$(SERVER_NAME)" \
	  --allow-client-ip "$(GATEWAY_IP)" \
	  --insecure-upstream-tls \
	  --interesting-only 2>&1 | tee "$$LOG"

relay-verbose: logs
	LOG="$(LOG_DIR)/tls-mqtt-relay-verbose-$$(date +%Y%m%d-%H%M%S).log"; \
	python3 src/tls_mqtt_probe.py \
	  --cert "$(CERT)" \
	  --key "$(KEY)" \
	  --port "$(PORT)" \
	  --relay-upstream-host "$(UPSTREAM_HOST)" \
	  --relay-upstream-port "$(UPSTREAM_PORT)" \
	  --relay-server-name "$(SERVER_NAME)" \
	  --allow-client-ip "$(GATEWAY_IP)" \
	  --insecure-upstream-tls \
	  --verbose-payloads 2>&1 | tee "$$LOG"

fake: logs
	LOG="$(LOG_DIR)/tls-mqtt-fake-$$(date +%Y%m%d-%H%M%S).log"; \
	python3 src/tls_mqtt_probe.py \
	  --cert "$(CERT)" \
	  --key "$(KEY)" \
	  --port "$(PORT)" 2>&1 | tee "$$LOG"

replay: logs
	LOG="$(LOG_DIR)/replay-unlock-$$(date +%Y%m%d-%H%M%S).log"; \
	python3 src/replay_unlock_experiment.py \
	  --cert "$(CERT)" \
	  --key "$(KEY)" \
	  --port "$(PORT)" \
	  --private-wifilist "$(PRIVATE_WIFILIST)" \
	  --respond-random-code \
	  --respond-events \
	  --wait-startup-complete \
	  --wait-query-reply 2>&1 | tee "$$LOG"

decrypt-encreport:
	@test -n "$(LOG)" || (echo 'usage: make decrypt-encreport LOG=logs/file.log' >&2; exit 2)
	python3 src/decrypt_encreport.py --private "$(PRIVATE_WIFILIST)" "$(LOG)"

decrypt-setlock:
	@test -n "$(LOG)" || (echo 'usage: make decrypt-setlock LOG=logs/file.log' >&2; exit 2)
	python3 src/decrypt_setlock_ble.py --private "$(PRIVATE_WIFILIST)" "$(LOG)"
