.DEFAULT_GOAL := ui
SHELL := /bin/sh

CERT ?= certs/mqtt.crt
KEY ?= certs/mqtt.key
PORT ?= 48890
WEB_PORT ?= 8080
GATEWAY_IP ?= 192.168.0.64
PRIVATE_WIFILIST ?= private/cloud-wifilist-sensitive.json
DIST ?= dist

.PHONY: ui compile test certs plugin dist addon

ui:
	python3 src/local_lock_ui.py --web-port "$(WEB_PORT)" --mqtt-port "$(PORT)" --cert "$(CERT)" --key "$(KEY)" --gateway-ip "$(GATEWAY_IP)" --private-wifilist "$(PRIVATE_WIFILIST)"

compile:
	python3 -m py_compile src/*.py custom_components/philips_easykey/*.py addon/*.py scripts/*.py

test:
	python3 -m unittest discover -s tests

certs:
	sh scripts/generate-cert.sh

plugin: dist

dist:
	python3 scripts/build-plugin.py "$(DIST)"

addon:
	python3 scripts/build-addon.py "$(DIST)"
