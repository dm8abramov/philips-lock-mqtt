#!/usr/bin/env sh
set -eu

mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/mqtt.key \
  -out certs/mqtt.crt \
  -days 365 \
  -subj "/CN=mqtt-sea.idlespacetech.com"
