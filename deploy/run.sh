#!/bin/sh
set -eu
cd /opt/404enforcer
set -a
. ./.env
set +a
exec /usr/bin/python3 enforcer.py "$@"
