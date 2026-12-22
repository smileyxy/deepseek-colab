#!/bin/sh
set -eu

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
STATE_DIR="${LLM_STATE:-/data/state}"

mkdir -p "$STATE_DIR" /home/appuser/.config/colab-cli
if [ "$(id -u)" = "0" ]; then
  if [ "$(id -g appuser)" != "$PGID" ]; then
    groupmod -o -g "$PGID" appuser 2>/dev/null || true
  fi
  if [ "$(id -u appuser)" != "$PUID" ]; then
    usermod -o -u "$PUID" appuser 2>/dev/null || true
  fi
  chown -R appuser:appuser "$STATE_DIR" /home/appuser/.config 2>/dev/null || true
  chmod 700 "$STATE_DIR"
  RUN_AS="gosu appuser"
else
  chmod 700 "$STATE_DIR" 2>/dev/null || true
  RUN_AS=""
fi

# Auto-bootstrap api_key, admin_key, and SSH tunnel key inside persistent volume
if [ ! -f "$STATE_DIR/api_key" ]; then
  $RUN_AS python3 -c "import os, secrets; fd=os.open('$STATE_DIR/api_key', os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600); os.write(fd, ('sk-ds41-'+secrets.token_hex(24)+'\n').encode()); os.close(fd)"
fi
if [ ! -f "$STATE_DIR/id_ed25519" ]; then
  $RUN_AS ssh-keygen -q -t ed25519 -N '' -C 'deepseek-colab-docker' -f "$STATE_DIR/id_ed25519"
fi

# Graceful shutdown: ensure Colab G4 VM is released on container stop when STOP_VM_ON_EXIT=1
child_pid=""
on_term() {
  if [ -n "$child_pid" ]; then
    if [ "${STOP_VM_ON_EXIT:-1}" = "1" ]; then
      kill -TERM "$child_pid" 2>/dev/null || true
      wait "$child_pid" 2>/dev/null || true
    else
      kill -KILL "$child_pid" 2>/dev/null || true
    fi
  fi
  exit 0
}
trap on_term INT TERM

$RUN_AS python3 /app/llm.py serve &
child_pid=$!
wait "$child_pid"
