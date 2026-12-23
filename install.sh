#!/bin/sh
# Enclave Link Server installer for Linux with systemd.
#
#   curl -fsSLO https://github.com/zeroenclave/enclave-link-server/releases/latest/download/install.sh
#   less install.sh            # read it first
#   sudo sh install.sh         # install or reinstall
#   sudo sh install.sh update  # newest release, verified, restart
#   sudo sh install.sh uninstall
#
# Every download is verified: SHA256SUMS must carry a valid minisign signature from the key
# below, and every file must match its line in SHA256SUMS. Needs curl, minisign, sha256sum.
#
# Exit code 0 means the server answers. A failed update puts the old version back.
set -eu

REPO="zeroenclave/enclave-link-server"
BASE="https://github.com/${REPO}/releases/latest/download"
# Release signing key (minisign).
MINISIGN_PUBKEY="RWTO78J2Axk9sZ1qE6y3jgDCXBFB9xsxB8SHq4rWoh1xgOd/YX3A37W0"
BIN=/usr/local/bin/enclave-link-server
UNIT=/etc/systemd/system/enclave-link-server.service
ENV_FILE=/etc/enclave-link-server.env
STATE=/var/lib/enclave-link-server

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo sh install.sh $*)"; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is missing; install it first ($2)"; }

arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo x86_64 ;;
    aarch64 | arm64) echo aarch64 ;;
    *) die "unsupported architecture $(uname -m) (x86_64 and aarch64 only)" ;;
  esac
}

# Downloads SHA256SUMS into a new $tmp and checks its signature.
open_release() {
  case "$MINISIGN_PUBKEY" in RWQ_REPLACE*) die "this install.sh has no release key yet; use a released copy" ;; esac
  need curl "package curl"
  need minisign "package minisign, or https://jedisct1.github.io/minisign/"
  need sha256sum "package coreutils"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  fetch SHA256SUMS
  fetch SHA256SUMS.minisig
  minisign -Vm "$tmp/SHA256SUMS" -P "$MINISIGN_PUBKEY" >/dev/null || die "signature of SHA256SUMS is not valid"
}

fetch() {
  curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$1" "$BASE/$1" || die "cannot download $1 from $BASE"
}

# $1: file of the release, checked against SHA256SUMS
fetch_verified() {
  say "Downloading $1 ..."
  fetch "$1"
  (cd "$tmp" && grep " $1\$" SHA256SUMS | sha256sum -c --status 2>/dev/null) || die "checksum of $1 does not match"
}

write_unit() {
  cat > "$UNIT" <<'UNIT'
[Unit]
Description=Enclave Link Server
Documentation=https://github.com/zeroenclave/enclave-link-server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/enclave-link-server serve
Environment=ELS_DATA_DIR=/var/lib/enclave-link-server
EnvironmentFile=-/etc/enclave-link-server.env
DynamicUser=yes
StateDirectory=enclave-link-server
StateDirectoryMode=0700
UMask=0077
Restart=on-failure
RestartSec=5
TimeoutStopSec=60
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# port 443 without root
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged

[Install]
WantedBy=multi-user.target
UNIT
}

write_env() {
  [ -f "$ENV_FILE" ] && return 0
  cat > "$ENV_FILE" <<'ENV'
# Enclave Link Server settings (see README). Restart after changes:
#   systemctl restart enclave-link-server
#ELS_PUBLIC_URL=https://link.example.org
#ELS_SYNC_PORT=443
#ELS_ADMIN_PORT=8443
#ELS_ADMIN_FROM=lan
ENV
  chmod 0644 "$ENV_FILE"
}

# The health check with the ports of the service.
healthy() (
  set -a
  # shellcheck disable=SC1090
  [ ! -f "$ENV_FILE" ] || . "$ENV_FILE"
  ELS_DATA_DIR=$STATE "$BIN" health >/dev/null 2>&1
)

show_log() {
  journalctl "_SYSTEMD_INVOCATION_ID=$run" --no-pager -o cat 2>/dev/null | tail -n 5 >&2 || true
}

# Restarts the service and waits until it answers. Fails as soon as it stops or systemd has to start
# it again. $1: seconds; the first start fills the container, which takes a while on a slow disk.
start_and_wait() {
  run=
  systemctl daemon-reload
  # a few quick starts in a row (update, back to the old version) must not hit systemd's start limit
  systemctl reset-failed enclave-link-server 2>/dev/null || true
  systemctl restart enclave-link-server 2>/dev/null || return 1
  run=$(systemctl show -p InvocationID --value enclave-link-server)
  i=0
  while [ "$i" -lt "$1" ]; do
    sleep 1
    systemctl is-active --quiet enclave-link-server || return 1
    [ "$(systemctl show -p InvocationID --value enclave-link-server)" = "$run" ] || return 1
    healthy && return 0
    i=$((i + 1))
  done
  return 1
}

cmd_install() {
  need_root install
  need systemctl "systemd"
  asset="enclave-link-server-$(arch)-linux"
  open_release
  fetch_verified "$asset"
  install -m 0755 "$tmp/$asset" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  write_unit
  write_env
  systemctl daemon-reload
  systemctl enable enclave-link-server >/dev/null 2>&1
  say "Installed $($BIN version) to $BIN. Settings: $ENV_FILE, data: $STATE"
  say "Starting ..."
  if ! start_and_wait 600; then
    show_log
    die "the server does not run. Port 443 or 8443 taken? Set ELS_SYNC_PORT or ELS_ADMIN_PORT in $ENV_FILE, then: systemctl restart enclave-link-server"
  fi
  # Only this start: links of earlier starts are in the journal too, but no longer valid.
  link=$(journalctl "_SYSTEMD_INVOCATION_ID=$run" --no-pager -o cat 2>/dev/null | sed -n 's/^Setup: //p' | tail -n 1)
  if [ -n "$link" ]; then
    say ""
    say "Open this address in a browser on your local network and set the admin password:"
    say "  $link"
  else
    say "The server is running and already set up. Admin page: https://<this-host>:8443/ (or your ELS_ADMIN_PORT)"
  fi
}

# Puts the binary and the unit from before the update back.
roll_back() {
  trap - INT TERM HUP
  mv -f "$BIN.old" "$BIN"
  mv -f "$UNIT.old" "$UNIT"
  if start_and_wait 120; then
    die "update failed, $old is running again"
  fi
  show_log
  die "update failed, and $old does not run either (see above)"
}

cmd_update() {
  need_root update
  if [ ! -x "$BIN" ] || [ ! -f "$UNIT" ]; then die "not installed; run: sudo sh install.sh"; fi
  open_release
  # This copy may be old. The rest, the unit above all, comes from the script of the release.
  if [ -z "${ELS_RELEASED_SCRIPT:-}" ]; then
    fetch_verified install.sh
    rc=0
    trap : INT TERM HUP # the script below handles them; wait for it and clean up
    ELS_RELEASED_SCRIPT=1 sh "$tmp/install.sh" update || rc=$?
    exit "$rc"
  fi
  asset="enclave-link-server-$(arch)-linux"
  fetch_verified "$asset"
  old=$("$BIN" version 2>/dev/null || echo "the old version")
  cp -p "$BIN" "$BIN.old"
  cp -p "$UNIT" "$UNIT.old"
  trap roll_back INT TERM HUP
  install -m 0755 "$tmp/$asset" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  write_unit
  say "Starting ..."
  if ! start_and_wait 120; then
    show_log
    say "The new version does not run, going back to $old ..." >&2
    roll_back
  fi
  trap - INT TERM HUP
  rm -f "$BIN.old" "$UNIT.old"
  say "Updated from $old to $("$BIN" version), the server is running."
}

cmd_uninstall() {
  need_root uninstall
  systemctl disable --now enclave-link-server >/dev/null 2>&1 || true
  rm -f "$UNIT" "$UNIT.old" "$BIN" "$BIN.new" "$BIN.old"
  systemctl daemon-reload
  say "Removed the service and the binary."
  answer=n
  if [ -t 0 ]; then
    printf 'Also delete all server data in %s (container, keys, paired devices)? [y/N] ' "$STATE"
    read -r answer || answer=n
  fi
  case "$answer" in
    y | Y | yes | YES)
      rm -rf "$STATE" "/var/lib/private/enclave-link-server" "$ENV_FILE"
      say "Data deleted."
      ;;
    *) say "Data kept in $STATE (and /var/lib/private/enclave-link-server)." ;;
  esac
}

case "${1:-install}" in
  install) cmd_install ;;
  update) cmd_update ;;
  uninstall) cmd_uninstall ;;
  *) die "usage: sh install.sh [install|update|uninstall]" ;;
esac
