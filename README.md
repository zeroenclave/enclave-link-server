# Enclave Link Server

Self-hosted sync server for [Zero Enclave](https://zeroenclave.com/en/), an encrypted vault for photos, videos and
documents. Your devices sync their encrypted vault through a machine you run. The server never gets a key that
opens it: per vault it stores one container file of fixed-size, random-looking slots.

[Setup guide](https://zeroenclave.com/en/link-server) ·
[Zero Enclave on the App Store](https://apps.apple.com/app/id6832976447) ·
[Source code of the app](https://github.com/zeroenclave/zeroenclave)

## Requirements

- A Linux host, x86_64 or aarch64, with Docker Compose or systemd
- Ports 443 (sync) and 8443 (admin page) free on the host
- Disk space: every vault starts with 1 GiB and grows with its content
- Zero Enclave 2026.12.4 or later with Enclave Link on every device that should sync

## Install

### Docker Compose

```sh
mkdir enclave-link-server && cd enclave-link-server
curl -fsSLO https://github.com/zeroenclave/enclave-link-server/releases/latest/download/docker-compose.yml
docker compose up -d
```

The data is in the named volume `data`. For a directory of your choice see the commented line in
`docker-compose.yml`; it must belong to user 65532.

Image: `ghcr.io/zeroenclave/enclave-link-server`, `linux/amd64` and `linux/arm64`, distroless, signed with cosign.

### Linux with systemd

Needs `curl` and `minisign` (package `minisign` in most distributions).

```sh
curl -fsSLO https://github.com/zeroenclave/enclave-link-server/releases/latest/download/install.sh
less install.sh
sudo sh install.sh
```

The script checks the minisign signature of `SHA256SUMS` and the checksum of the binary. It installs
`/usr/local/bin/enclave-link-server` and a hardened systemd unit (`DynamicUser`), with the data in
`/var/lib/enclave-link-server` and the settings in `/etc/enclave-link-server.env`, and prints the address to open.

## First start

1. Open `https://<IPv4 address of the host>:8443` on your local network. The browser warns about the self-signed
   certificate.
2. Set the admin password. Do this right after the installation: until then anyone on your local network can. TOTP
   is offered next.

A request from outside the local network needs the one-time setup link from the log instead
(`docker compose logs` or `journalctl -u enclave-link-server`).

## Pair a device

1. On the admin page choose "Create pairing code" in a vault. The first, empty vault is already there. The QR code
   and the typed code are valid for 10 minutes, once.
2. In Zero Enclave open Settings, Enclave Link, choose Enclave Link Server and scan the QR code. Without a camera
   choose "Enter the code by hand" and enter the address and the 20-character code.

The first device moves its vault into the empty one. Every further device needs a pairing code, from the admin page or
from a device that is already linked, and the master password. The device checks the password itself; the server never
receives it.

One server holds up to 32 vaults, for example one per person ("Add vault"). Each has its own container file, devices
and reserved size. A device belongs to one vault and cannot reach the others; to move it, revoke it and pair it again.

## Reach it from outside

| Port | Used for | Internet |
|---|---|---|
| `443` | sync of the devices (`/v1/*`) | forward it in the router if devices should sync from outside |
| `8443` | admin page | do not forward |

The self-signed certificate is enough everywhere: the app trusts the certificate and the server key from the pairing,
not a certificate authority.

| Way | What to do |
|---|---|
| Only at home, or VPN | Nothing. The QR code names the local address. |
| From outside | Forward 443 in the router and enter your domain on the admin page. |
| Your own reverse proxy | Upstream `https://<server>:443`, skip certificate verification, pass `X-Forwarded-For`, allow request bodies of 10 MB (nginx: `client_max_body_size 10m`). On the admin page enter the domain, switch on "Reverse proxy in front" and enter the IP of the proxy. Examples for Caddy, nginx and Traefik are in `docker-compose.yml`. |
| Cloudflare proxy or Tunnel | As with a reverse proxy; in the tunnel set "No TLS Verify". Slots are 8 MiB per request. Check Cloudflare's terms for large data volumes. |

**Port 443 taken?** Set `ELS_SYNC_PORT=8444` and publish `8444:8444`, the same number on both sides, so the QR code is
right.

**Who can open the admin page** is set on the page: every private network by default, only the networks you list
(`192.168.1.0/24`), or anyone (use TOTP then). Behind your reverse proxy the client in `X-Forwarded-For` counts.
Requests with proxy headers from an unknown address are refused.

**Admin page refused with Docker?** Open it with the host's IPv4 LAN address (`https://192.168.1.10:8443`). For IPv6,
for `localhost` on the host and for rootless Docker the server only sees Docker's gateway address, which it never treats
as local. The sync is not affected.

## Update

```sh
docker compose pull && docker compose up -d    # Docker, in the directory of docker-compose.yml
sudo sh install.sh update                      # systemd
```

With systemd, `update` first fetches the released `install.sh` and verifies it the same way. If the new version does not
answer, the old binary and unit are put back. The admin page says when a newer release exists; for that the server asks
`api.github.com` once a day. This can be switched off on the page.

Remove it: `docker compose down` (add `--volumes` to delete the data too) or `sudo sh install.sh uninstall`.

## Backup

Back up the whole data directory with the server stopped: container files, `devices.db`, `server.key`, `tls/` and
`config.toml` belong together. The containers hold random-looking data and do not compress.

```sh
# Docker, in the directory of docker-compose.yml
docker compose stop
docker run --rm -v enclave-link-server_data:/data:ro -v "$PWD":/backup alpine \
  tar -cf /backup/enclave-link-server.tar -C /data .
docker compose start

# systemd
sudo systemctl stop enclave-link-server
sudo tar -cf enclave-link-server.tar -C /var/lib/private/enclave-link-server .
sudo systemctl start enclave-link-server
```

The volume is named after the directory of `docker-compose.yml`; `docker volume ls` shows it. To restore, stop the server,
empty the data directory, unpack the archive into it as root with `tar -xpf`, and start the server. Devices stay paired.

Treat a backup like the server itself (next section). It is a backup of the server, not of your vault: every linked device
keeps its own full copy, a deletion syncs to all of them, and an older server state can bring deleted items back. For your
photos and documents use the encrypted backup of the app.

## Security

| | Visible to the server, or to whoever takes it | Not visible |
|---|---|---|
| On disk | number of vaults, sizes of the containers (in steps, or your reservation), keys of paired devices, vault names if you enter any, the encrypted vault header, hash of the admin password, TOTP secret, TLS and server keys, settings; after a purge by the panic password, which devices still have to fetch the delete order | photos, documents, names, dates, number or size of files, whether a vault holds Inner Enclaves, the master password, how full a container is |
| While running | in addition: which slots are read and written when, IP addresses of the devices, what they report for the status page (name, model, app version, used space; memory only) | the same |

- **Use a strong master password.** Whoever takes the server or a backup of it can try to guess it with the vault header,
  slowed down by Argon2id, as with a stolen device backup.
- **ZELT.** All device traffic runs in its own encrypted channel inside HTTPS, ZELT v1 (Zero Enclave Link Transport). It
  uses a key that device and server share since the pairing, a fresh ML-KEM-1024 key exchange in every session,
  ChaCha20-Poly1305 and HKDF-SHA256. A reverse proxy or Cloudflare sees IP addresses, times and data volume.
- **The admin** can delete a vault and revoke devices, but not read anything.
- Do not forward port 8443. If the page has to be reachable from outside, switch on TOTP.

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

### Verify a release

```sh
# binaries, with the public key from install.sh
minisign -Vm SHA256SUMS -P "$(sed -n 's/^MINISIGN_PUBKEY="\(.*\)"$/\1/p' install.sh)"

# image
cosign verify ghcr.io/zeroenclave/enclave-link-server:1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/zeroenclave/enclave-link-server/'
```

## Configuration

Everything can be set on the admin page. A variable fixes a setting: under `environment:` in `docker-compose.yml`, or in
`/etc/enclave-link-server.env`.

| Variable | Default | Meaning |
|---|---|---|
| `ELS_DATA_DIR` | `/data` | containers, keys, `devices.db`, `config.toml` |
| `ELS_PUBLIC_URL` | – | public base URLs, comma-separated, `https://host[:port]` |
| `ELS_SYNC_PORT`, `ELS_ADMIN_PORT` | `443`, `8443` | see above |
| `ELS_TLS` | `self` | `acme`: Let's Encrypt certificate on 443 (TLS-ALPN-01; needs `ELS_PUBLIC_URL` with a domain, optional `ELS_ACME_EMAIL`, `ELS_ACME_STAGING=1`). Not needed for the app. |
| `ELS_ADMIN_FROM` | `lan` | `any` makes the admin page reachable from anywhere |

Admin password forgotten? Set a new one, no restart needed. `--totp-off` also turns off TOTP.

```sh
docker compose exec enclave-link-server enclave-link-server set-password    # Docker
sudo enclave-link-server set-password                                       # systemd
```

## Build

```sh
cargo test --locked
cargo build --locked --release
```

Releases are tagged `v1.2.3` ([SemVer](https://semver.org)) and built by `.github/workflows/release.yml`: static musl
binaries for x86_64 and aarch64, and an image with exactly these binaries, tagged `1.2.3`, `1.2`, `1` and `latest`.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). The name and logo "Zero Enclave" are not covered by the license.
