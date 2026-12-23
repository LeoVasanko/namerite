# Namerite DNS

[![PyPI](https://img.shields.io/pypi/v/namerite.svg)](https://pypi.org/project/namerite/)
![Tests](https://git.zi.fi/LeoVasanko/namerite/raw/branch/main/docs/img/tests-badge.svg)
![Coverage](https://git.zi.fi/LeoVasanko/namerite/raw/branch/main/docs/img/coverage-badge.svg)

You may already use Google Public DNS, Cloudflare or Quad9. With Namerite, you can host a similar service yourself and optionally block ads and trackers across all apps that use system DNS, or Private DNS on your phone and browser.

By default, Namerite looks up domains directly, so you don’t have to send every query to one provider. It refreshes cached answers in the background right before they expire, and thanks to that can answer over 80% of typical requests in **under 1 ms**.

## Try it

On Linux, macOS or Windows, install [uv](https://docs.astral.sh/uv/getting-started/installation/) and start Namerite:

```sh
uvx namerite
```

To run the DNS server in your terminal, use `uvx namerite`. If the standard ports are busy or require elevated privileges, try `uvx namerite --high-ports` (DNS on port 1053). Press Ctrl+C to stop the server.

## Run as systemd service (Linux)

Create a directory for uv-managed packages:

```sh
sudo install -d -m 0755 -o "$USER" /opt/uv
```

Install or upgrade Namerite.

```sh
UV_TOOL_DIR=/opt/uv/tools \
UV_TOOL_BIN_DIR=/opt/uv/bin \
UV_PYTHON_INSTALL_DIR=/opt/uv/python \
uv tool install --managed-python namerite@latest
```

Run `sudo systemctl edit --full --force namerite.service` and paste the following unit. You can customize the [resolvers and blocklists](#options) on the `ExecStart` line.

```ini
[Unit]
Description=Namerite DNS
After=network.target
Before=nss-lookup.target
Wants=nss-lookup.target

[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CacheDirectory=namerite
DynamicUser=yes
ExecStart=/opt/uv/bin/namerite -r direct -r quad9 --adblock hagezi-normal
Type=notify
Restart=always
RestartSec=10s

[Install]
WantedBy=multi-user.target
```

If another service such as systemd-resolved uses port 53, free it before starting Namerite. Namerite listens on all interfaces. Rate limits are implemented on non-localhost clients.

Start Namerite and follow the logs. Press Ctrl+C to stop watching.

```sh
sudo systemctl enable --now namerite
journalctl -u namerite -focat
```

## Use Namerite for system DNS

In your network settings, use **127.0.0.1** as the DNS server on the computer running Namerite. If it’s already set, you’re done. On other devices, use the server’s IP address.

## Options

Set these options after `namerite` on the `ExecStart` line. After editing the unit or upgrading Namerite, run `sudo systemctl restart namerite`.

### Resolvers

Use `-r` once per resolver. Namerite tries only the resolvers you list, in order. If none are specified, only `direct` is used.

| Resolver | Values for -r |
| --- | --- |
| Direct lookups | direct |
| Public DNS | google, cloudflare, quad9 |
| Standard DNS | Hostname or IP address |
| Encrypted DNS | https://hostname, dot://hostname, doq://hostname |

### Ad and tracker blocking

Use `--adblock` once per list. Namerite supports all popular DNS blocklist formats, advanced filters and CNAME masquerade. The HaGeZi normal list should be safe to use, while pro++ and ultimate block more, potentially breaking some things.

| Source | Values for --adblock |
| --- | --- |
| HaGeZi | light, normal, pro++, ultimate |
| Other lists | adguard, stevenblack (pi-hole) |
| Custom list | URL or local file path |

## Secure DNS for your clients

### DNS over TLS or QUIC (DoT, DoQ)

Support in clients is limited, but if available and port 853 is open, this can be the simpler option especially on local networks and between DNS servers. Android and iOS are complicated, require `--cert`.

- On client Namerite use `-r doq://server-ip` (connection by IP requires no cert)

### DNS over HTTPS (DoH, DoH3)

Preferable option when certificate verification is wanted, or when running an existing web server, potentially behind firewalls that only let 443 through. Android, iOS and browsers support this mode.

- In device or browser settings, set the Private DNS URL to `https://example.com/dns-query`, or
- On client Namerite use `-r https://example.com` (path defaults to /dns-query)

On the `example.com` server itself, running Namerite, you should use [Caddy](https://caddyserver.com/) and add this to your Caddyfile.

```caddy
example.com {
    reverse_proxy /dns-query :53
}
```

Caddy handles HTTPS and certificate renewal, but you may adapt the config to Nginx and other servers you may already be running, and keep your webserver on that same domain. Namerite serves HTTP on its unencrypted port 53, to which the reverse proxy connects to.
