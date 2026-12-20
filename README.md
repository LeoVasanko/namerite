# Namerite

[![CI](https://git.zi.fi/LeoVasanko/namerite/badges/workflows/ci.yml/badge.svg?branch=main)](https://git.zi.fi/LeoVasanko/namerite/actions/workflows/ci.yml)
![Tests](docs/img/tests-badge.svg)
![Coverage](docs/img/coverage-badge.svg)

Namerite is a self-hosted alternative to Google Public DNS, Cloudflare’s
1.1.1.1 and Quad9. Many DNS servers you can run at home still forward your
lookups to a public DNS service. Namerite handles them itself, so you don’t
have to give one provider a complete picture of the domains your devices
look up.

Some DNS answers expire in less than a minute. Namerite automatically
refreshes them in the background before they expire, so the next time you
visit a site, your device can get an answer straight from memory without
waiting for another lookup.

Run Namerite on your computer or router. There’s no configuration file or
database to manage. The cache lives entirely in RAM and clears on restart.

To help keep your browsing private, Namerite encrypts DNS lookups when
possible ([RFC 9539](https://www.rfc-editor.org/rfc/rfc9539.html)). It also
validates DNSSEC and supports UDP, TCP, DNS over TLS (DoT), DNS over QUIC
(DoQ), and DNS over HTTPS (DoH).

## Quick Start

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run:

```sh
uvx namerite
```

Namerite listens on all network interfaces using `0.0.0.0` and `::`. UDP and
TCP DNS use port 53, with plaintext HTTP/1.1 DoH detected on the TCP
listener. DoT and DoQ use port 853; HTTPS uses port 443. Set your
computer’s DNS server to `127.0.0.1`; no custom port is needed.

Port 53 requires elevated permissions on some systems. If necessary, run
Namerite with the appropriate permission to bind it. Alternatively,
`--high-ports` adds 1000 to the listening ports, using 1053, 1853, and
1443 instead:

```sh
uvx namerite --high-ports
```

To install the command permanently, run:

```sh
uv tool install namerite
```

## Recursive upstream

Use `-r` or `--resolver` to specify ordered resolution methods. Without any
`-r`, Namerite resolves iteratively itself. Once any method is configured, only
those methods are tried; add `-r local` where local iterative resolution should
participate:

```sh
namerite -r 1.1.1.1
namerite -r dot://1.1.1.1
namerite -r doq://1.1.1.1
namerite -r https://cloudflare-dns.com/dns-query
```

Plain hostnames and IP addresses use DNS on port 53. `dot://` and `doq://`
default to port 853. HTTPS defaults to port 443 and `/dns-query`; a host and
path without a scheme are also accepted:

```sh
namerite -r cloudflare-dns.com/dns-query
```

Use HTTP for a plaintext DoH listener on another Namerite instance:

```sh
namerite -r http://127.0.0.1:1053/dns-query
```

Repeat `-r` to configure multiple methods. Each method is limited to 4 seconds
before advancing to the next, within the 10-second client budget. Successful
responses reset the next-method delay to 4 seconds, timeouts subtract 2 seconds,
and other errors reduce it gradually. Transitions to zero log `🩺 Resolver NAME
dead (will keep trying)`, and transitions back to four seconds log
`🩺 Resolver NAME recovered`. A failed method starts the next one immediately; a
successful method still lets later methods finish so their answers and health
state are updated. Local iterative resolution uses a 0.1-second delay
between alternative authoritative attempts:

```sh
namerite -r zi.fi -r local -r cloudflare
```

Special aliases are `local` for the built-in iterative resolver, `google` for
`https://dns.google/dns-query`, `cloudflare` for
`https://cloudflare-dns.com/dns-query`, and `quad9` for
`https://dns.quad9.net/dns-query`.

A missing HTTP or HTTPS path defaults to `/dns-query`. An explicit trailing
slash is preserved as the root path.

The option also works with one-shot resolution:

```sh
namerite resolve -r 1.1.1.1 example.com
```

Encrypted upstreams configured with a hostname verify the certificate and its
hostname. IP literals disable certificate verification. The configured hostname is
kept for TLS SNI, HTTP authority, and access logs. Hostnames are resolved through
fixed mappings or iterative DNS without using the operating-system resolver or
re-entering the configured upstreams. HTTPX downloads use the same bootstrap path.

## Fixed hostname mappings

Use `--hosts FILE` for fixed IP-to-hostname mappings in standard hosts-file format.
IPv4 and IPv6 addresses are supported, and the option can be repeated:

```sh
namerite --hosts /etc/namerite.hosts -r https://zi.fi
```

```text
95.217.2.146 zi.fi
2a01:4f9:c010:52a9::1 zi.fi
```

Built-in mappings provide both IPv4 and IPv6 addresses for `dns.google`,
`cloudflare-dns.com`, and `dns.quad9.net`. A `--hosts` entry for one of these
names replaces the complete built-in record for that hostname.

Fixed-map answers are returned before adblock filtering, cache access, or other
resolution. They are also used when bootstrapping recursive upstreams and HTTPX
downloads. Access logs distinguish these responses as `hosts`, while blocklist
matches remain `blocked`.

Every 100 resolution requests, Namerite logs the number of cached items, the
exponentially decayed cache hit percentage, and inbound and outbound request
rates per second. Refresh activity is included only when jobs are active.

## Ad blocking

Use `--adblock` with a built-in source alias:

```sh
namerite --adblock hagezi-normal
namerite --adblock adguard
```

Available aliases are `hagezi-light`, `hagezi-normal`, `hagezi-pro++`,
`hagezi-ultimate`, `adguard`, and `pi-hole`. The legacy `hagezi` alias selects
`hagezi-normal`. These download the corresponding HaGeZi lists, the AdGuard DNS
filter, or the StevenBlack hosts list.

Repeat the option to combine lists. A custom HTTP(S) URL or local file path can
also be used:

```sh
namerite --adblock adguard --adblock ./domains.txt
namerite --adblock https://example.com/hosts.txt
```

AdGuard/Adblock-style rules, HaGeZi rules, hosts files, wildcard entries, and
plain-domain lists are supported. Plain-domain and hosts entries match exact
names; `||domain^` entries also match subdomains. Exceptions and `important`
rules are applied across all loaded lists. CNAME and DNAME targets are checked
at every step of resolution, including cached chains and recursive-upstream
responses. A blocked alias returns `NXDOMAIN` for the original query.

Remote payloads are cached in the platform cache directory with their ETags.
Cached and local lists are applied before listeners start. Without a cache,
listeners start immediately and lists load in the background. Sources refresh
once per hour using conditional requests, and unchanged content does not
trigger a rebuild. Downloads use the `namerite/1` user agent and raw zstd
responses are decoded with Python's built-in decoder.

## HTTPS and certificates

Use `--cert DIR` to load `fullchain.pem` and `privkey.pem` from a directory,
or one matching `domain.name.crt` and `domain.name.key` pair. Mixing the two
naming schemes is rejected. Namerite reloads certificates every minute, so
renewed certificates are picked up without restarting.

Add `--https` to serve DoH over HTTPS on port 443 using both HTTP/1.1 and
HTTP/3. It requires `--cert`:

```sh
uvx namerite --cert /path/to/certificates --https
```

With `--high-ports`, HTTPS listens on port 1443 instead.

Without `--https`, the plaintext HTTP/1.1 DoH server remains available on
TCP port 53. DoT and DoQ are always enabled.

## Using Namerite with dnsmasq

If you use dnsmasq for local names, it can forward public lookups to
Namerite. Start Namerite with `--high-ports` so dnsmasq can keep using port
53 while Namerite listens on all interfaces.

In `dnsmasq.conf`, replace any existing default upstream servers with these
lines, then restart dnsmasq.

```ini
no-resolv
server=127.0.0.1#1053
```

Leave your devices pointed at dnsmasq. It answers local queries and forwards
public lookups to Namerite.

## Tests

```sh
uv run nox
```

Combined coverage reports are written to `htmlcov/index.html` and `coverage.xml`.

Generate the test and coverage badges with `uv run nox -s badges`. They are
written to `docs/img` and updated automatically by the main-branch Forgejo
Actions workflow.

Badge commits require a Forgejo Actions (Local) Authorized Integration for
`ci.yml` on `main` with repository write capability. Set the repository
variable `BADGES_AUDIENCE` to the integration’s Audience value.
