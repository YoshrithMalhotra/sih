# AEGIS hosting map

This file is the non-secret source of truth for the public dashboard. Do not
put credential values in this repository.

## Public boundary

- Product: `network-attack-forecasting/`
- Domain: `realniggersarthak.com`
- Registrar: Spaceship
- Public process: `attack-demo --host 127.0.0.1 --port 8800 --no-open --public-demo`
- Local full-analysis process: loopback port `8799`; never expose it publicly
- Public mode serves bundled replays and does not register `/api/analyse`

## Cloudflare Tunnel

- Tunnel name: `aegis-demo`
- Tunnel ID: `94e63311-e252-4fb2-b589-ad8e7d476ae7`
- Local config: `/home/sarthak/.cloudflared/aegis-demo.yml`
- Tunnel credentials: `/home/sarthak/.cloudflared/94e63311-e252-4fb2-b589-ad8e7d476ae7.json`
- Account origin certificate: `/home/sarthak/.cloudflared/cert.pem`
- Public service: `/home/sarthak/.config/systemd/user/aegis-public-demo.service`
- Tunnel service: `/home/sarthak/.config/systemd/user/aegis-demo-tunnel.service`
- Both user services are enabled; user lingering is enabled

The repository-safe service and ingress templates live under
`network-attack-forecasting/deploy/`.

## Credential locations

The dedicated account-owned Cloudflare deployment token is stored outside Git
at `/home/sarthak/.config/aegis/cloudflare.env` with mode `0600`, using:

```text
CLOUDFLARE_ZONE_API_TOKEN=...
```

The token is named `aegis-domain-deploy`. It is scoped to all zones in the
Cloudflare account and has Zone Write, DNS Write, SSL and Certificates
Read/Write, and Zone Settings Read/Write permissions.

Older Cloudflare tokens also live in `/data/funl/.env.local` under these keys:

- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_DNS_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`

Do not use the older tokens for this deployment. The dedicated token above was
created on 2026-09-01 and successfully created and configured the production
zone.

The working Spaceship pair is stored outside Git at
`/home/sarthak/.config/aegis/spaceship.env` with mode `0600`, using:

```text
SPACESHIP_API_KEY=...
SPACESHIP_API_SECRET=...
```

Never copy the values into this file, `AGENTS.md`, deployment templates, shell
history, logs, or commits.

The Spaceship credentials were authenticated successfully against the domain
list API on 2026-09-01, and `realniggersarthak.com` is present in the account.

## Production status

Production was activated and externally verified on 2026-09-01.

- Public URL: `https://realniggersarthak.com`
- `www` URL: `https://www.realniggersarthak.com`
- Cloudflare zone ID: `aaf0853acda4892ca652d2b1ae94b49c`
- Cloudflare zone status: `active`
- Authoritative nameservers: `brit.ns.cloudflare.com` and
  `jack.ns.cloudflare.com`
- Apex and `www` are proxied CNAME records to
  `94e63311-e252-4fb2-b589-ad8e7d476ae7.cfargotunnel.com`
- Universal SSL is active for the apex and wildcard hostname
- Cloudflare `Always Use HTTPS` is enabled; plain HTTP redirects to HTTPS with
  HTTP 301
- `GET /api/health` returns HTTP 200 with `mode=public-demo` and
  `uploads_enabled=false`
- `POST /api/analyse` returns HTTP 405
- Cloudflare, Google, and Quad9 public resolvers return the Cloudflare edge
  addresses
- The temporary quick tunnel was stopped after the custom hostname passed all
  checks; the named `aegis-demo` tunnel remains active

The public hostname depends on this machine, the two enabled user services,
and an active outbound network connection. It does not require inbound ports
to be opened.

Do not use `cloudflared tunnel route dns` for a hostname outside the zone bound
to the local origin certificate: affected versions can append the existing
zone name. Inspect the exact resulting DNS name and remove any unintended
record immediately.
