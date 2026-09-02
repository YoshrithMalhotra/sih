# Public dashboard deployment

The public dashboard runs as a separate, read-only process. It serves the
built-in replay scenarios but does not register the traffic-upload API.
Keep the normal local dashboard on a loopback-only port when upload and local
analysis are needed.

## Services

1. Copy `systemd/aegis-public-demo.service` and
   `systemd/aegis-demo-tunnel.service` to `~/.config/systemd/user/`.
2. Copy `cloudflared/aegis-demo.yml.example` to
   `~/.cloudflared/aegis-demo.yml`, replace the placeholders, and keep the
   tunnel credential JSON outside the repository.
3. Validate the ingress configuration:

   ```bash
   cloudflared tunnel --config ~/.cloudflared/aegis-demo.yml ingress validate
   ```

4. Reload and enable both user services:

   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now aegis-public-demo.service aegis-demo-tunnel.service
   ```

The hostname must be part of an active Cloudflare zone and its DNS record must
point to `<TUNNEL_ID>.cfargotunnel.com`. Never commit `cert.pem`, tunnel
credential JSON, API tokens, uploaded captures, or private traffic data.

## Verification

```bash
curl --fail https://your-hostname.example/api/health
curl --output /dev/null --write-out '%{http_code}\n' \
  --request POST https://your-hostname.example/api/analyse
```

Health must report `"mode":"public-demo"` and
`"uploads_enabled":false`. The upload request must return HTTP 405.
