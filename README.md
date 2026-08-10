# Mail Relay Worker

Cloudflare Worker that relays IMAP/SMTP requests over HTTP, enabling iOS apps (like Scripting's 信箱) to send and receive email without direct socket access.

## One-Click Deploy

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jijihome/mail-relay-worker)

Click the button above to deploy your own instance to Cloudflare Workers.

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `ALLOWED_ORIGINS` | Yes | Comma-separated list of allowed Origin headers (CORS whitelist) |
| `AUTH_TOKEN` | No | Bearer token for authentication. If not set, auth is skipped (IP rate limiting still applies) |

## After Deploying

1. Copy your Worker URL (e.g. `https://mail-relay-worker.your-subdomain.workers.dev`)
2. In the 信箱 app Settings, paste the Worker URL
3. If you set AUTH_TOKEN, also paste it in the Auth Token field
4. Configure your email account credentials and start using mail

## API Endpoints

- `POST /folders` — List mail folders
- `POST /messages` — List messages in a folder
- `POST /detail` — Get full message detail
- `POST /action` — Perform action on a message (seen/unseen/delete/move/flag/unflag)
- `POST /send` — Send email via SMTP

## Security

- **AUTH_TOKEN** is optional but recommended for production use
- IP rate limiting: 30 requests/minute per IP (when AUTH_TOKEN is not set)
- CORS protection via ALLOWED_ORIGINS whitelist
- IMAP string escaping to prevent command injection
- Email address validation to prevent SMTP injection
