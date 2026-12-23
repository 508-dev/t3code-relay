# Private team relay

Use this mode for a small, invited team. Each person approves connections between **their own computers**. Nobody queues a ticket for an administrator. The service needs an OIDC identity provider with group claims. Devbox and T3 Connect are independent.

## Pair your Mac and Linux host

1. Have the operator give you the HTTPS portal address and the expected broker fingerprint through a trusted channel. Use a paired 508 Code host listening only on Linux loopback port 35080. Keep its application pairing code private.
2. In 508 Code on your Mac, open **Settings → Environments → Add Environment → 508 Relay**. Set a name and verify the relay origin. Select **Register this Mac**, confirm the address, then sign in through the browser. Compare the displayed certificate fingerprint with the Mac and confirm the device.
3. On Linux use Node 24.18 or later and OpenSSL at /usr/bin/openssl. Run this once in a private interactive shell from this checkout, substituting your portal and host name. Optionally append the host's Tailscale IPv4 address for direct connections.

```sh
node enroll.mjs "$HOME/.relay-studio" https://relay.example.org "Studio Linux"
```

4. Follow the private confirmation URL within ten minutes. Check the name and fingerprint against the Linux terminal before confirming. Do not send the link to others. The Linux process stays open for the trust prompt. Use a fresh directory for each additional pair.
5. In **Connections → Pair computers**, select the Mac and Linux host. **Review pair** creates a pending request. Compare both SHA-256 fingerprints with the original devices. Choose **Approve pair**. Only the owner can approve. Pending devices cannot use the broker.
6. On each endpoint check the other device's fingerprint and the broker certificate against the trusted values. Accept only if both match. The Mac uses **Review trust**. On Linux type y. Changing the broker, host address or peer identity requires a new trust decision. Once trusted, run the same Linux command under a user service for unattended startup. Stop the interactive copy first.
7. Select **Pair with 508 Code** and complete the separate application authorization. To add an address to an existing workspace, start from its **Add route** action. Check the resulting environment identity. The relay authorizes a transport only.

![Confirm endpoint identities before approving](guide/review.png)

## Daily use

**Automatic** tries Tailscale first on each new connection and falls back to the encrypted broker. Existing streams stay on their original route until closed. Failed streams reconnect at the application layer. The connector never resends application data. **Direct only** requires the host's Tailscale address. **Relay only** bypasses direct dialing. SSH remains an independent 508 Code connection. The Mac binds a private loopback port per profile and reuses it after restart. Use trusted single-user endpoints.

[Connections](guide/connections.png) shows broker activity. A quiet or direct-only pair need not be offline. [Computers](guide/computers.png) shows device expiration and rotation. [Mobile view](guide/mobile.png) uses the same actions.

**Disconnect** requires a fresh approval to resume. **Revoke** permanently retires both credentials. **Start rotation** retires one certificate and closes the pair. Register a fresh identity and approve the replacement pair using the new fingerprint. Renew before the 90-day device expiration. Revoke application sessions and SSH credentials separately if a computer is lost.

## Operator setup

Use a single manager instance and one broker on a private host. Use separate filesystems or containers so the broker receives only its own key, certificate and the socket directory. The manager needs only the public broker certificate. Use the same unprivileged UID for the socket in separate containers. Mount its directory at mode 0700. Keep secrets and SQLite outside the checkout. The Docker targets are `manager` and `broker`. The default target retains the original file-based service. Never deploy the synthetic test issuer.

1. Configure a confidential [Authentik OIDC provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/) with a signing key, exact HTTPS callback at `/callback`, authorization code flow and PKCE S256. Request `openid profile groups offline_access`. Map current group names into the UserInfo `groups` array. Test removal and token refresh. Bind the app only to the intended groups. No email-domain eligibility or public sign-up.
2. Assign `508-relay-users` to people who may enroll and approve their own devices. Assign `508-relay-admins` to those who may inspect the fleet, reject, revoke, disconnect, set limits or suspend users. An administrator needs the user group too to enroll their own devices. No role permits approving another person's connection.
3. Generate a separate broker profile with `node code508.mjs init /private/new-broker`. Record and distribute its public fingerprint independently. Rotate before expiry, allow clients to review the new pin, and retain the old service during migration. Never upload endpoint private keys.
4. Install with `npm ci --ignore-scripts`. Start `node management.mjs` and `node broker.mjs` under supervision. Configure the following variables independently. Proxy the manager's HTTP port 8080 behind HTTPS. Leave it on loopback or an isolated network. Forward raw TCP to broker port 35082 without terminating TLS. Disable request-body and query logging.

| Setting | Service | Meaning |
| --- | --- | --- |
| OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_SECRET_FILE | manager | Exact issuer URL, public client ID and private file path |
| RELAY_DATABASE | manager | Persistent SQLite path with writable directory for WAL |
| RELAY_ORIGIN | manager | HTTPS portal origin without trailing slash |
| RELAY_PUBLIC_CERT, RELAY_BROKER | manager | Public PEM path and advertised DNS name with optional port |
| RELAY_TRUST_PROXY | manager | Use 1 only behind a gateway replacing X-Real-IP |
| RELAY_IDENTITY | broker | Directory containing device.key and device.pem |
| RELAY_HANDSHAKES_PER_MINUTE | broker | Per-source-IP handshake limit, default 180 |
| RELAY_SOCKET | both | Same private Unix socket, mode 0600 |
| RELAY_BIND | each | Per-process bind address, default 127.0.0.1 |

5. Check [Fleet](guide/fleet.png), [Staff](guide/staff.png) and [Activity](guide/audit.png). Daily and month-to-date UTC counters cover encrypted broker traffic in both directions. Peaks use per-pair concurrent streams and broker sample rates. Counters exclude direct traffic and can miss the last unsent interval on broker crash. Alerts appear in the portal for repeated TLS failures, refused connections, high traffic and expiring devices. Audit history is durable. The UI shows the last 100 events.

### Protocol and recovery

- Browser sessions use secure HTTP-only cookies. Authenticated GET `/v1/overview` returns the caller's view, usage, health and CSRF token. Browser POST `/v1/claim` previews a single-use confirmation. POST `/v1/actions` requires JSON, matching origin, X-CSRF and an Idempotency-Key UUID. Same-user replays return the original result. Changed bodies with the same key are rejected. Operations include confirm, request, approve, reject, disconnect, revoke, retire, rotate, limits, suspend and restore.
- POST `/v1/enroll` verifies possession of a public device certificate before reserving a short-lived, unowned identity. POST `/v1/device` accepts the device's separate polling secret. Neither operation creates a user or grants access. Keep TLS mandatory and rate-limit these endpoints. Device secrets are stored as digests on the service.
- The broker sends deduplicated usage samples to POST `/v1/sync` over the private socket every two seconds. Valid snapshots replace the allowlist atomically. Failed updates preserve valid unexpired grants for at most 15 seconds. Revocation closes the affected pair at the next sync. Managed endpoints check every five seconds and stop within a minute on manager outage.
- A browser session lasts up to eight hours. The manager rechecks UserInfo at mutation time and every minute. Staff removal revokes existing devices. If identity checks fail, admission leases expire within three minutes. Tokens live only in process memory. Sign in again after manager restarts or session expiry to renew eligibility. Never restore stale approvals from backups.
- Keep legacy pair files and connector profiles separate. Existing users can continue on the file-based service while enrolling new managed profiles. Do not start two direct listeners on the same host address and port.

## Verification evidence

Run `npm test` with OpenSSL 3 on PATH. Tests use disposable certificates and a local OIDC issuer. Portal screenshots above use synthetic data on an isolated staging stack. The [previous connection dialog](guide/relay-before.png), [508 Relay settings](guide/relay-ready.png) and [application consent step](guide/relay-pair.png) are rendered 508 Code browser-component tests with a simulated native bridge. The Mac connector was separately exercised against a Linux HTTP fixture. Native window activation, a real Authentik tenant and an authenticated application workspace require separate verification.
