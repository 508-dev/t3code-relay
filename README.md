# 508 Code Relay

A self-hosted, experimental connection for two devices running a local coding environment. The host serves its own web client. The client runs a small Node connector and opens that web client on loopback. No vendor account, hosted JavaScript or hosted relay is required. This is an independent project, unaffiliated with and not endorsed by T3 Tools, Inc. It does not implement the T3 Connect protocol.

## Choose a deployment

- **[Private team relay](docs/managed.md)** adds OIDC sign-in, self-service approval of your own computers, usage reporting, rotation and live revocation. Start with the [pairing guide](docs/managed.md#pair-your-mac-and-linux-host).
- **File-based relay** keeps the original operator-managed pairs. The rest of this page describes that mode.

## Trust model

- The direct route uses TLS 1.3 with mutual certificate authentication on a Tailscale IPv4 address. Both devices check the exact peer certificate. The host address range check is a guardrail, not proof of tailnet membership.
- When direct connection setup fails, the connectors can join through a broker. Both connect outbound. An outer mutually authenticated TLS connection admits only certificate pairs installed by the operator. Inside it, a separate device-to-device TLS session protects HTTP and WebSocket traffic. Use a different certificate on each device and on the broker.
- The broker can observe device certificates, connection metadata, sizes and timing. It can disrupt service. Verify endpoint fingerprints independently of the broker. The broker must never receive endpoint private keys.
- The client only retries before forwarding application bytes. Open streams must reconnect after an outage. New connections try direct first. There is no offline queue.
- The browser-to-connector and host-to-application hops use local HTTP. Use trusted single-user devices. The device certificate is additional to the application's own authorization. Protect pairing links, browser state and private keys. This does not control provider traffic, compromised endpoints, or the underlying coding agent.
- The example is for small, private installations. It has no independent security audit, automatic enrollment, rate-limiting service, mobile background service or certificate rotation. Do not expose an unrestricted public listener.

## Set up a pair

Use Node 24.18+ and OpenSSL 3. On **each** device run the following with a new directory outside the checkout.

```sh
node code508.mjs init "$HOME/.code508-link"
```

Trade only the public `device.pem` files over an authenticated channel. Save the other device's file as `peer.pem` in the same directory. Compare the printed fingerprints with `openssl x509 -in peer.pem -noout -sha256 -fingerprint` in that directory. Each certificate lasts 90 days. Keep `device.key` owner-only. Never commit the directory.

On the host, run the [paired web host](https://github.com/508-dev/t3code/pull/1) on 127.0.0.1 port 35080. The desktop's default local mode is separate. In another terminal on the host, then separately on the other device, supply the **host's** Tailscale IPv4 address.

```sh
# Host
node code508.mjs host "$HOME/.code508-link" "$HOST_TAILSCALE_IP"
# Client
node code508.mjs client "$HOME/.code508-link" "$HOST_TAILSCALE_IP"
```

The direct listener uses TCP 35081. Limit access in your tailnet policy. Open the host's private application pairing link on the client using the same loopback origin at 127.0.0.1 port 35080. Keep both connectors running. The client cannot share that port with another instance. Android requires a suitable local Node runtime for this prototype. There is no bundled APK or iOS connector.

## Optional fallback

On a separate trusted administration machine or the relay host, create the broker identity in a fresh directory with `node code508.mjs init devices`. For the included Compose file the container UID is 1000. Ensure it can read the directory without making the key public.

1. Verify both users and fingerprints, then copy their public certificates to `devices/example.host.pem` and `devices/example.client.pem`. Each new pair needs a unique prefix and distinct certificates. An empty list admits nobody.
2. Give both devices a verified copy of the broker's **public** `devices/device.pem` as `relay.pem` beside their own `peer.pem`.
3. Run `docker compose up -d --build`. The example publishes TCP 35082 only on the broker's loopback interface. Restrict administrative access and Docker network membership. Only explicitly authorized operators should handle enrollment.
4. On each device with existing authorized SSH access to the broker, run `ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:35082:127.0.0.1:35082 BROKER_ALIAS`. Use a verified SSH host key and a route independent of Tailscale. Do not grant a shell account merely to use this service.
5. Append `127.0.0.1` to the host and client commands above. For relay-only operation replace the Tailscale address with `-`. Both devices must be able to reach the broker.

## Manage approved devices

An operator with write access to the broker’s devices directory approves a pair. There is no web admin endpoint or self-enrollment. Keep this directory outside the image, readable by the container and writable only by the operator.

1. Check both device fingerprints with the owners. Give each pair a unique name. Copy the host and client **public** certificates to matching files such as `studio.host.pem` and `studio.client.pem`. Each device can belong to one pair. To revoke a pair, move both files outside the directory.
2. Check the complete proposed list with `docker compose exec -T rendezvous node code508.mjs pairs /devices`. This reads the files on disk. It shows the pair names and both fingerprints.
3. On a broker built with reload support, apply the list with `docker compose kill -s SIGHUP rendezvous`. Check `docker compose logs --tail 10 rendezvous` for **Reloaded certificate pairs** and the expected count. Older brokers need a one-time upgrade before using this signal. Sending it to an older build may stop the process.
4. A rejected update leaves the last approved list active. Correct the files and retry. For urgent revocation, stop the service if you cannot confirm the reload. Keep a known-good copy of the complete list before editing.

Reload closes the waiting and active connections of removed or reassigned devices. Other pairs stay connected. A broker reload does not rotate the broker’s own certificate or change direct routes. For full revocation, also stop both endpoint connectors, remove peer trust and revoke the application session. Stop the example with `docker compose down`.

## Verification

Run `node --test test.mjs reload.test.mjs`. The fixtures use disposable identities and ephemeral loopback ports. They cover direct access, rejection, fallback, HTTP, WebSocket upgrade, opaque payloads, direct recovery and live pair updates. For integration, set `CODE508_SOURCE` to the patched build worktree and run `node --test integration.mjs` **inside a network-isolated disposable test environment** with port 35080 free.

The optional `smoke.mjs` uses a disposable pair for an operator-controlled live round trip. Run `node smoke.mjs init DIRECTORY` with a new empty private directory. Enroll its a and b public certificates as a temporary pair, place the public broker certificate at DIRECTORY/relay.pem and run `node smoke.mjs test DIRECTORY` with the SSH forward active. Revoke the temporary pair immediately afterwards.
