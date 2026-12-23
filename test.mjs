import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import http from "node:http";
import { once } from "node:events";
import { mkdtempSync, copyFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { initialize } from "./code508.mjs";
import {
  local,
  appPort,
  host,
  client,
  identity,
  rendezvous,
  listen,
} from "./transport.mjs";

test(
  "direct, outage, encrypted fallback, invalid peer and recovery",
  { timeout: 30000 },
  async (t) => {
    const root = mkdtempSync(join(tmpdir(), "link-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const [a, b, c] = ["host", "client", "unknown"].map((x) => join(root, x));
    for (const dir of [a, b, c]) initialize(dir);
    for (const [src, dst] of [
      [a, b],
      [b, a],
      [a, c],
    ]) {
      copyFileSync(join(src, "device.pem"), join(dst, "peer.pem"));
    }
    const broker = join(root, "broker");
    initialize(broker);
    for (const dir of [a, b, c])
      copyFileSync(join(broker, "device.pem"), join(dir, "relay.pem"));
    copyFileSync(join(a, "device.pem"), join(broker, "test.host.pem"));
    copyFileSync(join(b, "device.pem"), join(broker, "test.client.pem"));
    const server = identity(a, true),
      device = identity(b, true);
    const marker = "private-fixture-508";
    let hits = 0;
    const app = http.createServer((req, res) => {
      hits++;
      res.end(marker);
    });
    app.on("upgrade", (_, socket) =>
      socket.end(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n" +
          marker,
      ),
    );
    const listeners = [app];
    t.after(() => {
      for (const s of listeners) if (s.listening) s.close();
    });
    // Never bind or dial the production app port in this fixture.
    const fixture = await listen(app, { host: local, port: 0 });
    const connect = net.connect;
    t.mock.method(net, "connect", (port, ...args) =>
      connect(
        port === appPort && args[0] === local ? fixture.port : port,
        ...args,
      ),
    );
    async function open(s, port = 0) {
      listeners.push(s);
      return {
        host: local,
        port: (await listen(s, { host: local, port })).port,
      };
    }
    const wire = [];
    const middle = rendezvous(broker);
    middle.on("secureConnection", (s) => s.on("data", (b) => wire.push(b)));
    const relay = await open(middle);
    const endpoint = host(server, relay);
    t.after(() => endpoint.stop());
    const direct = await open(endpoint.listener);
    const routes = [];
    const front = await open(
      client(device, direct, relay, (x) => routes.push(x)),
    );
    const get = async (target) =>
      (
        await fetch("http://127.0.0.1:" + target.port + "/" + marker, {
          headers: { connection: "close" },
          signal: AbortSignal.timeout(6000),
        })
      ).text();
    assert.equal(await get(front), marker);
    assert.deepEqual(routes, ["direct"]);
    await assert.rejects(get(await open(client(identity(c), direct, null))));
    await assert.rejects(
      get(await open(client(identity(c, true), null, relay))),
    );
    assert.equal(hits, 1);
    endpoint.listener.close();
    assert.equal(await get(front), marker);
    assert.equal(routes.at(-1), "relay");
    const ws = net.connect(front);
    ws.write(
      "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    );
    const [answer] = await once(ws, "data");
    assert.ok(answer.toString().includes("101 Switching Protocols"));
    assert.ok(answer.toString().includes(marker));
    ws.destroy();
    assert.ok(wire.length > 0);
    assert.ok(!Buffer.concat(wire).includes(Buffer.from(marker)));
    const recovered = host(server, null);
    await open(recovered.listener, direct.port);
    assert.equal(await get(front), marker);
    assert.equal(routes.at(-1), "direct");
    assert.equal(hits, 3);
  },
);
