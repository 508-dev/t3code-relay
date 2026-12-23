import { test } from "node:test";
import assert from "node:assert/strict";
import tls from "node:tls";
import { once } from "node:events";
import {
  copyFileSync,
  mkdtempSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { initialize } from "./code508.mjs";
import {
  local,
  listen,
  identity,
  readPairs,
  rendezvous,
} from "./transport.mjs";

test("reload admits new pairs, preserves unrelated streams and disconnects revoked devices", {
  timeout: 15000,
}, async (t) => {
  const root = mkdtempSync(join(tmpdir(), "broker-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const [dir, a, b, c, d] = ["broker", "a", "b", "c", "d"].map((name) =>
    join(root, name),
  );
  for (const folder of [dir, a, b, c, d]) initialize(folder);
  for (const folder of [a, b, c, d])
    copyFileSync(join(dir, "device.pem"), join(folder, "peer.pem"));
  const server = rendezvous(dir);
  const address = await listen(server, { host: local, port: 0 });
  const sockets = new Set();
  t.after(() => {
    for (const socket of sockets) socket.destroy();
    server.close();
  });
  function connect(folder) {
    const socket = tls.connect({
      host: local,
      port: address.port,
      servername: "code508.local",
      ...identity(folder).options,
    });
    socket.on("error", () => socket.destroy());
    sockets.add(socket);
    return socket;
  }
  const closed = (socket) =>
    new Promise((resolve) => socket.once("close", resolve));
  const send = async (sender, receiver) => {
    const answer = once(receiver, "data");
    sender.write("test");
    assert.equal((await answer)[0].toString(), "test");
  };
  const pair = async (first, second) => {
    const streams = [connect(first), connect(second)];
    await Promise.all(
      streams.map(async (socket) =>
        assert.equal((await once(socket, "data"))[0].toString(), "+"),
      ),
    );
    return streams;
  };
  const approve = (prefix, first, second) => {
    copyFileSync(join(first, "device.pem"), join(dir, prefix + ".host.pem"));
    copyFileSync(join(second, "device.pem"), join(dir, prefix + ".client.pem"));
  };
  await closed(connect(a));
  approve("one", a, b);
  assert.equal(server.reloadPairs(), 1);
  const one = await pair(a, b);
  const waiting = connect(a);
  await once(waiting, "secureConnect");
  approve("two", c, d);
  assert.equal(server.reloadPairs(), 2);
  assert.deepEqual(
    readPairs(dir).pairs.map((x) => x.name),
    ["one", "two"],
  );
  const two = await pair(c, d);
  await send(...one);
  writeFileSync(join(dir, "bad.host.pem"), "invalid");
  assert.throws(() => server.reloadPairs());
  assert.throws(() => readPairs(dir));
  await send(...two);
  approve("bad", a, d);
  assert.throws(() => server.reloadPairs());
  const disconnected = [...one, waiting].map(closed);
  for (const name of ["bad", "one"])
    for (const type of ["host", "client"]) {
      const path = join(dir, name + "." + type + ".pem");
      renameSync(path, path + ".removed");
    }
  assert.equal(server.reloadPairs(), 1);
  await Promise.all(disconnected);
  await closed(connect(b));
  await send(...two);
  assert.equal(server.address().port, address.port);
});
