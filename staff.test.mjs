import { test } from "node:test";
import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { Registry, digest } from "./registry.mjs";
import { management, random } from "./management.mjs";
import { identity, host, client, listen, local, appPort } from "./transport.mjs";
import { startBroker } from "./broker.mjs";
import { generate } from "./endpoint.mjs";
import net from "node:net";

const users = ["508-relay-users"],
  admins = ["508-relay-admins"];
export function login(db, sub, groups = users) {
  return db.identity(
    "https://sso.invalid/",
    { sub, groups, preferred_username: sub },
    Date.now() + 600000,
  ).id;
}
export function device(db, root, uid, name, role) {
  const dir = join(root, randomUUID());
  generate(dir);
  const code = random(),
    secret = random(),
    claim = digest(code),
    poll = digest(secret);
  const input = {
    name,
    role,
    ip: null,
    cert: readFileSync(join(dir, "device.pem"), "utf8"),
    claim,
    poll,
    proof: sign(
      "sha256",
      Buffer.from(JSON.stringify([name, role, null, claim, poll])),
      readFileSync(join(dir, "device.key")),
    ).toString("base64"),
  };
  const { id } = db.enroll(input);
  assert.equal(db.enroll(input).id, id);
  assert.throws(() => db.enroll({ ...input, role: role === "host" ? "client" : "host" }));
  const d = db.claim(code);
  db.mutate(uid, randomUUID(), { action: "confirm", target: id, secret: code });
  assert.throws(() => db.claim(code));
  return { ...d, dir, secret };
}
function setup(t) {
  const root = mkdtempSync(join(tmpdir(), "508-"));
  const path = join(root, "state.sqlite"),
    db = new Registry(path);
  t.after(() => {
    db.db.close();
    rmSync(root, { recursive: true, force: true });
  });
  return { root, path, db };
}
test("explicit membership, ownership, self approval, idempotency, limits, suspension and persistent audit", (t) => {
  const { db, root, path } = setup(t);
  assert.throws(() => login(db, "outsider", []));
  const uid = login(db, "owner"),
    other = login(db, "other"),
    admin = login(db, "ops", admins);
  const a = device(db, root, uid, "Work Mac", "client"),
    b = device(db, root, uid, "Build host", "host"),
    c = device(db, root, other, "Lab host", "host");
  const run = (u, action, target, body = {}) =>
    db.mutate(u, randomUUID(), { action, target, ...body });
  assert.throws(() => run(uid, "request", c.id, { client: a.id }));
  const pair = run(uid, "request", b.id, { client: a.id });
  assert.equal(db.poll(a.secret).state, "pending");
  assert.equal(db.grants().length, 0);
  const approve = { action: "approve", target: pair.id, pins: [a.pin, b.pin] };
  for (const u of [admin, other]) assert.throws(() => db.mutate(u, randomUUID(), approve));
  assert.throws(() => run(uid, "approve", pair.id, { pins: [c.pin, b.pin] }));
  const key = randomUUID();
  db.mutate(uid, key, approve);
  db.mutate(uid, key, approve);
  assert.throws(() => db.mutate(uid, key, { ...approve, action: "revoke" }));
  assert.equal(db.view(other).pairs.length, 0);
  assert.equal(db.view(admin).events.filter((e) => e.action === "approve").length, 1);
  assert.equal(db.poll(a.secret).state, "active");
  assert.throws(() => run(uid, "limits", uid, { cap: 1, streams: 1 }));
  run(admin, "limits", uid, { cap: 2, streams: 1 });
  assert.equal(db.grants()[0].streams, 1);
  const reboot = new Registry(path);
  assert.equal(reboot.grants().length, 1);
  reboot.db.close();
  run(uid, "disconnect", pair.id);
  assert.equal(db.grants().length, 0);
  db.mutate(uid, randomUUID(), approve);
  run(admin, "suspend", uid);
  assert.throws(() => db.view(uid));
  assert.equal(db.grants().length, 0);
  run(admin, "restore", uid);
  assert.equal(db.grants().length, 0);
});
test("Unix socket sync, live forwarding, accounting, rate limits and loss of group membership", {
  timeout: 30000,
}, async (t) => {
  const { db, root } = setup(t);
  const uid = login(db, "owner"),
    admin = login(db, "admin", admins);
  const a = device(db, root, uid, "Mac", "client"),
    b = device(db, root, uid, "Linux", "host");
  const dir = join(root, "broker");
  generate(dir);
  const socket = join(root, "c.sock");
  const manager = await management({ registry: db, socket, origin: "https://fixture.invalid" });
  t.after(() => manager.close());
  const broker = await startBroker(dir, socket, { host: local, port: 0 });
  t.after(() => broker.stop());
  const relay = { host: local, port: broker.server.address().port };
  const app = createServer((req, res) => res.end("ok"));
  const fixture = await listen(app, { host: local, port: 0 });
  t.after(() => app.close());
  const connect = net.connect;
  t.mock.method(net, "connect", (port, ...args) =>
    connect(port === appPort && args[0] === local ? fixture.port : port, ...args),
  );
  const { id } = db.mutate(uid, randomUUID(), { action: "request", target: b.id, client: a.id });
  db.mutate(uid, randomUUID(), { action: "approve", target: id, pins: [a.pin, b.pin] });
  db.mutate(admin, randomUUID(), { action: "limits", target: uid, streams: 1, cap: 8 });
  await broker.update();
  for (const d of [a, b]) {
    writeFileSync(join(d.dir, "peer.pem"), db.poll(d.secret).peer);
    writeFileSync(join(d.dir, "relay.pem"), readFileSync(join(dir, "device.pem")));
  }
  const h = host(identity(b.dir, true), relay),
    c = client(identity(a.dir, true), null, relay);
  t.after(() => {
    h.stop();
    c.close();
  });
  const front = await listen(c, { host: local, port: 0 });
  const s = net.connect({ host: local, port: front.port });
  s.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
  assert.match(String((await once(s, "data"))[0]), /200 OK/);
  await assert.rejects(
    fetch("http://127.0.0.1:" + front.port, { signal: AbortSignal.timeout(3000) }),
  );
  await broker.update();
  assert.equal(db.view(uid).stats[0].connections, 1);
  assert(db.view(uid).usage[0].bytes > 0);
  const closed = new Promise((resolve) => s.once("close", resolve));
  s.once("error", (e) => assert.equal(e.code, "ECONNRESET"));
  assert.throws(() => login(db, "owner", []));
  await broker.update();
  await closed;
  assert.equal(db.grants().length, 0);
});

test("rotation revokes the old device, requires new approval and preserves unrelated grants", (t) => {
  const { db, root } = setup(t);
  const uid = login(db, "owner"),
    admin = login(db, "operator", admins);
  const run = (action, target, extra = {}) =>
    db.mutate(uid, randomUUID(), { action, target, ...extra });
  const first = device(db, root, uid, "Mac", "client"),
    second = device(db, root, uid, "Linux", "host");
  function pair(a, b) {
    const { id } = run("request", b.id, { client: a.id });
    run("approve", id, { pins: [a.pin, b.pin] });
    return id;
  }
  pair(first, second);
  const kept = pair(
    device(db, root, uid, "Other Mac", "client"),
    device(db, root, uid, "Other Linux", "host"),
  );
  run("rotate", first.id);
  assert.equal(db.poll(first.secret).state, "expired");
  assert.deepEqual(
    db.grants().map((g) => g.id),
    [kept],
  );
  const replacement = device(db, root, uid, "Mac", "client");
  const { id } = run("request", second.id, { client: replacement.id });
  assert.throws(() => run("approve", id, { pins: [first.pin, second.pin] }));
  run("approve", id, { pins: [replacement.pin, second.pin] });
  assert.equal(db.grants().length, 2);
  assert(db.view(admin).events.some((e) => e.action === "rotate"));
  const sample = {
    key: randomUUID(),
    alerts: ["High traffic"],
    stats: [{ id, bytes: 50, peak: 1, connections: 0, devices: 0, last: Date.now(), rate: 25 }],
  };
  db.sample(sample);
  db.sample(sample);
  assert.equal(db.view(uid).usage[0].bytes, 50);
  assert.throws(() => db.sample({ ...sample, stats: [{}] }));
  assert.equal(db.grants().length, 2);
});
