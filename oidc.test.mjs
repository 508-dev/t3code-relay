import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import tls from "node:tls";
import { fixture } from "./test/issuer.mjs";
import { management, provider, random } from "./management.mjs";
import { Registry } from "./registry.mjs";
import { enroll, endpoint, generate } from "./endpoint.mjs";

test("real OIDC code exchange, self-service enrollment, CSRF, expiry and membership loss", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "staff-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const cert = join(dir, "tls.pem"),
    key = join(dir, "server.key");
  execFileSync(
    "openssl",
    [
      "req",
      "-new",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-x509",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-days",
      "1",
      "-keyout",
      key,
      "-out",
      cert,
    ],
    { stdio: "ignore" },
  );
  const credentials = { key: readFileSync(key), cert: readFileSync(cert) };
  const saved = tls.getCACertificates("default");
  tls.setDefaultCACertificates([credentials.cert.toString()]);
  t.after(() => tls.setDefaultCACertificates(saved));
  let groups = ["508-relay-users"],
    backend;
  const server = await fixture(
    credentials,
    0,
    () => backend,
    () => groups,
  );
  const origin = "https://127.0.0.1:" + server.address().port;
  t.after(() => server.close());
  const auth = await provider(origin, "fixture", random());
  const registry = new Registry(":memory:");
  generate(join(dir, "broker"));
  const manager = await management({
    registry,
    auth,
    issuer: origin,
    origin,
    broker: "relay.example",
    cert: readFileSync(join(dir, "broker", "device.pem"), "utf8"),
    socket: join(dir, "socket"),
  });
  manager.api.listen(0, "127.0.0.1");
  await once(manager.api, "listening");
  backend = manager.api.address().port;
  t.after(() => {
    manager.close();
    registry.db.close();
  });
  let cookie = "";
  for (let path = "/login"; path !== "/"; ) {
    const response = await fetch(new URL(path, origin), {
      headers: { cookie },
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });
    assert.equal(response.status, 303);
    cookie = response.headers.get("set-cookie")?.split(";")[0] ?? cookie;
    path = response.headers.get("location");
    assert.notEqual(path, "/?denied");
  }
  const get = () => fetch(origin + "/v1/overview", { headers: { cookie } });
  const { csrf } = await (await get()).json();
  assert.ok(csrf);
  const post = (path, input, token = csrf) =>
    fetch(origin + "/v1/" + path, {
      method: "POST",
      headers: {
        cookie,
        origin,
        "x-csrf": token,
        "idempotency-key": crypto.randomUUID(),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(input),
    });
  assert.equal((await post("actions", {}, "missing")).status, 403);
  const devices = [];
  for (const role of ["host", "client"]) {
    const claim = await enroll(join(dir, role), origin, role, role);
    const secret = claim.url.split("=")[1];
    const device = await (await post("claim", { secret })).json();
    assert.equal(device.pin, claim.pin);
    assert.equal(
      (await post("actions", { action: "confirm", target: device.id, secret })).status,
      200,
    );
    devices.push(device);
  }
  const { id } = await (
    await post("actions", { action: "request", target: devices[0].id, client: devices[1].id })
  ).json();
  assert.equal(
    (await post("actions", { action: "approve", target: id, pins: devices.map((d) => d.pin) }))
      .status,
    200,
  );
  const client = endpoint(join(dir, "client"));
  t.after(() => client.stop());
  await client.refresh();
  assert.equal(client.status().state, "review");
  await client.refresh(client.status().signature);
  assert.equal(client.status().state, "ready");
  groups = [];
  await manager.sweep();
  assert.equal((await get()).status, 401);
  await client.refresh();
  assert.equal(client.status().state, "expired");
  assert.equal(registry.grants().length, 0);
});
