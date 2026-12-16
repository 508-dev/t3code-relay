// Run in an isolated test network with the patched web host built first.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, copyFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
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
  "built 508 server requires separate pairing through the encrypted route",
  { timeout: 40000 },
  async (t) => {
    const base = resolve(process.env.CODE508_SOURCE ?? "../t3code-508");
    const bin = join(base, "apps/server/dist/bin.mjs");
    const root = mkdtempSync(join(tmpdir(), "paired-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const env = {
      HOME: root,
      PATH: process.env.PATH,
      T3CODE_HOME: join(root, "state"),
      DO_NOT_TRACK: "1",
      T3CODE_OTEL_SDK_DISABLED: "true",
      CODE508_PAIRED_HOST: "1",
    };
    const policy = spawnSync(process.execPath, [bin, "policy", "show"], {
      cwd: root,
      env,
      encoding: "utf8",
    });
    assert.equal(policy.status, 0);
    assert.match(policy.stdout, /508-dev/);
    assert.match(policy.stdout, /"remote"/);
    assert.match(policy.stdout, /"connect": false/);
    assert.match(policy.stdout, /"telemetry": false/);
    const serve = [
      bin,
      "serve",
      "--port",
      String(appPort),
      "--no-browser",
      "--host",
    ];
    const rejected = spawnSync(process.execPath, [...serve, "0.0.0.0"], {
      cwd: root,
      env,
      timeout: 10000,
      encoding: "utf8",
    });
    assert.equal(rejected.status, 1);
    assert.ok(
      (rejected.stderr + rejected.stdout).includes(
        "does not allow remote clients",
      ),
    );
    const worker = spawn(process.execPath, [...serve, local], {
      cwd: root,
      env,
      stdio: "ignore",
    });
    t.after(async () => {
      if (worker.exitCode === null && !worker.signalCode) {
        const exited = once(worker, "exit");
        worker.kill();
        const deadline = setTimeout(() => worker.kill("SIGKILL"), 3000);
        await exited;
        clearTimeout(deadline);
      }
    });
    for (let i = 0; i < 70; i++) {
      assert.equal(worker.exitCode, null);
      try {
        if (
          (
            await fetch(
              "http://127.0.0.1:" + appPort + "/.well-known/t3/environment",
            )
          ).ok
        )
          break;
      } catch {}
      await wait(200);
    }
    const a = join(root, "a"),
      b = join(root, "b");
    initialize(a);
    initialize(b);
    copyFileSync(join(a, "device.pem"), join(b, "peer.pem"));
    copyFileSync(join(b, "device.pem"), join(a, "peer.pem"));
    const broker = join(root, "broker");
    initialize(broker);
    for (const dir of [a, b])
      copyFileSync(join(broker, "device.pem"), join(dir, "relay.pem"));
    copyFileSync(join(a, "device.pem"), join(broker, "test.host.pem"));
    copyFileSync(join(b, "device.pem"), join(broker, "test.client.pem"));
    const middle = rendezvous(broker);
    const addr = {
      host: local,
      port: (await listen(middle, { host: local, port: 0 })).port,
    };
    const endpoint = host(identity(a, true), addr);
    const front = client(identity(b, true), null, addr);
    t.after(() => {
      endpoint.stop();
      front.close();
      middle.close();
    });
    const url =
      "http://127.0.0.1:" +
      (await listen(front, { host: local, port: 0 })).port;
    const request = (path, method = "GET") =>
      fetch(url + path, {
        method,
        headers: { connection: "close" },
        signal: AbortSignal.timeout(5000),
      });
    const index = await request("/");
    assert.equal(index.status, 200);
    assert.match(index.headers.get("content-type"), /html/);
    const auth = await (await request("/api/auth/session")).json();
    assert.equal(auth.authenticated, false);
    const ticket = await request("/api/auth/websocket-ticket", "POST");
    assert.ok([401, 403].includes(ticket.status));
  },
);
