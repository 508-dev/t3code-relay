// Disposable smoke fixture. The private device keys stay on the test machine.
import assert from "node:assert/strict";
import http from "node:http";
import { join } from "node:path";
import { initialize } from "./code508.mjs";
import {
  host,
  client,
  identity,
  listen,
  local,
  appPort,
} from "./transport.mjs";
import { copyFileSync } from "node:fs";
const [mode, root] = process.argv.slice(2);
const a = join(root, "a"),
  b = join(root, "b");
if (mode === "init") {
  initialize(a);
  initialize(b);
  copyFileSync(join(a, "device.pem"), join(b, "peer.pem"));
  copyFileSync(join(b, "device.pem"), join(a, "peer.pem"));
} else if (mode === "test") {
  const broker = { host: local, port: 35082 };
  for (const dir of [a, b])
    copyFileSync(join(root, "relay.pem"), join(dir, "relay.pem"));
  const app = http.createServer((_, res) => res.end("508-fixture"));
  await listen(app, { host: local, port: appPort });
  const endpoint = host(identity(a, true), broker);
  const front = client(identity(b, true), null, broker);
  try {
    const { port } = await listen(front, { host: local, port: 0 });
    const response = await fetch("http://127.0.0.1:" + port + "/", {
      headers: { connection: "close" },
      signal: AbortSignal.timeout(12000),
    });
    assert.equal(await response.text(), "508-fixture");
    console.log("Paired relay roundtrip passed");
  } finally {
    endpoint.stop();
    front.close();
    app.close();
  }
} else throw Error("Expected init or test");
