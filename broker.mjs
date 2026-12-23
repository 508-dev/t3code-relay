import { request } from "node:http";
import { randomUUID } from "node:crypto";
import { rendezvous, listen } from "./transport.mjs";

function sync(socketPath, data) {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath,
        method: "POST",
        path: "/v1/sync",
        headers: { "content-type": "application/json" },
        signal: AbortSignal.timeout(4000),
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("error", reject);
        res.on("data", (s) => {
          text += s;
          if (text.length > 4 * 1024 * 1024) res.destroy(Error("oversized"));
        });
        res.on("end", () => {
          try {
            if (res.statusCode !== 200) throw Error("unavailable");
            resolve(JSON.parse(text).grants);
          } catch (e) {
            reject(e);
          }
        });
      },
    );
    req.on("error", reject);
    req.end(JSON.stringify(data));
  });
}
export async function startBroker(dir, socket, bind, period = 2000) {
  const server = rendezvous(dir, true, Number(process.env.RELAY_HANDSHAKES_PER_MINUTE ?? 180));
  let pending,
    busy = false,
    deadline = 0,
    online = false,
    current = [];
  async function update() {
    if (Date.now() > deadline && online) {
      server.install([]);
      online = false;
      console.error("Approval lease ended. All broker connections closed.");
    }
    if (online && current.some((r) => r.expires <= Date.now())) {
      current = current.filter((r) => r.expires > Date.now());
      server.install(current);
    }
    if (busy) return;
    busy = true;
    try {
      pending ??= { key: randomUUID(), ...server.snapshot() };
      const rows = await sync(socket, pending);
      pending = null;
      if (
        !Array.isArray(rows) ||
        rows.some((r) => !Number.isFinite(r.expires) || r.expires <= Date.now())
      )
        throw Error();
      server.install(rows);
      current = rows;
      deadline = Date.now() + 15000;
      online = true;
    } catch {
      if (online) console.warn("Unable to refresh approvals");
    } finally {
      busy = false;
    }
  }
  await update();
  await listen(server, bind);
  const timer = setInterval(update, period);
  server.once("close", () => clearInterval(timer));
  return {
    server,
    update,
    stop() {
      clearInterval(timer);
      server.install([]);
      server.close();
    },
  };
}
if (import.meta.main) {
  await startBroker(process.env.RELAY_IDENTITY, process.env.RELAY_SOCKET, {
    host: process.env.RELAY_BIND ?? "127.0.0.1",
    port: 35082,
  });
}
