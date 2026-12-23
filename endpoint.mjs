// The endpoint owns its private key. Only the public certificate and proof leave this machine.
import { execFileSync } from "node:child_process";
import { X509Certificate, createHash, randomBytes, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync, mkdirSync, renameSync } from "node:fs";
import { join } from "node:path";
import { isIPv4 } from "node:net";
import { client, host, identity, listen, local, linkPort, relayPort } from "./transport.mjs";

const hash = (s) => createHash("sha256").update(s).digest("hex");
const random = () => randomBytes(32).toString("hex");
const fingerprint = (pem) => new X509Certificate(pem).fingerprint256;
const read = (file) => readFileSync(file, "utf8");
const save = (path, data) => {
  writeFileSync(path + ".new", data, { mode: 0o600 });
  renameSync(path + ".new", path);
};
async function post(origin, path, input) {
  const url = new URL(origin);
  if (url.origin !== origin || url.protocol !== "https:") throw Error("Use an HTTPS relay origin");
  const r = await fetch(origin + "/v1/" + path, {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal: AbortSignal.timeout(6000),
  });
  if (!r.ok) throw Error("Relay request failed (" + r.status + ")");
  return r.json();
}
export function generate(dir) {
  mkdirSync(dir, { mode: 0o700 });
  const cfg = join(dir, "request.cnf");
  save(
    cfg,
    "[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nsubjectAltName=DNS:code508.local\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth,serverAuth\n",
  );
  execFileSync(
    "/usr/bin/openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "90",
      "-subj",
      "/CN=device-" + random().slice(0, 24),
      "-sha256",
      "-set_serial",
      "0x" + random().slice(0, 32),
      "-config",
      cfg,
      "-keyout",
      join(dir, "device.key"),
      "-out",
      join(dir, "device.pem"),
    ],
    { stdio: "ignore", timeout: 15000 },
  );
  chmodSync(join(dir, "device.key"), 0o600);
}
export async function enroll(dir, origin, name, role, ip = null) {
  const path = join(dir, "registration.json");
  if (!existsSync(dir)) generate(dir);
  const cert = read(join(dir, "device.pem"));
  const info = existsSync(path)
    ? JSON.parse(read(path))
    : { origin, name, role, ip, secret: random(), code: random() };
  if (info.origin !== origin || info.name !== name || info.role !== role || info.ip !== ip)
    throw Error("Use a separate profile for each device pairing");
  const claim = hash(info.code),
    poll = hash(info.secret);
  const proof = sign(
    "sha256",
    Buffer.from(JSON.stringify([name, role, ip, claim, poll])),
    read(join(dir, "device.key")),
  ).toString("base64");
  save(path, JSON.stringify(info));
  await post(origin, "enroll", { name, role, ip, cert, claim, poll, proof });
  return { url: origin + "/#confirm=" + info.code, pin: fingerprint(cert) };
}
function pin(value) {
  const cert = new X509Certificate(value);
  if (cert.ca || value.trim() !== cert.toString().trim() || Date.parse(cert.validTo) <= Date.now())
    throw Error("Invalid certificate");
  return cert.fingerprint256;
}
export function endpoint(dir, { mode = "auto", port = 0 } = {}) {
  const { origin, secret, role } = JSON.parse(read(join(dir, "registration.json")));
  if (!["auto", "direct", "relay"].includes(mode)) throw Error("Unknown route");
  const path = join(dir, "trusted.json");
  let trust = existsSync(path) ? JSON.parse(read(path)) : null;
  let service,
    live = false,
    stopped = false,
    busy = false,
    last,
    deadline = 0,
    route = null;
  const sockets = new Set();
  const routes = new Map();
  let status = { state: "pending" };
  function shutdown() {
    service?.stop();
    service = undefined;
    live = false;
    route = null;
    for (const s of sockets) s.destroy();
  }
  function track(s) {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
  }
  async function refresh(approval) {
    if (stopped || busy) return;
    busy = true;
    try {
      const r = await post(origin, "device", { secret });
      if (stopped) return;
      if (r.state !== "active") {
        shutdown();
        status = {
          state: r.state === "expired" ? "expired" : "pending",
          confirmed: r.confirmed === true,
        };
        return;
      }
      if (!Number.isFinite(r.expires) || r.expires <= Date.now()) throw Error("Expired grant");
      if (typeof r.broker !== "string" || !/^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$/.test(r.broker))
        throw Error("Invalid address");
      const [brokerHost, brokerPort] = r.broker.split(":");
      if (brokerPort && (+brokerPort > 65535 || +brokerPort < 1)) throw Error("Invalid port");
      if (
        r.ip !== null &&
        (!isIPv4(r.ip) ||
          !r.ip.startsWith("100.") ||
          +r.ip.split(".")[1] < 64 ||
          +r.ip.split(".")[1] > 127)
      )
        throw Error("Not a tailnet address");
      const snapshot = {
        origin,
        pair: r.pair,
        broker: r.broker,
        relayPin: pin(r.cert),
        peerPin: pin(r.peer),
        ip: r.ip,
      };
      const signature = hash(JSON.stringify(snapshot));
      if (signature !== trust?.signature) {
        shutdown();
        status = { state: "review", ...snapshot, signature };
        if (approval !== signature) return;
        save(join(dir, "peer.pem"), r.peer);
        save(join(dir, "relay.pem"), r.cert);
        save(path, JSON.stringify({ signature }));
        trust = { signature };
      }
      const direct = mode !== "relay" && r.ip ? { host: r.ip, port: linkPort } : null;
      const relay =
        mode !== "direct"
          ? { host: brokerHost, port: brokerPort ? Number(brokerPort) : relayPort }
          : null;
      if (!direct && !relay) {
        status = { state: "no-direct" };
        return;
      }
      deadline = Math.min(r.expires, Date.now() + 60000);
      if (!live) {
        const id = identity(dir, !!relay);
        if (
          id.pin !== snapshot.peerPin ||
          (relay && pin(id.relayCA.toString()) !== snapshot.relayPin)
        )
          throw Error("Changed pins");
        if (role === "client") {
          const server = client(id, direct, relay, (v, socket) => {
            routes.set(socket, v);
            route = v;
            socket.once("close", () => {
              routes.delete(socket);
              route = Array.from(routes.values()).at(-1) ?? null;
            });
          });
          server.on("connection", track);
          service = { stop: () => server.close() };
          const bound = await listen(server, { host: local, port });
          last = bound.port;
          port = last;
        } else {
          service = host(id, relay);
          service.listener.on("secureConnection", track);
          if (direct) {
            try {
              await listen(service.listener, direct);
            } catch (e) {
              if (!relay) throw e;
            }
          }
        }
        if (stopped) {
          shutdown();
          return;
        }
        live = true;
      }
      status = { state: "ready", port: last, pair: r.pair };
    } catch {
      if (!live || Date.now() >= deadline) {
        shutdown();
        status = { state: "unavailable" };
      }
    } finally {
      busy = false;
    }
  }
  const timer = setInterval(() => {
    if (live && Date.now() >= deadline) {
      shutdown();
      status = { state: "unavailable" };
    }
    void refresh();
  }, 5000);
  return {
    refresh,
    status: () => ({ ...status, route }),
    stop() {
      stopped = true;
      clearInterval(timer);
      shutdown();
    },
  };
}
