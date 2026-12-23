// TLS terminates on the two user devices. The rendezvous service only joins
// pairs of outbound TCP streams and never receives a private key.
import net from "node:net";
import tls from "node:tls";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { readFileSync, statSync, readdirSync } from "node:fs";
import { join } from "node:path";

export const local = "127.0.0.1";
export const appPort = 35080;
export const linkPort = 35081;
export const relayPort = 35082;

export function identity(dir, useRelay = false) {
  const keyPath = join(dir, "device.key");
  if (statSync(keyPath).mode & 0o077) throw Error("device.key must be private");
  const cert = readFileSync(join(dir, "device.pem"));
  const ca = readFileSync(join(dir, "peer.pem"));
  const self = new X509Certificate(cert);
  const peer = new X509Certificate(ca);
  if (self.fingerprint256 === peer.fingerprint256) throw Error("Pair two distinct devices");
  return {
    relayCA: useRelay ? readFileSync(join(dir, "relay.pem")) : null,
    pin: peer.fingerprint256,
    options: {
      ca,
      cert,
      key: readFileSync(keyPath),
      minVersion: "TLSv1.3",
      rejectUnauthorized: true,
    },
  };
}

function watch(s, timeout = 8000) {
  s.on("error", () => s.destroy());
  s.setKeepAlive(true, 15000);
  s.setTimeout(timeout, () => s.destroy());
  return s;
}

function joinStreams(a, b) {
  for (const [input, output] of [
    [a, b],
    [b, a],
  ]) {
    input.setTimeout(0);
    input.once("close", () => output.destroy());
    input.pipe(output);
  }
}

// A separate outer TLS connection enforces admission. The broker derives
// the channel from its admin-managed certificate pairs, never from wire input.
export function readPairs(dir) {
  const ca = [];
  const peers = new Map();
  const pairs = [];
  const files = readdirSync(dir);
  const hosts = files.filter((x) => x.endsWith(".host.pem")).sort();
  const clients = files.filter((x) => x.endsWith(".client.pem"));
  if (hosts.length !== clients.length) throw Error("Incomplete pair list");
  for (const name of hosts) {
    const ids = [name, name.replace(/\.host\.pem$/, ".client.pem")].map((file) => {
      const bytes = readFileSync(join(dir, file));
      const cert = new X509Certificate(bytes);
      if (
        cert.ca ||
        peers.has(cert.fingerprint256) ||
        bytes.toString().replaceAll("\r\n", "\n").trim() !== cert.toString().trim()
      )
        throw Error("Expected distinct end devices");
      ca.push(cert.toString());
      return cert.fingerprint256;
    });
    if (ids[0] === ids[1]) throw Error("Cannot pair a device with itself");
    pairs.push({ name: name.slice(0, -9), host: ids[0], client: ids[1] });
    for (const [i, id] of ids.entries()) peers.set(id, ids[1 - i]);
  }
  return { peers, ca, pairs };
}

export function rendezvous(dir, managed = false, handshakeLimit = 180) {
  if (!Number.isInteger(handshakeLimit) || handshakeLimit < 1 || handshakeLimit > 10000)
    throw Error("Invalid handshake limit");
  const credentials = {
    cert: readFileSync(join(dir, "device.pem")),
    key: readFileSync(join(dir, "device.key")),
    minVersion: "TLSv1.3",
  };
  const initial = managed ? { ca: [], peers: new Map() } : readPairs(dir);
  let grants = new Map();
  const metrics = new Map();
  let failures = 0,
    refused = 0;
  const attempts = new Map();
  let reset = 0;
  const active = new Map();
  let peers = initial.peers;
  const queues = new Map([...peers.keys()].map((id) => [id, new Set()]));
  const admitted = new Map();
  const server = tls.createServer(
    {
      ...credentials,
      ca: initial.ca,
      requestCert: true,
      rejectUnauthorized: true,
      handshakeTimeout: 6000,
    },
    (s) => {
      watch(s);
      const id = s.getPeerCertificate()?.fingerprint256;
      if (!s.authorized || !peers.has(id)) return s.destroy();
      admitted.set(s, id);
      s.once("close", () => admitted.delete(s));
      const other = queues.get(peers.get(id));
      const mate = other.values().next().value;
      if (!mate) {
        const q = queues.get(id);
        if (q.size >= 12) return s.destroy();
        q.add(s);
        s.once("close", () => q.delete(s));
        s.setTimeout(90000);
        return;
      }
      const grant = grants.get(id);
      if (grant) {
        const { owner, streams, id: pair } = grant;
        if ((active.get(owner) ?? 0) >= streams) {
          refused++;
          return s.destroy();
        }
        const stat = metrics.get(pair);
        active.set(owner, (active.get(owner) ?? 0) + 1);
        stat.connections++;
        stat.peak = Math.max(stat.peak, stat.connections);
        stat.last = Date.now();
        s.once("close", () => {
          active.set(owner, active.get(owner) - 1);
          stat.connections--;
        });
        for (const socket of [s, mate])
          socket.on("data", (chunk) => {
            stat.bytes += chunk.length;
            stat.last = Date.now();
          });
      }
      other.delete(mate);
      if (mate.destroyed) return s.destroy();
      mate.write("+");
      s.write("+");
      joinStreams(mate, s);
    },
  );
  // An operator explicitly reloads the entire allowlist after staging both files.
  // An invalid snapshot must leave both the TLS context and routing table alone.
  function apply(next) {
    server.setSecureContext({ ...credentials, ca: next.ca });
    for (const [socket, id] of admitted) {
      if (next.peers.get(id) !== peers.get(id)) socket.destroy();
    }
    for (const id of queues.keys()) {
      if (next.peers.get(id) !== peers.get(id)) queues.delete(id);
    }
    for (const id of next.peers.keys()) {
      if (!queues.has(id)) queues.set(id, new Set());
    }
    peers = next.peers;
    return next.pairs.length;
  }
  if (!managed) server.reloadPairs = () => apply(readPairs(dir));
  else {
    server.prependListener("connection", (socket) => {
      if (Date.now() > reset) {
        reset = Date.now() + 60000;
        attempts.clear();
      }
      const ip = socket.remoteAddress;
      if (!attempts.has(ip) && attempts.size >= 4096) {
        socket.destroy();
        return;
      }
      const n = (attempts.get(ip) ?? 0) + 1;
      attempts.set(ip, n);
      if (n > handshakeLimit) {
        refused++;
        socket.destroy();
      }
    });
    server.on("tlsClientError", () => failures++);
    let previous = "";
    server.install = (rows) => {
      const signature = JSON.stringify(
        rows.map((r) => [r.id, r.owner, r.updated, r.streams, r.host, r.client]),
      );
      if (signature === previous) return;
      const ca = [],
        next = new Map(),
        map = new Map();
      for (const row of rows) {
        if (!row.owner || !Number.isInteger(row.streams) || row.streams < 1 || row.streams > 64)
          throw Error("Invalid owner");
        const ids = [row.host, row.client].map((value) => {
          const cert = new X509Certificate(value);
          if (cert.ca || map.has(cert.fingerprint256)) throw Error("Invalid device");
          map.set(cert.fingerprint256, row);
          ca.push(cert.toString());
          return cert.fingerprint256;
        });
        next.set(ids[0], ids[1]);
        next.set(ids[1], ids[0]);
      }
      apply({ ca, peers: next, pairs: rows });
      for (const row of rows)
        if (!metrics.has(row.id))
          metrics.set(row.id, { id: row.id, connections: 0, peak: 0, bytes: 0, last: 0 });
      for (const [socket, id] of admitted) {
        if (map.get(id)?.updated !== grants.get(id)?.updated) socket.destroy();
      }
      grants = map;
      previous = signature;
    };
    let sampleStart = Date.now();
    server.snapshot = () => {
      const elapsed = Math.max(1, Date.now() - sampleStart);
      sampleStart = Date.now();
      const alerts = [];
      if (failures >= 5) alerts.push("Repeated TLS failures");
      if (refused) alerts.push("Connection limit reached");
      failures = refused = 0;
      const stats = [];
      const live = new Set([...grants.values()].map((g) => g.id));
      for (const [id, stat] of metrics) {
        if (stat.bytes > 104857600) alerts.push("High traffic");
        const online = new Set();
        for (const pin of admitted.values()) if (grants.get(pin)?.id === id) online.add(pin);
        stats.push({
          ...stat,
          devices: online.size,
          rate: Math.round((stat.bytes * 1000) / elapsed),
        });
        stat.bytes = 0;
        stat.peak = stat.connections;
        if (!live.has(id) && !stat.connections) metrics.delete(id);
      }
      return { stats, alerts: [...new Set(alerts)] };
    };
  }
  server.maxConnections = 128;
  return server;
}

function meet(address, role, id, ready) {
  if (!id.relayCA) throw Error("The relay certificate is required");
  const pin = new X509Certificate(id.relayCA).fingerprint256;
  const s = watch(
    tls.connect({
      ...address,
      ...id.options,
      ca: id.relayCA,
      servername: "code508.local",
    }),
    6000,
  );
  s.once("secureConnect", () => {
    if (!s.authorized || s.getPeerCertificate().fingerprint256 !== pin) return s.destroy();
    s.setTimeout(role === "H" ? 100000 : 6000);
    function receive() {
      const ack = s.read(1);
      if (!ack) return;
      s.off("readable", receive);
      if (ack[0] !== 43) return s.destroy();
      s.setTimeout(8000);
      ready(s);
    }
    s.on("readable", receive);
  });
  return s;
}

export function host(id, relay) {
  const listener = tls.createServer(
    {
      ...id.options,
      requestCert: true,
      handshakeTimeout: 8000,
    },
    (secure) => {
      if (!secure.authorized || secure.getPeerCertificate().fingerprint256 !== id.pin) {
        return secure.destroy();
      }
      watch(secure);
      const app = watch(net.connect(appPort, local));
      secure.once("close", () => app.destroy());
      app.once("close", () => secure.destroy());
      app.once("connect", () => joinStreams(secure, app));
    },
  );
  listener.maxConnections = 64;
  let stopped = false;
  const sockets = new Set();
  const timers = new Set();
  function request() {
    if (stopped) return;
    if (sockets.size >= 64) return schedule();
    let paired = false;
    const s = meet(relay, "H", id, (socket) => {
      paired = true;
      listener.emit("connection", socket);
      schedule(50);
    });
    sockets.add(s);
    s.once("close", () => {
      sockets.delete(s);
      if (!paired) schedule();
    });
  }
  function schedule(delay = 2500) {
    if (stopped) return;
    const timer = setTimeout(() => {
      timers.delete(timer);
      request();
    }, delay);
    timers.add(timer);
  }
  if (relay) for (let i = 0; i < 4; i++) request();
  return {
    listener,
    stop() {
      stopped = true;
      for (const timer of timers) clearTimeout(timer);
      for (const s of sockets) s.destroy();
      if (listener.listening) listener.close();
    },
  };
}

function connectPeer(id, address, viaRelay) {
  return new Promise((resolve, reject) => {
    let done = false;
    const fail = () => {
      if (!done) reject(Error("Peer unavailable or unverified"));
    };
    function handshake(socket) {
      socket.setTimeout(0);
      const secure = watch(
        tls.connect({
          ...id.options,
          socket,
          servername: "code508.local",
        }),
        6000,
      );
      secure.once("close", fail);
      secure.once("secureConnect", () => {
        if (!secure.authorized || secure.getPeerCertificate().fingerprint256 !== id.pin) {
          return secure.destroy();
        }
        done = true;
        resolve(secure);
      });
    }
    const raw = viaRelay ? meet(address, "C", id, handshake) : watch(net.connect(address), 1800);
    raw.once("close", fail);
    if (!viaRelay) raw.once("connect", () => handshake(raw));
  });
}

export function client(id, direct, relay, report = () => {}) {
  const server = net.createServer({ pauseOnConnect: true }, async (browser) => {
    watch(browser, 18000);
    for (const [address, fallback] of [
      [direct, false],
      [relay, true],
    ]) {
      if (!address || browser.destroyed) continue;
      let secure;
      try {
        secure = await connectPeer(id, address, fallback);
      } catch {
        continue;
      }
      if (browser.destroyed) return secure.destroy();
      // Never replay requests or WebSocket frames after a route drops.
      const route = fallback ? "relay" : "direct";
      report(route, browser);
      joinStreams(browser, secure);
      return;
    }
    browser.destroy();
  });
  server.maxConnections = 48;
  return server;
}

export async function listen(server, address) {
  server.listen(address);
  await once(server, "listening");
  return server.address();
}
