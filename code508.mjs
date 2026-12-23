import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { isIPv4 } from "node:net";
import { X509Certificate } from "node:crypto";
import {
  identity,
  client,
  host,
  rendezvous,
  readPairs,
  listen,
  local,
  appPort,
  linkPort,
  relayPort,
} from "./transport.mjs";

export function initialize(dir) {
  process.umask(0o077);
  mkdirSync(dir, { mode: 0o700 });
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-days",
      "90",
      "-subj",
      "/CN=code508.local",
      "-addext",
      "subjectAltName=DNS:code508.local",
      "-addext",
      "basicConstraints=critical,CA:FALSE",
      "-addext",
      "extendedKeyUsage=clientAuth,serverAuth",
      "-keyout",
      join(dir, "device.key"),
      "-out",
      join(dir, "device.pem"),
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  return new X509Certificate(readFileSync(join(dir, "device.pem")))
    .fingerprint256;
}

function tailnet(ip) {
  if (
    !isIPv4(ip) ||
    !ip.startsWith("100.") ||
    +ip.split(".")[1] < 64 ||
    +ip.split(".")[1] > 127
  ) {
    throw Error("Use the host's Tailscale IPv4 address or -");
  }
  return { host: ip, port: linkPort };
}

export async function main([mode, dir, ip = "-", broker = "-"]) {
  if (mode === "init")
    return console.log("Public fingerprint", initialize(dir));
  if (mode === "pairs") {
    console.log(JSON.stringify(readPairs(dir).pairs, null, 2));
    return;
  }
  if (mode === "relay") {
    const address = ip === "-" ? local : ip;
    if (!isIPv4(address)) throw Error("Expected a relay bind IPv4 address");
    const server = rendezvous(dir);
    process.on("SIGHUP", () => {
      try {
        console.log("Reloaded certificate pairs:", server.reloadPairs());
      } catch {
        console.error("Rejected pair list. Previous approvals still active.");
      }
    });
    await listen(server, { host: address, port: relayPort });
    return console.log("Rendezvous listening", address, relayPort);
  }
  const id = identity(dir, broker !== "-");
  const direct = ip === "-" ? null : tailnet(ip);
  const relay = broker === "-" ? null : { host: broker, port: relayPort };
  if (!direct && !relay) throw Error("Supply at least one route");
  if (mode === "client") {
    await listen(
      client(id, direct, relay, (route) =>
        console.log("Encrypted path:", route),
      ),
      { host: local, port: appPort },
    );
    return console.log(
      "Open the host pairing URL on http://127.0.0.1:" + appPort,
    );
  }
  if (mode !== "host") throw Error("Expected init, relay, host or client");
  const endpoint = host(id, relay);
  if (direct) {
    // The relay remains usable when the host starts without a tailnet address.
    const bind = async () => {
      try {
        await listen(endpoint.listener, direct);
        console.log("Direct listener ready");
      } catch (e) {
        if (!relay || e.code !== "EADDRNOTAVAIL") {
          endpoint.stop();
          throw e;
        }
        setTimeout(bind, 15000);
      }
    };
    await bind();
  }
  if (relay) console.log("Relay fallback configured");
}
if (import.meta.main) await main(process.argv.slice(2));
