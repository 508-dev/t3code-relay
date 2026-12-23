import { enroll, endpoint } from "./endpoint.mjs";
import { createInterface } from "node:readline/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
const [dir, origin, name, ip] = process.argv.slice(2);
if (!dir || !origin || !name)
  throw Error("Usage: node enroll.mjs PROFILE HTTPS_ORIGIN HOST_NAME [TAILSCALE_IP]");
if (!existsSync(join(dir, "trusted.json"))) {
  const claim = await enroll(dir, origin, name, "host", ip || null);
  if (!process.stdout.isTTY && !process.env.RELAY_CONFIRM_FILE)
    throw Error("Run enrollment interactively or provide a private confirmation file");
  if (process.env.RELAY_CONFIRM_FILE) {
    const { writeFileSync } = await import("node:fs");
    writeFileSync(process.env.RELAY_CONFIRM_FILE, JSON.stringify(claim), {
      mode: 0o600,
      flag: "wx",
    });
  } else
    console.log("Confirm this host in your browser", claim.url, "\nDevice fingerprint", claim.pin);
}
const link = endpoint(dir);
await link.refresh();
let previous;
for (;;) {
  const s = link.status();
  if (previous !== s.state) {
    console.log("Host status", s.state);
    previous = s.state;
  }
  if (s.state === "expired") {
    link.stop();
    break;
  }
  if (s.state === "review") {
    if (!process.stdin.isTTY) {
      link.stop();
      throw Error("Interactive confirmation required");
    }
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    const answer = await rl.question(
      "Verify the Mac fingerprint " +
        s.peerPin +
        "\nBroker " +
        s.broker +
        " " +
        s.relayPin +
        "\nTrust this pair? [y/N] ",
    );
    rl.close();
    if (answer.toLowerCase() !== "y") {
      link.stop();
      break;
    }
    await link.refresh(s.signature);
  }
  await wait(1000);
}
