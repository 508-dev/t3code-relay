import { randomUUID } from "node:crypto";
import { readFileSync, mkdirSync, readdirSync, writeFileSync, renameSync } from "node:fs";
import { join } from "node:path";
import { enroll, endpoint } from "./endpoint.mjs";

// Only typed status and public fingerprints go to renderer windows.
export function desktop(root, { open, confirm }) {
  const sessions = new Map();
  const directory = (id) => join(root, id);
  const file = (id) => join(directory(id), "client.json");
  function save(profile) {
    writeFileSync(file(profile.id) + ".tmp", JSON.stringify(profile), { mode: 0o600 });
    renameSync(file(profile.id) + ".tmp", file(profile.id));
  }
  function start(profile) {
    const link = profile.paused
      ? null
      : endpoint(directory(profile.id), { mode: profile.mode, port: profile.port });
    sessions.set(profile.id, { profile, link });
    if (link) void link.refresh();
  }
  mkdirSync(root, { mode: 0o700, recursive: true });
  for (const id of readdirSync(root)) {
    if (!/^[a-f0-9-]{36}$/.test(id)) continue;
    try {
      const p = JSON.parse(readFileSync(file(id), "utf8"));
      if (
        p.id === id &&
        Number.isInteger(p.port) &&
        (p.port === 0 || (p.port >= 1024 && p.port <= 65535))
      )
        start(p);
    } catch {
      continue;
    }
  }
  function list() {
    return Array.from(sessions.values(), ({ profile: p, link }) => {
      const state = link?.status() ?? { state: "paused" };
      if (state.port && state.port !== p.port) {
        p.port = state.port;
        save(p);
      }
      return {
        id: p.id,
        name: p.name,
        origin: p.origin,
        mode: p.mode,
        pin: p.pin,
        port: state.port ?? null,
        state: state.state,
        route: state.route ?? null,
      };
    });
  }
  async function run(action) {
    if (action.type === "list") return list();
    if (action.type === "add") {
      const { name, origin } = action;
      if (
        !/^[\p{L}\p{N} ._@-]{1,60}$/u.test(name) ||
        name.trim() !== name ||
        origin.length > 256 ||
        new URL(origin).origin !== origin ||
        !origin.startsWith("https://")
      )
        throw Error("Invalid name or address");
      if (
        !(await confirm(
          "Register " + name + "?",
          origin +
            " will receive this profile’s public device certificate. Verify the relay address before continuing.",
        ))
      )
        return list();
      const id = randomUUID();
      const { url, pin } = await enroll(directory(id), origin, name, "client");
      const p = { id, name, origin, mode: "auto", paused: false, pin, port: 0 };
      save(p);
      start(p);
      await open(url);
      return list();
    }
    const entry = sessions.get(action.id);
    if (!entry) throw Error("Unknown computer");
    const { profile: p, link } = entry;
    if (action.type === "review") {
      const s = link?.status();
      if (
        s?.state === "review" &&
        (await confirm(
          "Trust this route for " + p.name + "?",
          p.origin +
            "\n\nHost fingerprint\n" +
            s.peerPin +
            "\n\nBroker " +
            s.broker +
            "\n" +
            s.relayPin +
            "\n\nCompare both fingerprints before connecting.",
        ))
      )
        await link.refresh(s.signature);
    } else if (action.type === "portal") {
      const pending = link?.status().state === "pending" && !link.status().confirmed;
      const { code } = JSON.parse(readFileSync(join(directory(p.id), "registration.json"), "utf8"));
      await open(p.origin + (pending ? "/#confirm=" + code : "/"));
    } else if (action.type === "mode" || action.type === "pause") {
      link?.stop();
      if (action.type === "mode") p.mode = action.mode;
      p.paused = action.type === "pause";
      save(p);
      start(p);
    }
    return list();
  }
  return {
    run,
    stop() {
      for (const entry of sessions.values()) entry.link?.stop();
      sessions.clear();
    },
  };
}
