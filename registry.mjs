import { DatabaseSync } from "node:sqlite";
import { createHash, randomUUID, X509Certificate, verify } from "node:crypto";
import { isIPv4 } from "node:net";

export function check(ok, status = 400, message = "Invalid request") {
  if (!ok) throw Object.assign(new Error(message), { status });
}
export const digest = (s) => createHash("sha256").update(s).digest("hex");
const validName = (s) =>
  typeof s === "string" && /^[\p{L}\p{N} ._@-]{1,60}$/u.test(s) && s.trim() === s;
const hashPattern = /^[a-f0-9]{64}$/;
const DAY = 86400000;
export class Registry {
  constructor(file) {
    this.db = new DatabaseSync(file);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
   CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT,staff INTEGER,admin INTEGER,blocked INTEGER DEFAULT 0,until INTEGER,cap INTEGER DEFAULT 10,streams INTEGER DEFAULT 16);
   CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,owner TEXT REFERENCES users(id),name TEXT,role TEXT,cert TEXT,pin TEXT UNIQUE,expires INTEGER,claim TEXT UNIQUE,poll TEXT UNIQUE,until INTEGER,ip TEXT,disabled INTEGER DEFAULT 0);
   CREATE TABLE IF NOT EXISTS pairs(id TEXT PRIMARY KEY,owner TEXT REFERENCES users(id),host TEXT REFERENCES devices(id),client TEXT REFERENCES devices(id),state TEXT,created INTEGER,updated INTEGER);
   CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT,target TEXT);
   CREATE TABLE IF NOT EXISTS usage(pair TEXT,day TEXT,bytes INTEGER,peak INTEGER,last INTEGER,PRIMARY KEY(pair,day));
   CREATE TABLE IF NOT EXISTS receipts(key TEXT PRIMARY KEY,hash TEXT,result TEXT,at INTEGER);
   CREATE TABLE IF NOT EXISTS samples(key TEXT PRIMARY KEY,at INTEGER);`);
    this.db.exec(
      "CREATE TABLE IF NOT EXISTS throughput(pair TEXT,day TEXT,rate INTEGER,PRIMARY KEY(pair,day))",
    );
    this.alertTimes = new Map();
    this.health = { at: 0, stats: [], alerts: [] };
  }
  one(q, ...a) {
    return this.db.prepare(q).get(...a);
  }
  all(q, ...a) {
    return this.db.prepare(q).all(...a);
  }
  run(q, ...a) {
    return this.db.prepare(q).run(...a);
  }
  event(actor, action, target) {
    this.run(
      "INSERT INTO events(at,actor,action,target) VALUES (?,?,?,?)",
      Date.now(),
      actor,
      action,
      target,
    );
  }
  tx(fn) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
  identity(issuer, claims, until) {
    check(typeof claims.sub === "string" && claims.sub.length, 403);
    const id = digest(JSON.stringify([issuer, claims.sub]));
    const groups = Array.isArray(claims.groups) ? claims.groups : [];
    const staff = Number(groups.includes("508-relay-users")),
      admin = Number(groups.includes("508-relay-admins"));
    const name = String(claims.preferred_username || claims.name || id.slice(0, 12)).slice(0, 80);
    const prev = this.one("SELECT * FROM users WHERE id=?", id);
    if (!staff && !admin && !prev) check(false, 403, "Invitation required");
    this.run(
      `INSERT INTO users(id,name,staff,admin,until) VALUES (?,?,?,?,?) ON CONFLICT(id)
  DO UPDATE SET name=excluded.name,staff=excluded.staff,admin=excluded.admin,until=excluded.until`,
      id,
      name,
      staff,
      admin,
      until,
    );
    if (prev?.staff && !staff) this.disable(id, "membership removed", id);
    return this.user(id);
  }
  user(id) {
    const u = this.one("SELECT * FROM users WHERE id=?", id);
    check(
      u && !u.blocked && (u.staff || u.admin) && u.until > Date.now(),
      403,
      "Access expired or unavailable. Sign in again.",
    );
    return u;
  }
  disable(id, reason, actor) {
    this.tx(() => {
      this.run(
        "UPDATE pairs SET state='revoked',updated=? WHERE owner=? AND state IN ('pending','active')",
        Date.now(),
        id,
      );
      this.run("UPDATE devices SET disabled=1 WHERE owner=?", id);
      this.event(actor, reason, id);
    });
  }
  enroll(input) {
    const { name, role, cert, ip, claim, poll, proof } = input;
    check(
      validName(name) &&
        ["host", "client"].includes(role) &&
        [claim, poll].every((x) => typeof x === "string" && hashPattern.test(x)) &&
        claim !== poll,
    );
    check(
      ip === null ||
        (role === "host" &&
          isIPv4(ip) &&
          ip.startsWith("100.") &&
          +ip.split(".")[1] >= 64 &&
          +ip.split(".")[1] < 128),
    );
    check(typeof cert === "string" && cert.length < 4096 && typeof proof === "string");
    let c;
    try {
      c = new X509Certificate(cert);
    } catch {
      check(false);
    }
    check(
      !c.ca &&
        cert.trim() === c.toString().trim() &&
        ["ec", "rsa"].includes(c.publicKey.asymmetricKeyType) &&
        c.verify(c.publicKey) &&
        Date.parse(c.validFrom) <= Date.now() &&
        Date.parse(c.validTo) > Date.now(),
    );
    check(
      verify(
        "sha256",
        Buffer.from(JSON.stringify([name, role, ip, claim, poll])),
        c.publicKey,
        Buffer.from(proof, "base64"),
      ),
      403,
    );
    const prev = this.one("SELECT * FROM devices WHERE pin=?", c.fingerprint256);
    if (prev && !prev.owner && prev.until <= Date.now()) {
      this.run("DELETE FROM devices WHERE id=?", prev.id);
    } else if (prev) {
      check(prev.poll === poll && prev.name === name && prev.role === role && prev.ip === ip, 409);
      return { id: prev.id };
    }
    this.run("DELETE FROM devices WHERE owner IS NULL AND until<?", Date.now());
    check(this.one("SELECT count(*) n FROM devices WHERE owner IS NULL").n < 256, 429);
    const id = randomUUID();
    this.run(
      "INSERT INTO devices(id,name,role,cert,pin,expires,claim,poll,until,ip) VALUES (?,?,?,?,?,?,?,?,?,?)",
      id,
      name,
      role,
      cert,
      c.fingerprint256,
      Date.parse(c.validTo),
      claim,
      poll,
      Date.now() + 600000,
      ip,
    );
    return { id };
  }
  claim(secret) {
    check(typeof secret === "string" && secret.length === 64);
    const d = this.one(
      "SELECT id,name,role,pin,expires FROM devices WHERE claim=? AND until>? AND expires>? AND owner IS NULL",
      digest(secret),
      Date.now(),
      Date.now(),
    );
    check(d, 410, "Device confirmation expired or already used");
    return d;
  }
  mutate(id, key, input) {
    const u = this.user(id);
    check(typeof key === "string" && /^[a-f0-9-]{36}$/.test(key));
    const { action, target } = input;
    check(typeof target === "string" && target.length <= 64);
    const hash = digest(JSON.stringify(input)),
      now = Date.now();
    return this.tx(() => {
      const old = this.one("SELECT * FROM receipts WHERE key=?", id + key);
      if (old) {
        check(old.hash === hash, 409);
        return JSON.parse(old.result);
      }
      let result = { ok: true };
      if (action === "confirm") {
        check(u.staff, 403);
        const d = this.claim(input.secret);
        check(target === d.id);
        check(
          this.one(
            "SELECT count(*) n FROM devices WHERE owner=? AND disabled=0 AND expires>?",
            id,
            now,
          ).n < u.cap,
          409,
          "Device limit reached",
        );
        this.run("UPDATE devices SET owner=?,claim=NULL WHERE id=?", id, d.id);
      } else if (action === "request") {
        check(u.staff, 403);
        for (const [k, role] of [
          [target, "host"],
          [input.client, "client"],
        ]) {
          check(
            typeof k === "string" &&
              this.one(
                "SELECT id FROM devices WHERE id=? AND role=? AND owner=? AND disabled=0 AND expires>?",
                k,
                role,
                id,
                now,
              ),
            403,
            "Confirm both of your devices first",
          );
          check(
            !this.one(
              "SELECT id FROM pairs WHERE (host=? OR client=?) AND state IN ('pending','active')",
              k,
              k,
            ),
            409,
            "Already paired",
          );
        }
        result = { id: randomUUID() };
        this.run(
          "INSERT INTO pairs VALUES (?,?,?,?,'pending',?,?)",
          result.id,
          id,
          target,
          input.client,
          now,
          now,
        );
      } else if (["approve", "reject", "revoke", "disconnect"].includes(action)) {
        const p = this.one("SELECT * FROM pairs WHERE id=?", target);
        check(
          p && ((p.owner === id && u.staff) || (u.admin && action !== "approve")),
          403,
          "Only the owner can approve their pair",
        );
        check(
          p.state === (["approve", "reject"].includes(action) ? "pending" : "active"),
          409,
          "Pair changed. Refresh and retry.",
        );
        if (action === "approve") {
          const ends = this.all(
            "SELECT pin FROM devices WHERE (id=? OR id=?) AND owner=? AND disabled=0 AND expires>?",
            p.host,
            p.client,
            id,
            now,
          );
          check(
            ends.length === 2 &&
              Array.isArray(input.pins) &&
              ends.every((d) => input.pins.includes(d.pin)),
            409,
            "Device identity changed",
          );
        }
        const state = {
          approve: "active",
          reject: "rejected",
          revoke: "revoked",
          disconnect: "pending",
        }[action];
        this.run("UPDATE pairs SET state=?,updated=? WHERE id=?", state, now, target);
        if (action === "revoke")
          this.run("UPDATE devices SET disabled=1 WHERE id IN (?,?)", p.host, p.client);
      } else if (action === "retire" || action === "rotate") {
        check(this.one("SELECT id FROM devices WHERE id=? AND owner=?", target, id), 403);
        this.run("UPDATE devices SET disabled=1 WHERE id=?", target);
        this.run(
          "UPDATE pairs SET state='revoked',updated=? WHERE (host=? OR client=?) AND state IN ('active','pending')",
          now,
          target,
          target,
        );
      } else if (action === "limits") {
        check(u.admin, 403);
        check([input.cap, input.streams].every((n) => Number.isInteger(n) && n >= 1 && n <= 64));
        check(
          this.run("UPDATE users SET cap=?,streams=? WHERE id=?", input.cap, input.streams, target)
            .changes,
          404,
        );
      } else if (["suspend", "restore"].includes(action)) {
        check(u.admin && target !== id, 403);
        check(
          this.run("UPDATE users SET blocked=? WHERE id=?", Number(action === "suspend"), target)
            .changes,
          404,
        );
        if (action === "suspend") {
          this.run(
            "UPDATE pairs SET state='revoked',updated=? WHERE owner=? AND state IN ('active','pending')",
            now,
            target,
          );
          this.run("UPDATE devices SET disabled=1 WHERE owner=?", target);
        }
      } else check(false);
      this.event(id, action, result.id ?? target);
      this.run(
        "INSERT INTO receipts VALUES (?,?,?,?)",
        id + key,
        hash,
        JSON.stringify(result),
        now,
      );
      return result;
    });
  }
  grants() {
    return this.all(
      `SELECT p.id,p.owner,p.updated,u.streams,h.cert host,c.cert client,h.ip,h.poll hp,c.poll cp,
   min(h.expires,c.expires,u.until) expires FROM pairs p JOIN devices h ON h.id=p.host JOIN devices c ON c.id=p.client JOIN users u ON u.id=p.owner
   WHERE p.state='active' AND h.disabled=0 AND c.disabled=0 AND u.blocked=0 AND u.staff=1 AND min(h.expires,c.expires,u.until)>?`,
      Date.now(),
    );
  }
  poll(secret) {
    check(typeof secret === "string" && secret.length === 64, 401);
    const hashed = digest(secret),
      d = this.one("SELECT disabled,expires,owner,until FROM devices WHERE poll=?", hashed);
    check(d, 401);
    if (d.disabled || d.expires <= Date.now() || (!d.owner && d.until <= Date.now()))
      return { state: "expired" };
    const pair = this.grants().find((p) => p.hp === hashed || p.cp === hashed);
    return pair
      ? {
          state: "active",
          pair: pair.id,
          expires: pair.expires,
          ip: pair.ip,
          peer: pair.hp === hashed ? pair.client : pair.host,
        }
      : { state: "pending", confirmed: !!d.owner };
  }
  sample({ key, stats, alerts }) {
    check(typeof key === "string" && /^[a-f0-9-]{36}$/.test(key));
    check(
      Array.isArray(stats) &&
        stats.length <= 2048 &&
        stats.every(
          (s) =>
            s &&
            typeof s.id === "string" &&
            [s.peak, s.last, s.rate, s.connections, s.bytes, s.devices].every(
              (n) => Number.isSafeInteger(n) && n >= 0,
            ),
        ),
    );
    check(
      Array.isArray(alerts) &&
        alerts.every((a) =>
          ["High traffic", "Repeated TLS failures", "Connection limit reached"].includes(a),
        ),
    );
    const now = Date.now();
    this.tx(() => {
      this.run("DELETE FROM samples WHERE at<?", now - DAY);
      if (!this.run("INSERT OR IGNORE INTO samples VALUES (?,?)", key, now).changes) return;
      for (const { id, bytes, peak, last, rate = 0 } of stats) {
        this.run(
          "INSERT INTO throughput VALUES(?,?,?) ON CONFLICT(pair,day) DO UPDATE SET rate=max(rate,excluded.rate)",
          id,
          new Date(now).toISOString().slice(0, 10),
          rate,
        );
        this.run(
          `INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT(pair,day) DO UPDATE SET bytes=usage.bytes+excluded.bytes,peak=max(usage.peak,excluded.peak),last=max(usage.last,excluded.last)`,
          id,
          new Date(now).toISOString().slice(0, 10),
          bytes,
          peak,
          last,
        );
      }
    });
    for (const message of alerts) this.alertTimes.set(message, now);
    for (const [message, time] of this.alertTimes)
      if (now - time > 300000) this.alertTimes.delete(message);
    this.health = { at: now, stats, alerts: [...this.alertTimes.keys()] };
    return this.grants().map(({ hp, cp, ip, ...grant }) => grant);
  }
  view(id) {
    const u = this.user(id),
      all = !!u.admin;
    const where = all ? "" : " WHERE owner=?",
      params = all ? [] : [id];
    const devices = this.all(
      "SELECT id,owner,name,role,pin,expires,disabled FROM devices" +
        (all ? " WHERE owner IS NOT NULL" : where),
      ...params,
    );
    const pairs = this.all("SELECT * FROM pairs" + where + " ORDER BY updated DESC", ...params);
    const usage = this.all(
      "SELECT usage.*,rate FROM usage LEFT JOIN throughput USING(pair,day) JOIN pairs ON pairs.id=usage.pair WHERE day>=? AND (? OR owner=?)",
      new Date(Date.now() - 30 * DAY).toISOString().slice(0, 10),
      Number(all),
      id,
    );
    const healthy = Date.now() - this.health.at < 15000;
    const stats = healthy ? this.health.stats.filter((s) => pairs.some((p) => p.id === s.id)) : [];
    const users = all
      ? this.all("SELECT id,name,cap,streams,blocked,staff,admin,until FROM users")
      : [u];
    return {
      user: u,
      users,
      devices,
      pairs,
      usage,
      stats,
      healthy,
      alerts: all ? this.health.alerts : [],
      events: all ? this.all("SELECT * FROM events ORDER BY seq DESC LIMIT 100") : [],
    };
  }
}
