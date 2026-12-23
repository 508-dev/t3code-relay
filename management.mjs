import { createServer } from "node:http";
import { readFileSync, chmodSync, existsSync, lstatSync, unlinkSync } from "node:fs";
import { randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import * as oidc from "openid-client";
import { Registry, check } from "./registry.mjs";

export const random = () => randomBytes(32).toString("hex");
export function limit(max) {
  const byIP = new Map();
  let next = 0;
  return (ip) => {
    if (Date.now() > next) {
      byIP.clear();
      next = Date.now() + 60000;
    }
    if (byIP.size >= 8192 && !byIP.has(ip)) return false;
    const n = (byIP.get(ip) ?? 0) + 1;
    byIP.set(ip, n);
    return n <= max;
  };
}
async function body(req, max = 16384) {
  check(req.headers["content-type"] === "application/json");
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    check(size <= max, 413);
    chunks.push(chunk);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks));
    if (value && typeof value === "object" && !Array.isArray(value)) return value;
  } catch {}
  check(false);
}
function serve(handler) {
  const server = createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    try {
      const value = await handler(req, res);
      if (res.writableEnded) return;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(value));
    } catch (e) {
      if (res.headersSent) return res.destroy();
      res.statusCode =
        e.status && Number.isInteger(e.status) && e.status >= 400 && e.status <= 599
          ? e.status
          : 500;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({ error: res.statusCode === 500 ? "Service unavailable" : e.message }),
      );
    }
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  return server;
}
export async function provider(issuer, clientId, secret) {
  const config = await oidc.discovery(new URL(issuer), clientId, secret);
  oidc.enableNonRepudiationChecks(config);
  config.timeout = 10;
  return {
    async authorize(callback) {
      const verifier = oidc.randomPKCECodeVerifier(),
        state = oidc.randomState(),
        nonce = oidc.randomNonce();
      const url = oidc.buildAuthorizationUrl(config, {
        scope: "openid profile groups offline_access",
        redirect_uri: callback,
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
        state,
        nonce,
      });
      return { verifier, state, nonce, url: url.href };
    },
    async exchange(url, entry) {
      const token = await oidc.authorizationCodeGrant(config, url, {
        expectedState: entry.state,
        expectedNonce: entry.nonce,
        pkceCodeVerifier: entry.verifier,
        idTokenExpected: true,
      });
      return { token, sub: token.claims().sub };
    },
    async resolve(session) {
      if (session.token.expiresIn() <= 30 && session.token.refresh_token) {
        const updated = await oidc.refreshTokenGrant(config, session.token.refresh_token);
        updated.refresh_token ??= session.token.refresh_token;
        session.token = updated;
      }
      return oidc.fetchUserInfo(config, session.token.access_token, session.sub);
    },
  };
}
const cookie = "__Host-relay";
const maxAge = 8 * 3600000;
export async function management({ registry, auth, issuer, origin, broker, cert, socket }) {
  check(new URL(origin).origin === origin && origin.startsWith("https://"));
  const brokerPin = cert ? new X509Certificate(cert).fingerprint256 : null;
  const logins = new Map(),
    sessions = new Map();
  const submissions = limit(30),
    queries = limit(1200);
  const callback = origin + "/callback";
  const sessionCookie = (res, id, age) =>
    res.setHeader(
      "Set-Cookie",
      cookie + "=" + id + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" + age,
    );
  async function reconcile(session) {
    if (session.busy) return session.busy;
    session.busy = (async () => {
      const claims = await auth.resolve(session);
      check(claims.sub === session.sub, 403);
      const u = registry.identity(issuer, claims, Math.min(session.end, Date.now() + 180000));
      session.uid = u.id;
      return u;
    })();
    try {
      return await session.busy;
    } finally {
      delete session.busy;
    }
  }
  async function sweep() {
    const now = Date.now();
    for (const [id, s] of logins) if (s.end <= now) logins.delete(id);
    await Promise.all(
      [...sessions].map(async ([id, s]) => {
        if (s.end <= now) {
          sessions.delete(id);
          return;
        }
        try {
          await reconcile(s);
        } catch (e) {
          if (e.status === 403) sessions.delete(id);
        }
      }),
    );
  }
  const timer = setInterval(sweep, 60000);
  timer.unref();
  const api = serve(async (req, res) => {
    const url = new URL(req.url, origin);
    check(url.origin === origin);
    const path = url.pathname,
      method = req.method;
    const ip =
      (process.env.RELAY_TRUST_PROXY === "1" && req.headers["x-real-ip"]) ||
      req.socket.remoteAddress;
    const sid = req.headers.cookie
      ?.split("; ")
      .find((s) => s.startsWith(cookie + "="))
      ?.slice(cookie.length + 1);
    const redirect = (location) => {
      res.writeHead(303, { Location: location });
      res.end();
    };
    if (method === "GET" && ["/", "/portal.js", "/style.css"].includes(path)) {
      res.setHeader(
        "Content-Type",
        path === "/"
          ? "text/html; charset=utf-8"
          : path.endsWith(".js")
            ? "text/javascript"
            : "text/css",
      );
      res.end(
        readFileSync(new URL("./public" + (path === "/" ? "/index.html" : path), import.meta.url)),
      );
      return;
    }
    if (path === "/login" && method === "GET") {
      check(submissions(ip) && logins.size < 256, 429);
      const entry = await auth.authorize(callback),
        id = random();
      logins.set(id, { ...entry, end: Date.now() + 300000 });
      sessionCookie(res, id, 300);
      return redirect(entry.url);
    }
    if (path === "/callback" && method === "GET") {
      const login = logins.get(sid);
      logins.delete(sid);
      check(login && login.end > Date.now(), 403, "Restart sign-in");
      try {
        const s = {
          ...(await auth.exchange(url, login)),
          end: Date.now() + maxAge,
          csrf: random(),
        };
        await reconcile(s);
        const id = random();
        sessions.set(id, s);
        sessionCookie(res, id, maxAge / 1000);
        return redirect("/");
      } catch {
        sessionCookie(res, "", 0);
        return redirect("/?denied");
      }
    }
    if (path === "/v1/enroll" && method === "POST") {
      check(submissions(ip), 429);
      return registry.enroll(await body(req));
    }
    if (path === "/v1/device" && method === "POST") {
      check(queries(ip), 429);
      const grant = registry.poll((await body(req)).secret);
      return grant.state === "active" ? { ...grant, broker, cert } : grant;
    }
    const session = sessions.get(sid);
    check(session && session.end > Date.now(), 401, "Sign in to continue");
    if (path === "/v1/overview" && method === "GET")
      return { ...registry.view(session.uid), broker, brokerPin, csrf: session.csrf };
    check(
      method === "POST" && req.headers.origin === origin && req.headers["x-csrf"] === session.csrf,
      403,
    );
    if (path === "/v1/logout") {
      sessions.delete(sid);
      sessionCookie(res, "", 0);
      return { ok: true };
    }
    const u = await reconcile(session);
    if (path === "/v1/claim") {
      check(u.staff, 403);
      return registry.claim((await body(req)).secret);
    }
    check(path === "/v1/actions", 404);
    return registry.mutate(u.id, req.headers["idempotency-key"], await body(req));
  });
  const control = serve(async (req) => {
    check(req.url === "/v1/sync" && req.method === "POST", 404);
    const sample = await body(req, 1024 * 1024);
    return { grants: registry.sample(sample) };
  });
  if (existsSync(socket)) {
    check(lstatSync(socket).isSocket());
    unlinkSync(socket);
  }
  control.listen(socket);
  await once(control, "listening");
  chmodSync(socket, 0o600);
  return {
    api,
    sweep,
    close() {
      clearInterval(timer);
      control.close();
      api.close();
    },
  };
}
if (import.meta.main) {
  process.umask(0o077);
  const e = process.env;
  const auth = await provider(
    e.OIDC_ISSUER,
    e.OIDC_CLIENT_ID,
    readFileSync(e.OIDC_SECRET_FILE, "utf8").trim(),
  );
  const registry = new Registry(e.RELAY_DATABASE);
  const service = await management({
    registry,
    auth,
    issuer: e.OIDC_ISSUER,
    origin: e.RELAY_ORIGIN,
    broker: e.RELAY_BROKER,
    cert: readFileSync(e.RELAY_PUBLIC_CERT, "utf8"),
    socket: e.RELAY_SOCKET,
  });
  service.api.listen(8080, e.RELAY_BIND ?? "127.0.0.1");
}
