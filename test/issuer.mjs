// Disposable OIDC provider. Used only by tests, never copied into the runtime image.
import { createServer } from "node:https";
import { request } from "node:http";
import { readFileSync } from "node:fs";
import { once } from "node:events";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { createHash, randomUUID } from "node:crypto";
export async function fixture(tls, port, backend, groups) {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(publicKey)), alg: "RS256", kid: "test-key", use: "sig" };
  const codes = new Map();
  const server = createServer(tls, async (req, res) => {
    const uri = "https://127.0.0.1:" + server.address().port;
    const url = new URL(req.url, uri),
      p = url.pathname;
    const json = (value) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(value));
    };
    if (p === "/.well-known/openid-configuration")
      return json({
        issuer: uri,
        jwks_uri: uri + "/keys",
        authorization_endpoint: uri + "/authorize",
        token_endpoint: uri + "/token",
        userinfo_endpoint: uri + "/userinfo",
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        code_challenge_methods_supported: ["S256"],
      });
    if (p === "/keys") return json({ keys: [jwk] });
    if (p === "/authorize") {
      const q = url.searchParams;
      if (q.get("redirect_uri") !== uri + "/callback" || q.get("client_id") !== "fixture")
        return res.writeHead(403).end();
      const code = randomUUID();
      codes.set(code, q);
      return res
        .writeHead(303, {
          location: uri + "/callback?" + new URLSearchParams({ state: q.get("state"), code }),
        })
        .end();
    }
    if (p === "/token") {
      let data = "";
      for await (const b of req) data += b;
      const form = new URLSearchParams(data),
        q = codes.get(form.get("code"));
      codes.delete(form.get("code"));
      if (
        !q ||
        createHash("sha256").update(form.get("code_verifier")).digest("base64url") !==
          q.get("code_challenge")
      )
        return res.writeHead(403).end();
      const id_token = await new SignJWT({ nonce: q.get("nonce") })
        .setProtectedHeader({ alg: "RS256", kid: "test-key" })
        .setSubject("local-fixture")
        .setIssuedAt()
        .setExpirationTime("10m")
        .setIssuer(uri)
        .setAudience("fixture")
        .sign(privateKey);
      return json({ token_type: "Bearer", expires_in: 600, access_token: randomUUID(), id_token });
    }
    if (p === "/userinfo")
      return json({ sub: "local-fixture", preferred_username: "Sam Chen", groups: groups() });
    const proxy = request(
      {
        host: "127.0.0.1",
        port: backend(),
        path: req.url,
        method: req.method,
        headers: req.headers,
      },
      (r) => {
        res.writeHead(r.statusCode, r.headers);
        r.pipe(res);
      },
    );
    proxy.on("error", () => res.writeHead(502).end());
    req.pipe(proxy);
  });
  server.listen(port, process.env.STAGE_BIND ?? "127.0.0.1");
  await once(server, "listening");
  return server;
}
if (import.meta.main) {
  const tls = {
    key: readFileSync(process.env.STAGE_KEY),
    cert: readFileSync(process.env.STAGE_CERT),
  };
  await fixture(
    tls,
    Number(process.env.STAGE_PORT),
    () => 8080,
    () => ["508-relay-users", "508-relay-admins"],
  );
}
