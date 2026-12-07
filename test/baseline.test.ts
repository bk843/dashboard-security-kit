import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { codeForStep, base32Decode, createSecureApp, defineConfig, requireRole, readJson, buildCsp, validateCspAllow, redact, secretString, requireSecret } from "../src/index";
import { securityConformance, devEnv, prodEnv, makeAccess, DEV_ORIGIN, PROD_ORIGIN, cookieFrom, VIEWER, ADMIN, OUTSIDER } from "../src/testing";
import type { AuthDeps } from "../src/auth";

const config = defineConfig({ PARTNER_API_KEY: secretString(10).optional() });

function sampleApp(deps: AuthDeps = {}) {
  return createSecureApp({
    config,
    deps,
    api: (api) => {
      api.get("/stats", (c) => c.json({ visitors: 42 }));
      api.get("/boom", () => {
        throw new Error("database password is hunter2 at /srv/app.ts:12");
      });
      api.get("/partner", (c) => c.json({ ok: requireSecret(c.get("config"), "PARTNER_API_KEY").length > 0 }));
      api.post("/settings", requireRole("admin"), async (c) => c.json(await readJson(c, z.object({ name: z.string().max(50) }))));
    },
  });
}

securityConformance({ createApp: sampleApp, paths: ["/api/stats"] });

describe("baseline internals", () => {
  const app = sampleApp();

  it("unexpected errors → generic 500, details only in the server log", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const r = await app.request(DEV_ORIGIN + "/api/boom", undefined, devEnv());
    expect(r.status).toBe(500);
    const body = await r.text();
    expect(body).not.toMatch(/hunter2|srv|Error/);
    expect(JSON.parse(body)).toMatchObject({ error: "internal_error" });
    spy.mockRestore();
  });

  it("missing feature key fails closed with 503", async () => {
    expect((await app.request(DEV_ORIGIN + "/api/partner", undefined, devEnv())).status).toBe(503);
    expect((await app.request(DEV_ORIGIN + "/api/partner", undefined, devEnv({ PARTNER_API_KEY: "abcdefghijkl" }))).status).toBe(200);
  });

  async function post(env: Record<string, unknown>, body: unknown) {
    const s = await app.request(DEV_ORIGIN + "/api/csrf", undefined, env);
    const { token } = (await s.json()) as { token: string };
    return app.request(
      DEV_ORIGIN + "/api/settings",
      { method: "POST", headers: { "Content-Type": "application/json", Origin: DEV_ORIGIN, "X-CSRF-Token": token, Cookie: cookieFrom(s) }, body: JSON.stringify(body) },
      env,
    );
  }

  it("admin-only route: admin allowed, viewer refused", async () => {
    expect((await post(devEnv(), { name: "x" })).status).toBe(200);
    // Dev sign-in uses the first ALLOWED_EMAILS entry; make that a viewer.
    expect((await post(devEnv({ ALLOWED_EMAILS: VIEWER, ADMIN_EMAILS: "" }), { name: "x" })).status).toBe(403);
  });

  it("invalid input → 400 with field issues", async () => {
    const r = await post(devEnv(), { name: "x".repeat(60) });
    expect(r.status).toBe(400);
    expect(await r.json()).toMatchObject({ error: "invalid_input" });
  });

  it("CSP additions must be exact https origins", () => {
    expect(() => validateCspAllow({ connect: ["https://api.example.com"] })).not.toThrow();
    for (const bad of ["*", "https://*.example.com", "'unsafe-inline'", "http://api.example.com", "https://x.com/path", "data:"]) {
      expect(() => validateCspAllow({ connect: [bad] }), bad).toThrow();
    }
    expect(() => createSecureApp({ config, csp: { img: ["*"] }, api: () => {} })).toThrow();
    expect(buildCsp(true, { connect: ["https://api.example.com"] })).toContain("connect-src 'self' https://api.example.com");
    expect(buildCsp(true)).toContain("frame-src 'none'");
  });

  it("authenticator codes match the RFC 6238 test vectors", async () => {
    const secret = new TextEncoder().encode("12345678901234567890");
    const vectors: [number, string][] = [[59, "94287082"], [1111111109, "07081804"], [1111111111, "14050471"], [1234567890, "89005924"], [2000000000, "69279037"]];
    for (const [t, code] of vectors) expect(await codeForStep(secret, Math.floor(t / 30), 8)).toBe(code);
    expect(base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")).toEqual(secret);
  });

  it("log redaction masks secrets by key and by shape", () => {
    const out = JSON.stringify(
      redact({ apiKey: "x", note: "used sk-ant-abcdefghijklmnop and ghp_abcdefghijklmnopqrstuvwxyz123", nested: { password: "p" } }),
    );
    expect(out).not.toMatch(/sk-ant-|ghp_|"x"|"p"/);
  });
});

describe("dashboard-kept user list (users option)", () => {
  const people: Record<string, "admin" | "viewer"> = { "added@example.com": "viewer", "boss@example.com": "admin" };
  const appWith = (deps: AuthDeps, lookup?: (e: string) => Promise<"admin" | "viewer" | null>) =>
    createSecureApp({
      config,
      deps,
      users: lookup,
      api: (api) => {
        api.get("/stats", (c) => c.json({ visitors: 42 }));
      },
    });
  const get = async (app: ReturnType<typeof appWith>, token: string) =>
    app.request(PROD_ORIGIN + "/api/me", { headers: { "Cf-Access-Jwt-Assertion": token } }, prodEnv());

  it("lets in people from the dashboard's own list, with their role", async () => {
    const { getAccessKey, mint } = await makeAccess();
    const app = appWith({ getAccessKey }, async (e) => people[e] ?? null);
    const r = await get(app, await mint({ email: "Added@Example.com" }));
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ email: "added@example.com", role: "viewer" });
    expect(await (await get(app, await mint({ email: "boss@example.com" }))).json()).toEqual({ email: "boss@example.com", role: "admin" });
  });

  it("refuses anyone on neither list, and refuses when the lookup fails", async () => {
    const { getAccessKey, mint } = await makeAccess();
    expect((await get(appWith({ getAccessKey }, async (e) => people[e] ?? null), await mint({ email: OUTSIDER }))).status).toBe(403);
    const broken = appWith({ getAccessKey }, async () => {
      throw new Error("db down");
    });
    expect((await get(broken, await mint({ email: "added@example.com" }))).status).toBe(403);
    // Without the option nothing changes: only ALLOWED_EMAILS gets in.
    expect((await get(appWith({ getAccessKey }), await mint({ email: "added@example.com" }))).status).toBe(403);
  });

  it("never asks the database about ALLOWED_EMAILS people, so they can't be locked out", async () => {
    const { getAccessKey, mint } = await makeAccess();
    const lookup = vi.fn(async () => null);
    const r = await get(appWith({ getAccessKey }, lookup), await mint({ email: ADMIN }));
    expect(await r.json()).toEqual({ email: ADMIN, role: "admin" });
    expect(lookup).not.toHaveBeenCalled();
  });

  it("still needs a valid Access token", async () => {
    const { getAccessKey, mint } = await makeAccess();
    const app = appWith({ getAccessKey }, async () => "admin");
    expect((await get(app, await mint({ email: "added@example.com" }, { wrongKey: true }))).status).toBe(403);
    expect((await app.request(PROD_ORIGIN + "/api/me", {}, prodEnv())).status).toBe(401);
  });
});
