import { describe, expect, it, vi } from "vitest";
import { ApiError, LoginRefusedError, SessionExpiredError, createVaultClient } from "./vaultClient";

type Call = { method: string; path: string; headers: Headers };

const SESSION = {
  client: { id: "0b8f4a52-6f1e-4c8e-9d43-5a0c1b2e7f10", name: "ops" },
  expiresAt: "2026-12-26T18:00:00Z",
  csrfToken: "csrf-from-the-vault",
};

/** A fetch that answers each "METHOD /path" from the table and records every call it received. */
function fakeFetch(routes: Record<string, () => Response>) {
  const calls: Call[] = [];
  const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const path = String(input);
    calls.push({ method, path, headers: new Headers(init?.headers) });
    const route = routes[`${method} ${path}`];
    return route ? route() : new Response(null, { status: 404 });
  });
  return { fetch, calls };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const unauthorized = () => json({ error: "unauthorized", message: "missing or invalid credentials" }, 401);

describe("vault client", () => {
  it("sends the API key once, in the Authorization header, to open a session", async () => {
    const { fetch, calls } = fakeFetch({ "POST /v1/session": () => json(SESSION) });

    const session = await createVaultClient(fetch).login("evk_admin_key");

    expect(session).toEqual({ client: SESSION.client, expiresAt: SESSION.expiresAt });
    expect(calls[0].headers.get("Authorization")).toBe("Bearer evk_admin_key");
  });

  it("refuses a login the vault answers with 401, without announcing an expired session", async () => {
    const { fetch } = fakeFetch({ "POST /v1/session": unauthorized });
    const client = createVaultClient(fetch);
    const expired = vi.fn();
    client.onSessionExpired(expired);

    await expect(client.login("evk_wrong")).rejects.toBeInstanceOf(LoginRefusedError);
    expect(expired).not.toHaveBeenCalled();
  });

  it("sends the CSRF token from the login on every state-changing request, and never the API key", async () => {
    const { fetch, calls } = fakeFetch({
      "POST /v1/session": () => json(SESSION),
      "POST /v1/admin/clients": () => json({ id: "new" }, 201),
      "GET /v1/admin/clients": () => json([]),
    });
    const client = createVaultClient(fetch);
    await client.login("evk_admin_key");

    await client.request("POST", "/v1/admin/clients", { name: "billing" });
    await client.request("GET", "/v1/admin/clients");

    const [, post, get] = calls;
    expect(post.headers.get("X-CSRF-Token")).toBe("csrf-from-the-vault");
    expect(post.headers.get("Authorization")).toBeNull();
    expect(get.headers.get("X-CSRF-Token")).toBeNull();
  });

  it("reads the CSRF token again from GET /v1/session after a reload", async () => {
    const { fetch, calls } = fakeFetch({
      "GET /v1/session": () => json(SESSION),
      "DELETE /v1/session": () => new Response(null, { status: 204 }),
    });
    const client = createVaultClient(fetch);

    expect(await client.currentSession()).toEqual({ client: SESSION.client, expiresAt: SESSION.expiresAt });
    await client.logout();

    expect(calls[1].headers.get("X-CSRF-Token")).toBe("csrf-from-the-vault");
  });

  it("answers no session when GET /v1/session is 401", async () => {
    const { fetch } = fakeFetch({ "GET /v1/session": unauthorized });

    expect(await createVaultClient(fetch).currentSession()).toBeNull();
  });

  it("announces an expired session and forgets the CSRF token when any request gets 401", async () => {
    let sessionAlive = true;
    const { fetch, calls } = fakeFetch({
      "POST /v1/session": () => json(SESSION),
      "GET /v1/admin/clients": () => (sessionAlive ? json([]) : unauthorized()),
      "POST /v1/admin/clients": unauthorized,
    });
    const client = createVaultClient(fetch);
    const expired = vi.fn();
    client.onSessionExpired(expired);
    await client.login("evk_admin_key");

    sessionAlive = false;
    await expect(client.request("GET", "/v1/admin/clients")).rejects.toBeInstanceOf(SessionExpiredError);
    expect(expired).toHaveBeenCalledOnce();

    await expect(client.request("POST", "/v1/admin/clients", {})).rejects.toBeInstanceOf(SessionExpiredError);
    expect(calls.at(-1)?.headers.get("X-CSRF-Token")).toBeNull();
  });

  it("keeps the session and its CSRF token when the vault refuses the logout", async () => {
    const { fetch, calls } = fakeFetch({
      "POST /v1/session": () => json(SESSION),
      "DELETE /v1/session": () => json({ error: "internal_error", message: "the request could not be completed" }, 500),
      "POST /v1/admin/clients": () => json({ id: "new" }, 201),
    });
    const client = createVaultClient(fetch);
    await client.login("evk_admin_key");

    await expect(client.logout()).rejects.toBeInstanceOf(ApiError);
    await client.request("POST", "/v1/admin/clients", { name: "billing" });

    expect(calls.at(-1)?.headers.get("X-CSRF-Token")).toBe("csrf-from-the-vault");
  });
});
