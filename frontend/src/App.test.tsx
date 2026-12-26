import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { App } from "./App";
import { createVaultClient } from "./api/vaultClient";

const ADMIN_KEY = "evk_admin_0123456789abcdef";
const CLIENT_KEY = "evk_client_0123456789abcdef";
const IDLE_TIMEOUT_MS = 15 * 60 * 1000;

/**
 * Stands in for the vault behind fetch. Like the real one, it answers an invalid key and a client-scope key with the
 * same 401, keeps the session on its side (the cookie is HttpOnly, so the page never sees it) and checks the CSRF token.
 */
function fakeVault({ loggedIn = false, logoutFails = false, sessionOutlivesItsEnd = false } = {}) {
  let session: { csrfToken: string; expiresAt: number } | null = loggedIn ? newSession() : null;
  const refusal = () =>
    new Response(JSON.stringify({ error: "unauthorized", message: "missing or invalid credentials" }), { status: 401 });
  const sessionBody = () =>
    new Response(
      JSON.stringify({
        client: { id: "0b8f4a52-6f1e-4c8e-9d43-5a0c1b2e7f10", name: "ops" },
        expiresAt: new Date(session!.expiresAt).toISOString(),
        csrfToken: session!.csrfToken,
      }),
      { status: 200 },
    );

  function newSession() {
    return { csrfToken: `csrf-${Math.random()}`, expiresAt: Date.now() + IDLE_TIMEOUT_MS };
  }

  const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const route = `${init?.method ?? "GET"} ${String(input)}`;
    const headers = new Headers(init?.headers);
    if (session !== null && !sessionOutlivesItsEnd && Date.now() >= session.expiresAt) {
      session = null;
    }
    switch (route) {
      case "POST /v1/session":
        if (headers.get("Authorization") !== `Bearer ${ADMIN_KEY}`) {
          return refusal();
        }
        session = newSession();
        return sessionBody();
      case "GET /v1/session":
        return session === null ? refusal() : sessionBody();
      case "DELETE /v1/session":
        if (logoutFails) {
          return new Response(JSON.stringify({ error: "internal_error" }), { status: 500 });
        }
        if (session === null || headers.get("X-CSRF-Token") !== session.csrfToken) {
          return refusal();
        }
        session = null;
        return new Response(null, { status: 204 });
      case "GET /v1/admin/clients":
        return session === null ? refusal() : new Response("[]", { status: 200 });
      default:
        return new Response(null, { status: 404 });
    }
  });

  return {
    fetch,
    get hasSession() {
      return session !== null;
    },
    endSession() {
      session = null;
    },
  };
}

function signIn(apiKey: string) {
  fireEvent.change(screen.getByLabelText("API key de admin"), { target: { value: apiKey } });
  fireEvent.click(screen.getByRole("button", { name: "Entrar" }));
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("console login", () => {
  it("offers a password field that the browser does not autocomplete", async () => {
    vi.stubGlobal("fetch", fakeVault().fetch);
    render(<App />);

    const field = await screen.findByLabelText("API key de admin");
    expect(field.getAttribute("type")).toBe("password");
    expect(field.getAttribute("autocomplete")).toBe("off");
    expect(screen.getByText(/não fica salva/)).not.toBeNull();
  });

  it("lets a valid admin key in", async () => {
    const vault = fakeVault();
    vi.stubGlobal("fetch", vault.fetch);
    render(<App />);

    await screen.findByLabelText("API key de admin");
    signIn(ADMIN_KEY);

    expect(await screen.findByRole("button", { name: "Sair" })).not.toBeNull();
    expect(screen.queryByLabelText("API key de admin")).toBeNull();
    expect(vault.hasSession).toBe(true);
  });

  /** Failure case: a wrong key and a client-scope key get the very same message, as they get the same 401. */
  it("shows the same generic error for an invalid key and for a client-scope key", async () => {
    vi.stubGlobal("fetch", fakeVault().fetch);
    render(<App />);
    await screen.findByLabelText("API key de admin");

    signIn("evk_not_a_real_key");
    const invalid = (await screen.findByRole("alert")).textContent;
    signIn(CLIENT_KEY);
    await screen.findByRole("alert");
    const clientScope = screen.getByRole("alert").textContent;

    expect(invalid).toBe("Não foi possível entrar com esta API key.");
    expect(clientScope).toBe(invalid);
    expect(screen.queryByRole("button", { name: "Sair" })).toBeNull();
  });

  /** T10: the key turns into an HttpOnly session and leaves nothing a script could read afterwards. */
  it("keeps nothing of the API key in localStorage, sessionStorage or a script-readable cookie", async () => {
    vi.stubGlobal("fetch", fakeVault().fetch);
    render(<App />);
    await screen.findByLabelText("API key de admin");

    signIn(ADMIN_KEY);
    await screen.findByRole("button", { name: "Sair" });

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    // The vault's cookie is HttpOnly and never shows here; this proves the page wrote no cookie of its own.
    expect(document.cookie).not.toContain(ADMIN_KEY);
  });

  it("stays logged in after a reload while the session is valid, without asking for the key", async () => {
    const vault = fakeVault({ loggedIn: true });
    vi.stubGlobal("fetch", vault.fetch);
    render(<App />);

    expect(await screen.findByRole("button", { name: "Sair" })).not.toBeNull();
    expect(screen.queryByLabelText("API key de admin")).toBeNull();
  });

  it("returns to the login with a notice once the session has expired", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const vault = fakeVault();
    vi.stubGlobal("fetch", vault.fetch);
    render(<App />);
    await screen.findByLabelText("API key de admin");
    signIn(ADMIN_KEY);
    await screen.findByRole("button", { name: "Sair" });

    await vi.advanceTimersByTimeAsync(IDLE_TIMEOUT_MS + 1000);

    expect(await screen.findByLabelText("API key de admin")).not.toBeNull();
    expect(screen.getByRole("status").textContent).toBe("Sua sessão expirou. Entre de novo.");
  });

  it("logs out on the server and returns to the login", async () => {
    const vault = fakeVault({ loggedIn: true });
    vi.stubGlobal("fetch", vault.fetch);
    render(<App />);

    fireEvent.click(await screen.findByRole("button", { name: "Sair" }));

    expect(await screen.findByLabelText("API key de admin")).not.toBeNull();
    expect(vault.hasSession).toBe(false);
    expect(screen.queryByRole("status")).toBeNull();
  });

  /** Failure case: a refused logout must not pretend the session ended while its cookie still works. */
  it("stays logged in and says so when the vault refuses the logout", async () => {
    const vault = fakeVault({ loggedIn: true, logoutFails: true });
    vi.stubGlobal("fetch", vault.fetch);
    render(<App />);

    fireEvent.click(await screen.findByRole("button", { name: "Sair" }));

    expect((await screen.findByRole("alert")).textContent).toBe("Não foi possível sair. Tente de novo.");
    expect(screen.getByRole("button", { name: "Sair" })).not.toBeNull();
    expect(vault.hasSession).toBe(true);
  });

  it("returns to the login with a notice when any request finds the session gone", async () => {
    const vault = fakeVault({ loggedIn: true });
    vi.stubGlobal("fetch", vault.fetch);
    const client = createVaultClient();
    render(<App client={client} />);
    await screen.findByRole("button", { name: "Sair" });

    vault.endSession();
    await client.request("GET", "/v1/admin/clients").catch(() => undefined);

    expect(await screen.findByLabelText("API key de admin")).not.toBeNull();
    expect(screen.getByRole("status").textContent).toBe("Sua sessão expirou. Entre de novo.");
  });

  /** A browser clock ahead of the vault's asks too early; the console must ask again instead of giving up. */
  it("keeps checking when the session is still alive at the moment it was due to end", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const vault = fakeVault({ loggedIn: true, sessionOutlivesItsEnd: true });
    vi.stubGlobal("fetch", vault.fetch);
    render(<App />);
    await screen.findByRole("button", { name: "Sair" });

    await vi.advanceTimersByTimeAsync(IDLE_TIMEOUT_MS + 1000);
    expect(screen.getByRole("button", { name: "Sair" })).not.toBeNull();

    vault.endSession();
    await vi.advanceTimersByTimeAsync(60 * 1000);

    expect(await screen.findByLabelText("API key de admin")).not.toBeNull();
  });
});
