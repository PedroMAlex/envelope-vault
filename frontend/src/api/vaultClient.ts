// The console's only way to the vault's API (ADR-0005). It holds the session's CSRF token in memory and nowhere
// else (T11), and it never keeps the API key: login() hands it to the vault once and forgets it (T10, T12).

export type Session = {
  client: { id: string; name: string };
  expiresAt: string;
};

type SessionResponse = Session & { csrfToken: string };

type Method = "GET" | "POST" | "PUT" | "DELETE";

/** The vault refused the API key. Invalid and non-admin keys get the same 401, so callers cannot tell them apart. */
export class LoginRefusedError extends Error {
  constructor() {
    super("the vault refused the API key");
    this.name = "LoginRefusedError";
  }
}

/** A request got 401: the session ended on the server (idle, too old, revoked key, or a restart). */
export class SessionExpiredError extends Error {
  constructor() {
    super("the console session has expired");
    this.name = "SessionExpiredError";
  }
}

/** Any other refusal, with the vault's fixed error code. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;

  constructor(status: number, code: string | undefined) {
    super(`the vault answered ${status}${code ? ` (${code})` : ""}`);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export interface VaultClient {
  /** The open session, or null if there is none. Called when the page opens or reloads. */
  currentSession(): Promise<Session | null>;
  login(apiKey: string): Promise<Session>;
  logout(): Promise<void>;
  request<T>(method: Method, path: string, body?: unknown): Promise<T>;
  /** Called whenever a request finds the session gone. Returns a function that removes the listener. */
  onSessionExpired(listener: () => void): () => void;
}

const SESSION_PATH = "/v1/session";
const STATE_CHANGING: ReadonlySet<Method> = new Set(["POST", "PUT", "DELETE"]);

export function createVaultClient(fetchImpl: typeof fetch = (...args) => fetch(...args)): VaultClient {
  // Lives in this closure only: never in localStorage, sessionStorage or a cookie a script could read.
  let csrfToken: string | null = null;
  const expiredListeners = new Set<() => void>();

  async function openedSession(response: Response): Promise<Session> {
    if (!response.ok) {
      throw await apiError(response);
    }
    const body: SessionResponse = await response.json();
    csrfToken = body.csrfToken;
    return { client: body.client, expiresAt: body.expiresAt };
  }

  function send(method: Method, path: string, body?: unknown, apiKey?: string): Promise<Response> {
    const headers = new Headers({ Accept: "application/json" });
    if (body !== undefined) {
      headers.set("Content-Type", "application/json");
    }
    if (apiKey !== undefined) {
      headers.set("Authorization", `Bearer ${apiKey}`);
    }
    if (STATE_CHANGING.has(method) && csrfToken !== null) {
      headers.set("X-CSRF-Token", csrfToken);
    }
    return fetchImpl(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      // The session cookie goes along on same-origin requests only; the console never calls another origin.
      credentials: "same-origin",
    });
  }

  function sessionExpired(): never {
    csrfToken = null;
    expiredListeners.forEach((listener) => listener());
    throw new SessionExpiredError();
  }

  return {
    async currentSession() {
      const response = await send("GET", SESSION_PATH);
      if (response.status === 401) {
        csrfToken = null;
        return null;
      }
      return openedSession(response);
    },

    async login(apiKey) {
      // Not sent with a CSRF token: the login is authenticated by the key itself, and a new session gets a new token.
      csrfToken = null;
      const response = await send("POST", SESSION_PATH, undefined, apiKey);
      if (response.status === 401) {
        throw new LoginRefusedError();
      }
      return openedSession(response);
    },

    async logout() {
      const response = await send("DELETE", SESSION_PATH);
      // 401 means the session had already ended on the server: the logout's goal is met either way. Any other
      // refusal leaves the session open (the vault denies a logout it cannot record), so its token stays usable.
      if (!response.ok && response.status !== 401) {
        throw await apiError(response);
      }
      csrfToken = null;
    },

    async request<T>(method: Method, path: string, body?: unknown) {
      const response = await send(method, path, body);
      if (response.status === 401) {
        sessionExpired();
      }
      if (!response.ok) {
        throw await apiError(response);
      }
      return (response.status === 204 ? undefined : await response.json()) as T;
    },

    onSessionExpired(listener) {
      expiredListeners.add(listener);
      return () => expiredListeners.delete(listener);
    },
  };
}

async function apiError(response: Response): Promise<ApiError> {
  const body: unknown = await response.json().catch(() => undefined);
  const code =
    typeof body === "object" && body !== null && "error" in body && typeof body.error === "string"
      ? body.error
      : undefined;
  return new ApiError(response.status, code);
}
