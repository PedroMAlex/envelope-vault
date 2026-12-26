import { useCallback, useEffect, useState } from "react";
import type { Session, VaultClient } from "@/api/vaultClient";

export type ConsoleSessionState =
  | { status: "loading" }
  | { status: "anonymous"; expired: boolean }
  | { status: "authenticated"; session: Session };

// Never ask again sooner than this: a browser clock ahead of the vault's would otherwise ask in a loop, as the vault
// keeps answering the same end until its own clock gets there.
const MIN_RECHECK_MS = 30 * 1000;

/**
 * Where the console stands with its session: asked of the vault when the page opens (a reload forgets everything in
 * memory), opened by a login, and ended by a logout or by the vault.
 */
export function useConsoleSession(client: VaultClient) {
  const [state, setState] = useState<ConsoleSessionState>({ status: "loading" });

  useEffect(() => {
    let active = true;
    client
      .currentSession()
      .then((session) => active && setState(sessionOr(session, false)))
      .catch(() => active && setState(anonymous(false)));
    const stopListening = client.onSessionExpired(() => setState(anonymous(true)));
    return () => {
      active = false;
      stopListening();
    };
  }, [client]);

  // The vault ends an idle session on its own and tells no one. At the moment it said the session would end, ask
  // again: a session kept alive by use answers with a later end and is checked again then; one that ended sends back
  // to the login. This runs while logged in and stops, ignoring any answer still on its way, once that changes.
  const authenticatedUntil = state.status === "authenticated" ? state.session.expiresAt : null;
  const loggedIn = authenticatedUntil !== null;
  useEffect(() => {
    if (!loggedIn || authenticatedUntil === null) {
      return;
    }
    let active = true;
    let timer: ReturnType<typeof setTimeout>;

    function checkAt(expiresAt: string) {
      timer = setTimeout(check, Math.max(MIN_RECHECK_MS, Date.parse(expiresAt) - Date.now()));
    }

    function check() {
      client
        .currentSession()
        .then((session) => {
          if (!active) {
            return;
          }
          if (session === null) {
            setState(anonymous(true));
          } else {
            checkAt(session.expiresAt);
          }
        })
        // The vault could not be reached, which says nothing about the session: ask again later.
        .catch(() => active && checkAt(new Date().toISOString()));
    }

    checkAt(authenticatedUntil);
    return () => {
      active = false;
      clearTimeout(timer);
    };
    // Only logging in or out restarts the checks; a later end found by a check is followed by checkAt itself.
  }, [client, loggedIn]);

  const login = useCallback(
    async (apiKey: string) => {
      setState(sessionOr(await client.login(apiKey), false));
    },
    [client],
  );

  /** Ends the session on the vault first; if the vault refuses, the console stays logged in and the error is thrown. */
  const logout = useCallback(async () => {
    await client.logout();
    setState(anonymous(false));
  }, [client]);

  return { state, login, logout };
}

function sessionOr(session: Session | null, expired: boolean): ConsoleSessionState {
  return session === null ? anonymous(expired) : { status: "authenticated", session };
}

function anonymous(expired: boolean): ConsoleSessionState {
  return { status: "anonymous", expired };
}
