import { useState } from "react";
import { createVaultClient, type VaultClient } from "@/api/vaultClient";
import { HomePage } from "@/pages/HomePage";
import { LoginPage } from "@/pages/LoginPage";
import { useConsoleSession } from "@/session/useConsoleSession";

type Props = {
  /** The client the screens share; tests hand one in to make requests of their own. */
  client?: VaultClient;
};

export function App({ client: given }: Props) {
  const [client] = useState(() => given ?? createVaultClient());
  const { state, login, logout } = useConsoleSession(client);

  switch (state.status) {
    case "loading":
      // A blank moment while GET /v1/session answers, instead of a login form that flashes before a reload resumes.
      return null;
    case "anonymous":
      return <LoginPage expired={state.expired} onLogin={login} />;
    case "authenticated":
      return <HomePage session={state.session} onLogout={logout} />;
  }
}
