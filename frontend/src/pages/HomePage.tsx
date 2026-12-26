import { useState } from "react";
import type { Session } from "@/api/vaultClient";
import { Button } from "@/components/ui/button";

type Props = {
  session: Session;
  onLogout: () => Promise<void>;
};

// Empty on purpose: the shell with the sidebar and the screens come in #71 and after.
export function HomePage({ session, onLogout }: Props) {
  const [logoutFailed, setLogoutFailed] = useState(false);
  const [leaving, setLeaving] = useState(false);

  async function logout() {
    setLogoutFailed(false);
    setLeaving(true);
    try {
      await onLogout();
    } catch {
      // The session is still open on the vault, so the console must not look logged out.
      setLogoutFailed(true);
      setLeaving(false);
    }
  }

  return (
    <div className="flex min-h-svh flex-col">
      <header className="flex items-center justify-between border-b px-6 py-3">
        <span className="font-semibold">envelope-vault</span>
        <div className="flex items-center gap-3">
          {logoutFailed && (
            <span role="alert" className="text-destructive text-sm">
              Não foi possível sair. Tente de novo.
            </span>
          )}
          <span className="text-muted-foreground text-sm">{session.client.name}</span>
          <Button variant="outline" size="sm" onClick={logout} disabled={leaving}>
            Sair
          </Button>
        </div>
      </header>
      <main className="flex-1" />
    </div>
  );
}
