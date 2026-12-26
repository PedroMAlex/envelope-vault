import { useState, type FormEvent } from "react";
import { LoginRefusedError } from "@/api/vaultClient";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

// One message for every refused key, as the vault gives one 401 for an invalid key and for a non-admin one (T9).
const REFUSED = "Não foi possível entrar com esta API key.";
const UNREACHABLE = "Não foi possível falar com o cofre. Tente de novo.";

type Props = {
  expired: boolean;
  onLogin: (apiKey: string) => Promise<void>;
};

export function LoginPage({ expired, onLogin }: Props) {
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    // Read from the form, not kept in React state: a controlled input would mirror the key into the DOM.
    const apiKey = String(new FormData(form).get("apiKey") ?? "");
    setError(null);
    setSubmitting(true);
    try {
      await onLogin(apiKey);
    } catch (refusal) {
      // The key does not linger in the page after a refusal.
      form.reset();
      setError(refusal instanceof LoginRefusedError ? REFUSED : UNREACHABLE);
      setSubmitting(false);
    }
  }

  return (
    <main className="flex min-h-svh items-center justify-center p-6">
      <Card className="w-full max-w-sm">
        <form onSubmit={submit} className="flex flex-col gap-6">
          <CardHeader>
            <CardTitle>
              <h1 className="text-xl">envelope-vault</h1>
            </CardTitle>
            <CardDescription>Console de administração</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {expired && error === null && (
              <p role="status" className="rounded-md border bg-muted px-3 py-2 text-sm">
                Sua sessão expirou. Entre de novo.
              </p>
            )}
            <div className="flex flex-col gap-2">
              <Label htmlFor="apiKey">API key de admin</Label>
              <Input
                id="apiKey"
                name="apiKey"
                type="password"
                autoComplete="off"
                spellCheck={false}
                required
                className="font-mono"
                aria-invalid={error !== null}
                aria-describedby="apiKeyNote"
              />
              <p id="apiKeyNote" className="text-muted-foreground text-xs">
                A chave é trocada por uma sessão neste navegador e não fica salva.
              </p>
            </div>
            {error !== null && (
              <p role="alert" className="text-destructive text-sm">
                {error}
              </p>
            )}
          </CardContent>
          <CardFooter>
            <Button type="submit" className="w-full" disabled={submitting}>
              Entrar
            </Button>
          </CardFooter>
        </form>
      </Card>
    </main>
  );
}
