import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";

// Placeholder until the sign-in screen: it only proves the theme, the Geist fonts and the shadcn components.
export function App() {
  return (
    <main className="flex min-h-svh items-center justify-center p-6">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle>
            <h1 className="text-xl">envelope-vault</h1>
          </CardTitle>
          <CardDescription>Console de administração</CardDescription>
        </CardHeader>
        <CardContent>
          <p className="text-sm">
            O console está em construção. A entrada com a API key de admin (
            <code className="font-mono">evk_…</code>) chega num próximo passo.
          </p>
        </CardContent>
        <CardFooter>
          <Button className="w-full" disabled>
            Entrar
          </Button>
        </CardFooter>
      </Card>
    </main>
  );
}
