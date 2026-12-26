import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vitest/config";

// The build lands in target/classes/static, where Maven packages it and Spring serves it from the
// same origin as the API (ADR-0005 decision 1).
export default defineConfig({
  plugins: [tailwindcss()],
  resolve: {
    // The "@/…" alias of tsconfig.json, which the shadcn components import through.
    tsconfigPaths: true,
  },
  build: {
    outDir: "../target/classes/static",
    emptyOutDir: true,
    // Spelled out because ConsolePageResolver answers a missing file under assets/ with 404, not with the page.
    assetsDir: "assets",
    // Inlined assets would become data: URLs in scripts and styles; the CSP only allows them for images.
    // It also keeps the Geist fonts as files under assets/, served with font-src 'self'.
    assetsInlineLimit: 0,
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
