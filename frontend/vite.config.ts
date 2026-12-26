import { defineConfig } from "vite";

// The build lands in target/classes/static, where Maven packages it and Spring serves it from the
// same origin as the API (ADR-0005 decision 1).
export default defineConfig({
  build: {
    outDir: "../target/classes/static",
    emptyOutDir: true,
    // Spelled out because ConsolePageResolver answers a missing file under assets/ with 404, not with the page.
    assetsDir: "assets",
    // Inlined assets would become data: URLs in scripts and styles; the CSP only allows them for images.
    assetsInlineLimit: 0,
  },
});
