import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The console builds into ../web/console/dist, which the Go binary embeds and serves at / (SPA
// fallback). `npm run dev` proxies /api to a running admin listener (FLYTRAP_ADMIN, default
// http://127.0.0.1:7070); `npm run dev:mock` answers every API call from fixtures instead.
export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  define: { __MOCK__: JSON.stringify(mode === "mock") },
  build: {
    outDir: path.resolve(import.meta.dirname, "../web/console/dist"),
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
    // Fonts are emitted as files (never inlined as data: URLs) so the CSP can stay strict
    assetsInlineLimit: 0,
    // React, the router, the query cache and Radix change rarely: their own chunk stays cached across releases
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [{ name: "vendor", test: /node_modules[\\/](react|react-dom|scheduler|react-router|@tanstack|radix-ui|@radix-ui|@floating-ui|sonner)[\\/]/ }],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: mode === "mock" ? undefined : { "/api": { target: process.env.FLYTRAP_ADMIN ?? "http://127.0.0.1:7070" } },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["src/test/setup.ts"],
    css: false,
    include: ["src/**/*.test.{ts,tsx}"],
  },
}));
