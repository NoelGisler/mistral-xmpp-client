import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

export default defineConfig({
  clearScreen: false,
  resolve: {
    alias: {
      "@xmpp/resolve": fileURLToPath(
        new URL("./src/xmpp-resolve.ts", import.meta.url)
      ),
    },
  },
  server: {
    host: process.env.TAURI_DEV_HOST ?? "127.0.0.1",
    port: 1420,
    strictPort: true,
  },
  envPrefix: ["VITE_", "TAURI_"],
  build: {
    target: "es2022",
    minify: "esbuild",
    sourcemap: true,
  },
});
