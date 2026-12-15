import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

export default defineConfig({
  base: "/admin/ui/",
  plugins: [react(), tailwindcss()],
  // Dev only (dev stack sets VITE_DEV_PROXY_TARGET): proxy API calls
  // to the dev gateway so Vite HMR works with no build. Unset in prod builds.
  server: process.env.VITE_DEV_PROXY_TARGET
    ? {
        allowedHosts: true,
        proxy: {
          "/admin/api": {
            target: process.env.VITE_DEV_PROXY_TARGET,
            changeOrigin: true,
            secure: false,
          },
        },
      }
    : undefined,
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
  },
});
