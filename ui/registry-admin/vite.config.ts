/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server on :5173 (allowed by the registry's CORS policy and Keycloak's registry-ui client).
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, host: true },
  test: { environment: "jsdom", globals: true, setupFiles: ["./src/test-setup.ts"] }
});
