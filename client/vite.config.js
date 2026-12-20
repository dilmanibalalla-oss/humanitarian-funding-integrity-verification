import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The React app runs on http://localhost:5173 and forwards /api calls to the
// Express server on port 5050 (127.0.0.1 avoids IPv6 "localhost" problems on Windows).
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://127.0.0.1:5050" } }
});
