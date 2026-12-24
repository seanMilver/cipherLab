// Vite runs the screens while you develop them, and builds them for the Python server.
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // While developing, `npm run dev` serves the screens on 5173 and passes every /api request
    // to the Python server (cipherlab gui --no-browser) on 8000.
    proxy: { "/api": "http://127.0.0.1:8000" },
  },
  build: {
    // `npm run build` writes the finished screens into the Python package, so that
    // `cipherlab gui` can serve them without Node.js.
    outDir: "../src/cipherlab/gui/static",
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,   // a local app: one bundle of ~700 kB (CodeMirror) is fine
  },
});
