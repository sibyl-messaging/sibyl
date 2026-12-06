import { defineConfig } from "vite";

// The borrowed-phone page ships as one HTML file, one script and one style
// sheet, with nothing inline, so a strict Content-Security-Policy can apply
// and the release workflow can hash and attest every file it serves.
export default defineConfig({
  server: {
    port: 4176,
    allowedHosts: true,
    proxy: {
      "/v2": "http://127.0.0.1:8080"
    }
  },
  build: {
    target: "es2022",
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    sourcemap: false,
    rollupOptions: {
      output: {
        inlineDynamicImports: true,
        entryFileNames: "assets/helper-[hash].js",
        assetFileNames: "assets/helper-[hash][extname]"
      }
    }
  }
});
