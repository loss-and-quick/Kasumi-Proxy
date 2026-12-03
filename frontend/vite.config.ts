import { readFileSync } from "node:fs";
import path from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";
import { buildWasm, wasmPath } from "./scripts/build-wasm";
import { readModuleVersion } from "./scripts/module-version";

const MOCK_STUB_ID = "\0kasumi-mock-stub";

function stubMockBridgePlugin(): Plugin {
  return {
    name: "stub-mock-bridge",
    enforce: "pre",
    async resolveId(source, importer) {
      if (!importer) return null;
      const resolved = await this.resolve(source, importer, { skipSelf: true });
      if (!resolved) return null;
      const normalized = resolved.id.replace(/\\/g, "/");
      if (
        normalized.endsWith("/src/lib/mock-bridge.ts") ||
        normalized.endsWith("/src/lib/kasumi-wasm.ts")
      ) {
        return MOCK_STUB_ID;
      }
      return null;
    },
    load(id) {
      if (id !== MOCK_STUB_ID) return null;
      return `export const mockBridge = new Proxy({}, {
  get(_target, prop) {
    if (prop === "then") return undefined;
    return () => Promise.reject(new Error("mockBridge." + String(prop) + " is disabled in production builds"));
  },
});`;
    },
  };
}

function kasumiWasmPlugin(): Plugin {
  return {
    name: "kasumi-wasm",
    configureServer(server) {
      // Build once per dev-server process: cargo is incremental, and caching the
      // bytes avoids shelling out on every request (restart Vite after editing Rust).
      let cachedWasm: Buffer | null = null;
      server.middlewares.use((req, res, next) => {
        const pathname = req.url?.split("?")[0];
        if (!pathname || !pathname.endsWith("/kasumi_wasm.wasm")) {
          next();
          return;
        }
        if (!cachedWasm) {
          buildWasm();
          cachedWasm = readFileSync(wasmPath());
        }
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/wasm");
        res.end(cachedWasm);
      });
    },
    generateBundle() {
      // Always rebuild: cargo is incremental, so an unchanged crate costs well under a
      // second, while an existsSync check would ship a stale build after a Rust change.
      buildWasm();
      this.emitFile({
        type: "asset",
        fileName: "kasumi_wasm.wasm",
        source: readFileSync(wasmPath()),
      });
    },
  };
}

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, __dirname, "");
  const bridgeMode = process.env.VITE_BRIDGE_MODE ?? env.VITE_BRIDGE_MODE;
  // A dev server always runs the mock bridge (that is what it is for); a build opts in
  // with VITE_BRIDGE_MODE=mock.
  const isMockMode = command === "serve" || bridgeMode === "mock";
  return {
    // Inject the release version from module.prop at build time (see module-version.ts).
    define: {
      __MODULE_VERSION__: JSON.stringify(readModuleVersion()),
    },
    plugins: [
      react(),
      isMockMode ? kasumiWasmPlugin() : stubMockBridgePlugin(),
      // Remove `crossorigin` from module scripts so the UI loads from file://
      // contexts (KernelSU WebView) where CORS headers aren't available.
      {
        name: "remove-crossorigin",
        transformIndexHtml(html) {
          return html.replace(/\s+crossorigin(="[^"]*")?/gi, "");
        },
      },
    ],
    // Relative asset paths — the bundle is served by BusyBox httpd at
    // http://127.17.1.3 and may also load under WebView/file-like contexts.
    base: "./",
    resolve: {
      alias: {
        "@": path.resolve(__dirname, "./src"),
      },
    },
    build: {
      outDir: "dist",
      emptyOutDir: true,
      // Keep relative asset paths so async chunks continue to resolve under
      // BusyBox httpd and WebView/file-like contexts.
      sourcemap: false,
    },
    // Ensure all assets are self-hosted (no CDN)
    css: {
      devSourcemap: true,
    },
  };
});
