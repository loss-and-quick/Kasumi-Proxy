import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveCargoWasmPath } from "./wasm-path";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");

export function wasmPath(root = repoRoot, env: NodeJS.ProcessEnv = process.env): string {
  return resolveCargoWasmPath(root, env, { execFileSync, resolve });
}

export function buildWasm(): void {
  execFileSync(
    "cargo",
    ["build", "-p", "kasumi-wasm", "--target", "wasm32-unknown-unknown", "--release"],
    {
      cwd: repoRoot,
      stdio: "inherit",
    },
  );
}

const isMain =
  typeof process !== "undefined" &&
  Boolean(process.argv[1]) &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  buildWasm();
}
