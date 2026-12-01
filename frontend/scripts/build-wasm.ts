import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");

export function wasmPath(): string {
  const targetDir = process.env.CARGO_TARGET_DIR
    ? resolve(repoRoot, process.env.CARGO_TARGET_DIR)
    : resolve(repoRoot, "target");
  return resolve(targetDir, "wasm32-unknown-unknown/release/kasumi_wasm.wasm");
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
