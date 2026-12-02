export interface CargoPathDeps {
  execFileSync: (
    file: string,
    args: readonly string[],
    options: {
      cwd: string;
      env: Record<string, string | undefined>;
      encoding: "utf8";
      stdio: ["ignore", "pipe", "ignore"];
    },
  ) => string;
  resolve: (...paths: string[]) => string;
}

export function resolveCargoTargetDir(
  repoRoot: string,
  env: Record<string, string | undefined>,
  deps: CargoPathDeps,
): string {
  try {
    const raw = deps.execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps"], {
      cwd: repoRoot,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const parsed = JSON.parse(raw) as { target_directory?: unknown };
    if (typeof parsed.target_directory === "string" && parsed.target_directory) {
      return deps.resolve(repoRoot, parsed.target_directory);
    }
  } catch {
    // Fall back to env/default when cargo is unavailable.
  }
  const configured = env.CARGO_TARGET_DIR || env.CARGO_BUILD_TARGET_DIR || "target";
  return deps.resolve(repoRoot, configured);
}

export function resolveCargoWasmPath(
  repoRoot: string,
  env: Record<string, string | undefined>,
  deps: CargoPathDeps,
): string {
  return deps.resolve(
    resolveCargoTargetDir(repoRoot, env, deps),
    "wasm32-unknown-unknown/release/kasumi_wasm.wasm",
  );
}
