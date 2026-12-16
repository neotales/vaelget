import { defineConfig } from "vaelget:config";

interface TargetRow {
  os: "linux" | "macos" | "windows";
  arch: "x86_64" | "aarch64";
  abi?: string;
  package: string;
}

const matrix: TargetRow[] = [
  { os: "linux", arch: "x86_64", abi: "musl", package: "acme/cli-linux-x86_64-musl" },
  { os: "linux", arch: "x86_64", package: "acme/cli-linux-x86_64" },
  { os: "linux", arch: "aarch64", package: "acme/cli-linux-aarch64" },
  { os: "macos", arch: "aarch64", package: "acme/cli-macos-aarch64" },
  { os: "windows", arch: "x86_64", abi: "msvc", package: "acme/cli-windows-x86_64-msvc" },
];

const targets = [];
for (const row of matrix) {
  targets.push({
    os: row.os,
    arch: row.arch,
    ...(row.abi ? { abi: row.abi } : {}),
    package: row.package,
    version: "^1.0.0",
  });
}

export default defineConfig({
  schemaVersion: 1,
  package: {
    id: "acme/matrix-meta",
    name: "Acme CLI Matrix",
    version: "1.0.0",
    kind: "meta",
    description: "Cross-platform metapackage generated from vpkg.ts loop matrix",
    tags: ["meta", "matrix", "cli"],
  },
  targets,
});
