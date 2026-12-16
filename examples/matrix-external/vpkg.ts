import { ARCH, KIND, OS, defineConfig } from "vaelget:config";

interface ReleaseAsset {
  os: "linux" | "macos" | "windows";
  arch: "x86_64" | "aarch64";
  asset: string;
  format: "tar.gz" | "zip";
  sha256: string;
  bin: string;
}

const version = "14.1.1";

const assets: ReleaseAsset[] = [
  {
    os: OS.LINUX,
    arch: ARCH.X86_64,
    asset: `ripgrep-${version}-x86_64-unknown-linux-musl.tar.gz`,
    format: "tar.gz",
    sha256: "1".repeat(64),
    bin: "rg",
  },
  {
    os: OS.MACOS,
    arch: ARCH.AARCH64,
    asset: `ripgrep-${version}-aarch64-apple-darwin.tar.gz`,
    format: "tar.gz",
    sha256: "2".repeat(64),
    bin: "rg",
  },
  {
    os: OS.WINDOWS,
    arch: ARCH.X86_64,
    asset: `ripgrep-${version}-x86_64-pc-windows-msvc.zip`,
    format: "zip",
    sha256: "3".repeat(64),
    bin: "rg.exe",
  },
];

const sources = [];
for (const item of assets) {
  sources.push({
    os: item.os,
    arch: item.arch,
    github: {
      repo: "BurntSushi/ripgrep",
      tag: version,
      asset: item.asset,
    },
    sha256: item.sha256,
    format: item.format,
    stripComponents: 1,
    verifyBin: item.bin,
  });
}

export default defineConfig({
  schemaVersion: 1,
  package: {
    id: "neotales/ripgrep-demo",
    name: "ripgrep (External Matrix Demo)",
    version,
    kind: KIND.EXTERNAL,
    description: "Cross-platform external GitHub release matrix generated via vpkg.ts",
    license: "MIT",
    tags: ["search", "external", "matrix"],
  },
  demands: {
    network: true,
  },
  sources,
  install: {
    bins: [
      { src: "rg", os: [OS.LINUX, OS.MACOS] },
      { src: "rg.exe", os: [OS.WINDOWS] },
    ],
  },
});
