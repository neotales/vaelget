import { ARCH, KIND, OS, defineBundle } from "vaelget:config";

interface BuildArtifact {
  os: "linux" | "macos" | "windows";
  arch: "x86_64" | "aarch64";
  artifact: string;
}

const version = "0.4.0";

const builds: BuildArtifact[] = [
  { os: OS.LINUX, arch: ARCH.X86_64, artifact: "dist/forge-linux-x86_64" },
  { os: OS.MACOS, arch: ARCH.AARCH64, artifact: "dist/forge-macos-aarch64" },
  { os: OS.WINDOWS, arch: ARCH.X86_64, artifact: "dist/forge-windows-x86_64.exe" },
];

const packages = [];
const metaTargets = [];

for (const build of builds) {
  const targetId = `neotales/forge-${build.os}-${build.arch}`;
  const isWindows = build.os === OS.WINDOWS;
  const binName = isWindows ? "forge.exe" : "forge";

  packages.push({
    // Remap flat build artifact names into standard `bin/forge` inside each `.vpkg`.
    bins: [{ src: build.artifact, dest: binName }],
    manifest: {
      schemaVersion: 1,
      package: {
        id: targetId,
        name: `Forge (${build.os}/${build.arch})`,
        version,
        kind: KIND.PACKAGE,
        description: "Build tool packaged via manual for-loop + defineBundle",
        license: "MIT",
        tags: ["cli", "bundle"],
      },
      install: {
        bins: [`bin/${binName}`],
        configs: [
          {
            path: "forge.toml",
            content: `target = "${build.os}-${build.arch}"\ntelemetry = false\n`,
          },
        ],
      },
    },
  });

  metaTargets.push({
    os: build.os,
    arch: build.arch,
    package: targetId,
    version: `^${version}`,
  });
}

export default defineBundle({
  packages,
  meta: {
    schemaVersion: 1,
    package: {
      id: "neotales/forge",
      name: "Forge",
      version,
      kind: KIND.META,
      description: "Cross-platform Forge metapackage built from defineBundle",
      license: "MIT",
      tags: ["cli", "meta", "bundle"],
    },
    targets: metaTargets,
  },
});
