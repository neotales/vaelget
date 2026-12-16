import { ARCH, OS, defineTargetMatrix } from "vaelget:config";

export default defineTargetMatrix((ctx) => {
  const version = ctx.vars.version ?? "1.0.0";

  return {
    schemaVersion: 1,
    package: {
      id: "neotales/vael-cli",
      name: "Vael CLI",
      version,
      description:
        "Cross-platform CLI packaged into OS/arch .vpkg archives + a top-level meta manifest from one vpkg.ts",
      license: "MIT",
      tags: ["cli", "matrix", "multi-target"],
    },
    filesDir: "files",
    install: (target) => {
      if (target.os === OS.WINDOWS) {
        return {
          bins: ["bin/vael-cli.exe"],
        };
      }
      return {
        bins: ["bin/vael-cli"],
        completions: [
          {
            src: "completions/vael-cli.bash",
            shell: "bash",
            name: "vael-cli",
          },
        ],
        manPages: [
          {
            src: "man/vael-cli.1",
            section: 1,
          },
        ],
      };
    },
    targets: [
      {
        os: OS.LINUX,
        arch: ARCH.X86_64,
        binDir: "dist/linux-x86_64/bin",
      },
      {
        os: OS.LINUX,
        arch: ARCH.X86_64,
        abi: "musl",
        binDir: "dist/linux-x86_64-musl/bin",
      },
      {
        os: OS.LINUX,
        arch: ARCH.AARCH64,
        binDir: "dist/linux-aarch64/bin",
      },
      {
        os: OS.MACOS,
        arch: ARCH.AARCH64,
        binDir: "dist/macos-aarch64/bin",
      },
      {
        os: OS.WINDOWS,
        arch: ARCH.X86_64,
        binDir: "dist/windows-x86_64/bin",
      },
    ],
    extraMetaTargets: [
      {
        os: OS.WINDOWS,
        arch: ARCH.AARCH64,
        ospm: {
          provider: "winget",
          package: "NeoTales.VaelCli",
        },
      },
    ],
  };
});
