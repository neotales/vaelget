import { defineMachineConfig } from "vaelget:config";

export default defineMachineConfig((ctx) => {
  const packages = [];
  for (const id of ["acme/git", "acme/editor"]) {
    packages.push({
      id,
      ensure: id === "acme/editor" ? "latest" : "present",
      dependsOn: id === "acme/editor" ? ["acme/git"] : [],
    });
  }
  if (ctx.vars.profile === "dev") {
    packages.push({ id: "acme/project-toolchain", scope: "project", dependsOn: ["acme/git"] });
  }
  return {
    schemaVersion: 1,
    machine: { id: "machine/developer-workstation", name: "Developer workstation" },
    defaults: { scope: "user", rebootPolicy: "defer" },
    registries: [{ name: "workstation", location: "./registry" }],
    packages,
  };
});
