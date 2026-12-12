import { defineMachineConfig } from "vaelget:config";

export default defineMachineConfig((ctx) => {
  const packages = [];
  for (const id of ["git", "editor"]) {
    packages.push({
      id,
      ensure: id === "editor" ? "latest" : "present",
      dependsOn: id === "editor" ? ["git"] : [],
    });
  }
  if (ctx.vars.profile === "dev") {
    packages.push({ id: "project-toolchain", scope: "project", dependsOn: ["git"] });
  }
  return {
    schemaVersion: 1,
    machine: { id: "developer-workstation", name: "Developer workstation" },
    defaults: { scope: "user", rebootPolicy: "defer" },
    registries: [{ name: "workstation", location: "./registry" }],
    packages,
  };
});
