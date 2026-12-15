// Vaelget manifest configuration SDK exposed via `"vaelget:config"`,
// `"vaelget:vpkg"`, and `globalThis.defineConfig`.

const freeze = Object.freeze;
const objectKeys = Object.keys;
const isArray = Array.isArray;
const pushArray = Array.prototype.push;

export const OS = freeze({
  LINUX: "linux",
  MACOS: "macos",
  WINDOWS: "windows",
  ANY: "any",
});

export const ARCH = freeze({
  X86_64: "x86_64",
  AARCH64: "aarch64",
  X86: "x86",
  ARM: "arm",
  RISCV64: "riscv64",
  ANY: "any",
});

export const KIND = freeze({
  PACKAGE: "package",
  META: "meta",
  EXTERNAL: "external",
});

export const ENSURE = freeze({ PRESENT: "present", ABSENT: "absent", LATEST: "latest" });
export const REBOOT_POLICY = freeze({ DEFER: "defer", PROMPT: "prompt", AUTO: "auto", NEVER: "never" });
export const REBOOT = freeze({ NONE: "none", IF_REQUIRED: "if_required", REQUIRED: "required" });

export function defineConfig(config) {
  if (
    config === null ||
    (typeof config !== "object" && typeof config !== "function") ||
    isArray(config)
  ) {
    throw new TypeError(
      "defineConfig expects a manifest configuration object or (ctx) => config function",
    );
  }
  return config;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !isArray(value);
}

export function defineMachineConfig(profileOrFactory) {
  if (typeof profileOrFactory === "function") {
    return async function (ctx) {
      const profile = await profileOrFactory(ctx);
      if (!isPlainObject(profile)) throw new TypeError("defineMachineConfig factory must return an object");
      return { ...profile, __vaelgetKind: "machine_profile" };
    };
  }
  if (!isPlainObject(profileOrFactory)) throw new TypeError("defineMachineConfig expects an object or factory");
  return { ...profileOrFactory, __vaelgetKind: "machine_profile" };
}

function wrapMachinePackages(packages) {
  return { __vaelgetKind: "machine_profile", packages };
}

export function definePackages(packagesOrFactory) {
  if (typeof packagesOrFactory === "function") {
    return async function (ctx) {
      const out = await packagesOrFactory(ctx);
      if (!isArray(out) && !isPlainObject(out)) {
        throw new TypeError(
          "definePackages factory must return a packages array or object",
        );
      }
      // Unwrap a nested definePackages result instead of double-wrapping.
      if (
        isPlainObject(out) &&
        out.__vaelgetKind === "machine_profile" &&
        "packages" in out
      ) {
        return out;
      }
      return wrapMachinePackages(out);
    };
  }
  if (!isArray(packagesOrFactory) && !isPlainObject(packagesOrFactory)) {
    throw new TypeError(
      "definePackages expects a packages array/object or (ctx) => packages function",
    );
  }
  if (
    isPlainObject(packagesOrFactory) &&
    packagesOrFactory.__vaelgetKind === "machine_profile" &&
    "packages" in packagesOrFactory
  ) {
    return packagesOrFactory;
  }
  return wrapMachinePackages(packagesOrFactory);
}

export function defineBundle(bundleOrFactory) {
  if (typeof bundleOrFactory === "function") {
    return async function evaluatedBundleFactory(ctx) {
      const out = await bundleOrFactory(ctx);
      if (!isPlainObject(out)) {
        throw new TypeError(
          "defineBundle factory must return a bundle object with { packages, meta? }",
        );
      }
      return { ...out, __vaelgetKind: "bundle" };
    };
  }
  if (!isPlainObject(bundleOrFactory)) {
    throw new TypeError(
      "defineBundle expects a bundle object { packages, meta? } or (ctx) => bundle function",
    );
  }
  return { ...bundleOrFactory, __vaelgetKind: "bundle" };
}

function buildTargetMatrix(spec) {
  if (!isPlainObject(spec)) {
    throw new TypeError(
      "defineTargetMatrix expects a matrix specification object",
    );
  }
  if (!isPlainObject(spec.package)) {
    throw new TypeError(
      "defineTargetMatrix requires a `package` metadata object",
    );
  }
  if (!isArray(spec.targets) || spec.targets.length === 0) {
    throw new TypeError(
      "defineTargetMatrix requires a non-empty `targets` array",
    );
  }

  const schemaVersion = spec.schemaVersion ?? spec.schema_version ?? 1;
  const baseId = spec.package.id;
  if (typeof baseId !== "string" || baseId.length === 0) {
    throw new TypeError("defineTargetMatrix requires package.id");
  }
  const baseName = spec.package.name ?? baseId;
  const version = spec.package.version;
  if (typeof version !== "string" || version.length === 0) {
    throw new TypeError("defineTargetMatrix requires package.version");
  }
  const defaultVersionReq =
    spec.versionReq ?? spec.version_req ?? `=${version}`;
  const sharedFilesDir = spec.filesDir ?? spec.files_dir;
  const sharedScriptsDir = spec.scriptsDir ?? spec.scripts_dir;

  const packages = [];
  const metaTargets = [];

  for (let i = 0; i < spec.targets.length; i += 1) {
    const entry = spec.targets[i];
    if (!isPlainObject(entry)) {
      throw new TypeError(`defineTargetMatrix target[${i}] must be an object`);
    }
    if (typeof entry.os !== "string" || typeof entry.arch !== "string") {
      throw new TypeError(
        `defineTargetMatrix target[${i}] requires string \`os\` and \`arch\``,
      );
    }

    const suffix = entry.abi
      ? `${entry.os}-${entry.arch}-${entry.abi}`
      : `${entry.os}-${entry.arch}`;
    const targetId = entry.id ?? `${baseId}-${suffix}`;
    const targetName =
      entry.name ??
      (entry.abi
        ? `${baseName} (${entry.os}/${entry.arch}/${entry.abi})`
        : `${baseName} (${entry.os}/${entry.arch})`);

    let install;
    if (typeof spec.install === "function") {
      const fromFn = spec.install(entry);
      install =
        entry.install !== undefined
          ? { ...(fromFn ?? {}), ...entry.install }
          : fromFn;
    } else {
      install = entry.install ?? spec.install;
    }

    const demands = entry.demands ?? spec.demands;
    const dependencies = entry.dependencies ?? spec.dependencies;

    const manifest = {
      schemaVersion,
      package: {
        ...spec.package,
        id: targetId,
        name: targetName,
        version,
        kind: KIND.PACKAGE,
      },
      ...(demands !== undefined ? { demands } : {}),
      ...(dependencies !== undefined ? { dependencies } : {}),
      ...(install !== undefined ? { install } : {}),
    };

    const binDir = entry.binDir ?? entry.bin_dir;
    const filesDir = entry.filesDir ?? entry.files_dir ?? sharedFilesDir;
    const scriptsDir =
      entry.scriptsDir ?? entry.scripts_dir ?? sharedScriptsDir;

    pushArray.call(packages, {
      manifest,
      ...(binDir !== undefined ? { binDir } : {}),
      ...(filesDir !== undefined ? { filesDir } : {}),
      ...(scriptsDir !== undefined ? { scriptsDir } : {}),
      ...(entry.bins !== undefined ? { bins: entry.bins } : {}),
      ...(entry.files !== undefined ? { files: entry.files } : {}),
      ...(entry.scripts !== undefined ? { scripts: entry.scripts } : {}),
    });

    pushArray.call(metaTargets, {
      os: entry.os,
      arch: entry.arch,
      ...(entry.abi ? { abi: entry.abi } : {}),
      package: targetId,
      version: entry.versionReq ?? entry.version_req ?? defaultVersionReq,
    });
  }

  const extraMeta = spec.extraMetaTargets ?? spec.extra_meta_targets;
  if (extraMeta !== undefined) {
    if (!isArray(extraMeta)) {
      throw new TypeError(
        "defineTargetMatrix extraMetaTargets must be an array",
      );
    }
    for (let i = 0; i < extraMeta.length; i += 1) {
      pushArray.call(metaTargets, extraMeta[i]);
    }
  }

  const meta = {
    schemaVersion,
    package: {
      ...spec.package,
      id: baseId,
      name: baseName,
      version,
      kind: KIND.META,
    },
    targets: metaTargets,
  };

  return {
    __vaelgetKind: "bundle",
    packages,
    meta,
  };
}

export function defineTargetMatrix(specOrFactory) {
  if (typeof specOrFactory === "function") {
    return async function evaluatedMatrixFactory(ctx) {
      const spec = await specOrFactory(ctx);
      return buildTargetMatrix(spec);
    };
  }
  return buildTargetMatrix(specOrFactory);
}

export function matrix(axes, mapFn) {
  if (axes === null || typeof axes !== "object" || isArray(axes)) {
    throw new TypeError("matrix(axes, mapFn?) expects a plain object of arrays");
  }
  if (mapFn !== undefined && typeof mapFn !== "function") {
    throw new TypeError("matrix(axes, mapFn?) expects mapFn to be a function");
  }

  const keys = objectKeys(axes);
  for (let i = 0; i < keys.length; i += 1) {
    if (!isArray(axes[keys[i]])) {
      throw new TypeError(`matrix axis "${keys[i]}" must be an array`);
    }
  }

  let combos = [{}];
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    const values = axes[key];
    if (values.length === 0) {
      return [];
    }
    const next = [];
    for (let c = 0; c < combos.length; c += 1) {
      const base = combos[c];
      for (let v = 0; v < values.length; v += 1) {
        const entry = {};
        const baseKeys = objectKeys(base);
        for (let b = 0; b < baseKeys.length; b += 1) {
          const bk = baseKeys[b];
          entry[bk] = base[bk];
        }
        entry[key] = values[v];
        pushArray.call(next, entry);
      }
    }
    combos = next;
  }

  if (!mapFn) {
    return combos;
  }

  const results = [];
  for (let i = 0; i < combos.length; i += 1) {
    const produced = mapFn(combos[i], i);
    if (produced === undefined || produced === null) {
      continue;
    }
    if (isArray(produced)) {
      for (let j = 0; j < produced.length; j += 1) {
        if (produced[j] !== undefined && produced[j] !== null) {
          pushArray.call(results, produced[j]);
        }
      }
    } else {
      pushArray.call(results, produced);
    }
  }
  return results;
}

export default freeze({
  defineConfig,
  defineMachineConfig,
  definePackages,
  ENSURE,
  REBOOT_POLICY,
  REBOOT,
  defineBundle,
  defineTargetMatrix,
  matrix,
  OS,
  ARCH,
  KIND,
});
