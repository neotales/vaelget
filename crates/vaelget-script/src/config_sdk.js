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
  matrix,
  OS,
  ARCH,
  KIND,
});
