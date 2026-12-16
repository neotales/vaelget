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

function resolveOptionValue(value, targetInfo, entry) {
  return typeof value === "function" ? value(targetInfo, entry) : value;
}

function pickEntryField(entry, camel, snake) {
  if (entry !== null && typeof entry === "object") {
    if (camel && Object.prototype.hasOwnProperty.call(entry, camel) && entry[camel] !== undefined) {
      return entry[camel];
    }
    if (snake && Object.prototype.hasOwnProperty.call(entry, snake) && entry[snake] !== undefined) {
      return entry[snake];
    }
  }
  return undefined;
}

function parseSourceTargetKey(raw, ctx) {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new TypeError(`${ctx} target must be a non-empty string`);
  }
  const parts = raw.split("-");
  if (parts.length < 2) {
    throw new TypeError(
      `${ctx} target ${JSON.stringify(raw)} must be "<os>-<arch>" or "<os>-<arch>-<abi>"`,
    );
  }
  const os = parts[0];
  const arch = parts[1];
  if (typeof os !== "string" || os.length === 0 || typeof arch !== "string" || arch.length === 0) {
    throw new TypeError(
      `${ctx} target ${JSON.stringify(raw)} must have non-empty os and arch`,
    );
  }
  const abi = parts.length > 2 ? parts.slice(2).join("-") : undefined;
  if (abi !== undefined && abi.length === 0) {
    throw new TypeError(`${ctx} target ${JSON.stringify(raw)} has an empty abi`);
  }
  return { target: raw, os, arch, abi };
}

function buildSourceMatrixEntry(targetInfo, rawEntry, options, label) {
  if (rawEntry === null || rawEntry === undefined || typeof rawEntry !== "object" || isArray(rawEntry)) {
    throw new TypeError(`${label} must be an object`);
  }
  const entry = rawEntry;
  const rawOptions = typeof options === "function" ? options(targetInfo, entry) : options;
  const opts = rawOptions === undefined || rawOptions === null ? {} : rawOptions;
  if (!isPlainObject(opts)) {
    throw new TypeError("sourceMatrix options callback must return an object");
  }

  const opt = (camel, snake) => {
    if (Object.prototype.hasOwnProperty.call(opts, camel) && opts[camel] !== undefined) {
      return resolveOptionValue(opts[camel], targetInfo, entry);
    }
    if (snake && Object.prototype.hasOwnProperty.call(opts, snake) && opts[snake] !== undefined) {
      return resolveOptionValue(opts[snake], targetInfo, entry);
    }
    return undefined;
  };

  const omitAbiRaw = isArray(opts.omitAbi)
    ? opts.omitAbi
    : isArray(opts.omit_abi)
      ? opts.omit_abi
      : [];
  let abi = targetInfo.abi;
  if (abi !== undefined && omitAbiRaw.indexOf(abi) !== -1) {
    abi = undefined;
  }

  let url = pickEntryField(entry, "url");
  if (url === undefined) {
    url = opt("url");
  }
  if (url !== undefined && (typeof url !== "string" || url.length === 0)) {
    throw new TypeError(`${label} url must be a non-empty string`);
  }

  const githubOpt = opt("github");
  const entryGithub = pickEntryField(entry, "github");
  const githubBase = entryGithub !== undefined ? entryGithub : githubOpt;
  let github;
  if (url === undefined) {
    if (!isPlainObject(githubBase)) {
      throw new TypeError(
        `${label} requires a url or a github { repo, tag } reference (with asset)`,
      );
    }
    const repo = githubBase.repo;
    const tag = githubBase.tag;
    if (typeof repo !== "string" || repo.length === 0) {
      throw new TypeError(`${label} github.repo must be a non-empty string`);
    }
    if (typeof tag !== "string" || tag.length === 0) {
      throw new TypeError(`${label} github.tag must be a non-empty string`);
    }
    let asset = pickEntryField(entry, "asset");
    if (asset === undefined) {
      asset = githubBase.asset;
    }
    if (typeof asset !== "string" || asset.length === 0) {
      throw new TypeError(`${label} github source requires a non-empty asset`);
    }
    github = { repo, tag, asset };
  }

  let sha256 = pickEntryField(entry, "sha256");
  if (sha256 === undefined) {
    sha256 = opt("sha256");
  }
  if (typeof sha256 !== "string" || sha256.length === 0) {
    throw new TypeError(`${label} requires a non-empty sha256 digest`);
  }

  let format = pickEntryField(entry, "format");
  if (format === undefined) {
    format = opt("format");
  }
  let extract = pickEntryField(entry, "extract");
  if (extract === undefined) {
    extract = opt("extract");
  }
  if (extract !== undefined && typeof extract !== "boolean") {
    throw new TypeError(`${label} extract must be a boolean`);
  }
  const defaultArchiveFormat =
    opts.defaultArchiveFormat !== undefined
      ? opts.defaultArchiveFormat
      : opts.default_archive_format !== undefined
        ? opts.default_archive_format
        : true;
  if (format === undefined) {
    if (extract === false) {
      format = "raw";
    } else if (defaultArchiveFormat === false) {
      throw new TypeError(`${label} requires an explicit format`);
    } else {
      format = targetInfo.os === "windows" ? "zip" : "tar.gz";
    }
  }
  if (typeof format !== "string" || format.length === 0) {
    throw new TypeError(`${label} format must be a non-empty string`);
  }

  let strip = pickEntryField(entry, "stripComponents", "strip_components");
  if (strip === undefined) {
    strip = opt("stripComponents", "strip_components");
  }
  if (strip !== undefined && (typeof strip !== "number" || strip < 0 || strip % 1 !== 0)) {
    throw new TypeError(`${label} strip_components must be a non-negative integer`);
  }

  let verifyBin = pickEntryField(entry, "verifyBin", "verify_bin");
  if (verifyBin === undefined) {
    verifyBin = opt("verifyBin", "verify_bin");
  }
  if (verifyBin !== undefined && (typeof verifyBin !== "string" || verifyBin.length === 0)) {
    throw new TypeError(`${label} verify_bin must be a non-empty string`);
  }

  let allowRelativeSymlinks = pickEntryField(
    entry,
    "allowRelativeSymlinks",
    "allow_relative_symlinks",
  );
  if (allowRelativeSymlinks === undefined) {
    allowRelativeSymlinks = opt(
      "allowRelativeSymlinks",
      "allow_relative_symlinks",
    );
  }
  if (allowRelativeSymlinks !== undefined && typeof allowRelativeSymlinks !== "boolean") {
    throw new TypeError(`${label} allowRelativeSymlinks must be a boolean`);
  }

  let blake3 = pickEntryField(entry, "blake3");
  if (blake3 === undefined) {
    blake3 = opt("blake3");
  }
  let members = pickEntryField(entry, "members");
  if (members === undefined) {
    members = opt("members");
  }

  const source = { os: targetInfo.os, arch: targetInfo.arch };
  if (abi !== undefined) source.abi = abi;
  if (url !== undefined) {
    source.url = url;
  } else if (github !== undefined) {
    source.github = github;
  }
  source.sha256 = sha256;
  if (blake3 !== undefined) source.blake3 = blake3;
  source.format = format;
  if (strip !== undefined) source.strip_components = strip;
  if (isArray(members) && members.length > 0) source.members = members;
  if (verifyBin !== undefined) source.verify_bin = verifyBin;
  if (allowRelativeSymlinks !== undefined) {
    source.allow_relative_symlinks = allowRelativeSymlinks;
  }

  if (Object.prototype.hasOwnProperty.call(opts, "map") && typeof opts.map === "function") {
    const mapped = opts.map(source, targetInfo, entry);
    if (mapped !== undefined && mapped !== null) {
      if (!isPlainObject(mapped)) {
        throw new TypeError(`${label} map callback must return an object`);
      }
      return { ...mapped };
    }
  }
  return source;
}

export function sourceMatrix(entries, options) {
  const out = [];
  if (isArray(entries)) {
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!isPlainObject(entry)) {
        throw new TypeError(`sourceMatrix entries[${i}] must be an object`);
      }
      const label = `sourceMatrix entries[${i}]`;
      let parsed;
      if (entry.target !== undefined && entry.target !== null) {
        parsed = parseSourceTargetKey(entry.target, label);
      }
      const os = entry.os !== undefined ? entry.os : parsed ? parsed.os : undefined;
      const arch = entry.arch !== undefined ? entry.arch : parsed ? parsed.arch : undefined;
      let abi = entry.abi !== undefined ? entry.abi : parsed ? parsed.abi : undefined;
      if (typeof os !== "string" || os.length === 0 || typeof arch !== "string" || arch.length === 0) {
        throw new TypeError(`${label} requires non-empty string os and arch (or target)`);
      }
      if (abi !== undefined && (typeof abi !== "string" || abi.length === 0)) {
        throw new TypeError(`${label} abi must be a non-empty string`);
      }
      const targetKey = abi ? `${os}-${arch}-${abi}` : `${os}-${arch}`;
      const targetInfo = {
        target:
          entry.target !== undefined && entry.target !== null && typeof entry.target === "string"
            ? entry.target
            : targetKey,
        os,
        arch,
        abi,
      };
      pushArray.call(out, buildSourceMatrixEntry(targetInfo, entry, options, label));
    }
    return out;
  }
  if (!isPlainObject(entries)) {
    throw new TypeError(
      "sourceMatrix expects an object keyed by target triple or an array of entries",
    );
  }
  const keys = objectKeys(entries).sort();
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    const label = `sourceMatrix entries[${JSON.stringify(key)}]`;
    const targetInfo = parseSourceTargetKey(key, label);
    pushArray.call(out, buildSourceMatrixEntry(targetInfo, entries[key], options, label));
  }
  return out;
}

function buildExternalReleases(spec) {
  if (!isPlainObject(spec)) {
    throw new TypeError("defineExternalReleases expects a specification object");
  }
  if (!isPlainObject(spec.package)) {
    throw new TypeError("defineExternalReleases requires a `package` metadata object");
  }
  const baseId = spec.package.id;
  if (typeof baseId !== "string" || baseId.length === 0) {
    throw new TypeError("defineExternalReleases requires package.id");
  }
  if (spec.sources === undefined || (typeof spec.sources !== "function" && !isArray(spec.sources))) {
    throw new TypeError(
      "defineExternalReleases requires `sources` as a (rel, version) => ExternalSource[] function",
    );
  }
  const schemaVersion = spec.schemaVersion ?? spec.schema_version ?? 1;
  const latest = spec.latest;
  if (latest !== undefined && (typeof latest !== "string" || latest.length === 0)) {
    throw new TypeError("defineExternalReleases `latest` must be a non-empty string");
  }

  const entries = [];
  const releases = spec.releases;
  if (isArray(releases)) {
    if (releases.length === 0) {
      throw new TypeError("defineExternalReleases requires a non-empty `releases` array");
    }
    const seenVersions = Object.create(null);
    for (let i = 0; i < releases.length; i += 1) {
      const rel = releases[i];
      if (!isPlainObject(rel)) {
        throw new TypeError(`defineExternalReleases releases[${i}] must be an object`);
      }
      const version = rel.version;
      if (typeof version !== "string" || version.length === 0) {
        throw new TypeError(
          `defineExternalReleases releases[${i}] requires a non-empty string version`,
        );
      }
      if (Object.prototype.hasOwnProperty.call(seenVersions, version)) {
        throw new TypeError(
          `defineExternalReleases duplicate version ${JSON.stringify(version)} at releases[${i}]`,
        );
      }
      seenVersions[version] = true;
      pushArray.call(entries, { rel, version });
    }
  } else if (isPlainObject(releases)) {
    const keys = objectKeys(releases).sort();
    if (keys.length === 0) {
      throw new TypeError("defineExternalReleases requires a non-empty `releases` object");
    }
    for (let i = 0; i < keys.length; i += 1) {
      const version = keys[i];
      const rel = releases[version];
      if (!isPlainObject(rel)) {
        throw new TypeError(
          `defineExternalReleases releases[${JSON.stringify(version)}] must be an object`,
        );
      }
      pushArray.call(entries, { rel, version });
    }
  } else {
    throw new TypeError("defineExternalReleases requires `releases` as an object or array");
  }

  const packages = [];
  for (let i = 0; i < entries.length; i += 1) {
    const rel = entries[i].rel;
    const version = entries[i].version;
    const relCtx = isPlainObject(rel) && rel.version === undefined ? { ...rel, version } : rel;
    const sources =
      typeof spec.sources === "function" ? spec.sources(relCtx, version) : spec.sources;
    if (!isArray(sources)) {
      throw new TypeError(
        `defineExternalReleases sources for ${JSON.stringify(version)} must be an array`,
      );
    }
    const demands =
      typeof spec.demands === "function" ? spec.demands(relCtx, version) : spec.demands;
    const install =
      typeof spec.install === "function" ? spec.install(relCtx, version) : spec.install;
    const dependencies =
      typeof spec.dependencies === "function"
        ? spec.dependencies(relCtx, version)
        : spec.dependencies;
    const manifest = {
      schemaVersion,
      package: { ...spec.package, version, kind: KIND.EXTERNAL },
      ...(demands !== undefined ? { demands } : {}),
      ...(dependencies !== undefined ? { dependencies } : {}),
      sources,
      ...(install !== undefined ? { install } : {}),
    };
    pushArray.call(packages, { manifest });
  }

  const bundle = { __vaelgetKind: "bundle", packages };
  if (latest !== undefined) {
    bundle.latest = latest;
  }
  return bundle;
}

export function defineExternalReleases(specOrFactory) {
  if (typeof specOrFactory === "function") {
    return async function evaluatedExternalReleasesFactory(ctx) {
      const spec = await specOrFactory(ctx);
      return buildExternalReleases(spec);
    };
  }
  return buildExternalReleases(specOrFactory);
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
    // Preserve the scoped `<scope>/` prefix: `<scope>/<name>-<os>-<arch>[-<abi>]`.
    const targetSuffix = `-${suffix}`;
    const baseSlash = baseId.indexOf("/");
    const derivedTargetId =
      baseSlash === -1
        ? `${baseId}${targetSuffix}`
        : `${baseId.slice(0, baseSlash + 1)}${baseId.slice(baseSlash + 1)}${targetSuffix}`;
    const targetId = entry.id ?? derivedTargetId;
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
  defineExternalReleases,
  sourceMatrix,
  matrix,
  OS,
  ARCH,
  KIND,
});
