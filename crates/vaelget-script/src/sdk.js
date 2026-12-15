import { getContextJson } from "vaelget:internal";

// Capture primordials before any package script executes to resist prototype pollution.
const hasOwn = Object.hasOwn;
const freeze = Object.freeze;
const createNull = () => Object.create(null);
const objectKeys = Object.keys;
const isArray = Array.isArray;
const jsonStringify = JSON.stringify;
const jsonParse = JSON.parse;
const pushArray = Array.prototype.push;
const mapArray = Array.prototype.map;
const joinArray = Array.prototype.join;

const rawContext = getContextJson();
const parsedContext = jsonParse(rawContext);

const frozenVars = createNull();
if (parsedContext.vars && typeof parsedContext.vars === "object") {
  for (const key of Object.keys(parsedContext.vars)) {
    frozenVars[key] = String(parsedContext.vars[key]);
  }
}

export const context = freeze({
  packageId: parsedContext.package_id,
  version: parsedContext.version,
  name: parsedContext.name,
  os: parsedContext.os,
  arch: parsedContext.arch,
  scope: parsedContext.scope,
  stagingFiles: freeze(
    isArray(parsedContext.staging_files)
      ? mapArray.call(parsedContext.staging_files, (v) => String(v))
      : [],
  ),
  vars: freeze(frozenVars),
});

const actions = [];

function own(obj, key) {
  return obj !== null && typeof obj === "object" && hasOwn(obj, key) ? obj[key] : undefined;
}

function assertString(value, field) {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${field} must be a non-empty string`);
  }
  return value;
}

function stringList(val) {
  if (!isArray(val)) return [];
  return mapArray.call(val, (v) => String(v));
}

function cloneNullValue(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (isArray(value)) {
    const out = [];
    for (let i = 0; i < value.length; i++) {
      pushArray.call(out, cloneNullValue(value[i]));
    }
    return freeze(out);
  }
  const cloned = createNull();
  const keys = objectKeys(value);
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    const prop = value[key];
    if (prop !== undefined) {
      cloned[key] = cloneNullValue(prop);
    }
  }
  return freeze(cloned);
}

function record(obj) {
  pushArray.call(actions, cloneNullValue(obj));
}

export function mkdir(root, path) {
  record({
    action: "create_dir",
    root: assertString(root, "root"),
    path: assertString(path, "path"),
  });
}

export function copyFile(src, root, dest, opts) {
  record({
    action: "copy_file",
    src: assertString(src, "src"),
    root: assertString(root, "root"),
    dest: assertString(dest, "dest"),
    executable: Boolean(own(opts, "executable")),
    overwrite: Boolean(own(opts, "overwrite")),
  });
}

export function copyDir(src, root, dest, opts) {
  record({
    action: "copy_dir",
    src: assertString(src, "src"),
    root: assertString(root, "root"),
    dest: assertString(dest, "dest"),
    overwrite: Boolean(own(opts, "overwrite")),
    allow_relative_symlinks: Boolean(own(opts, "allowRelativeSymlinks")),
  });
}

export function writeFile(root, dest, content, opts) {
  if (typeof content !== "string") {
    throw new TypeError("content must be a string");
  }
  record({
    action: "write_file",
    root: assertString(root, "root"),
    dest: assertString(dest, "dest"),
    content,
    executable: Boolean(own(opts, "executable")),
    overwrite: Boolean(own(opts, "overwrite")),
  });
}

export function writeConfig(dest, content, opts) {
  writeFile("config", dest, content, opts);
}

// Accepts `<rel>`, `tmp:<rel>`, or `app:<rel>` (trampoline shim into SafeRoot::App).
export function installBin(src, name) {
  const entry = {
    action: "install_bin",
    src: assertString(src, "src"),
  };
  if (name !== undefined && name !== null) {
    entry.name = assertString(name, "name");
  }
  record(entry);
}

export function installFont(src, name) {
  const entry = {
    action: "install_font",
    src: assertString(src, "src"),
  };
  if (name !== undefined && name !== null) {
    entry.name = assertString(name, "name");
  }
  record(entry);
}

export function installIcon(src, name, size) {
  const entry = {
    action: "install_icon",
    src: assertString(src, "src"),
    name: assertString(name, "name"),
  };
  if (size !== undefined && size !== null) {
    entry.size = assertString(size, "size");
  }
  record(entry);
}

export function installDesktopIcon(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("installDesktopIcon requires an options object");
  }
  const entry = {
    action: "install_desktop_icon",
    name: assertString(own(opts, "name"), "name"),
    exec: assertString(own(opts, "exec"), "exec"),
    categories: stringList(own(opts, "categories")),
    terminal: Boolean(own(opts, "terminal")),
  };
  const icon = own(opts, "icon");
  if (icon !== undefined && icon !== null) entry.icon = assertString(icon, "icon");
  const comment = own(opts, "comment");
  if (comment !== undefined && comment !== null) entry.comment = assertString(comment, "comment");
  record(entry);
}

export function installMenuEntry(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("installMenuEntry requires an options object");
  }
  const entry = {
    action: "install_menu_entry",
    name: assertString(own(opts, "name"), "name"),
    exec: assertString(own(opts, "exec"), "exec"),
    categories: stringList(own(opts, "categories")),
    terminal: Boolean(own(opts, "terminal")),
    mime_types: stringList(own(opts, "mimeTypes")),
  };
  const icon = own(opts, "icon");
  if (icon !== undefined && icon !== null) entry.icon = assertString(icon, "icon");
  const comment = own(opts, "comment");
  if (comment !== undefined && comment !== null) entry.comment = assertString(comment, "comment");
  record(entry);
}

export function registerFileExtension(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("registerFileExtension requires an options object");
  }
  const entry = {
    action: "register_file_extension",
    extension: assertString(own(opts, "extension"), "extension"),
    mime_type: assertString(own(opts, "mimeType"), "mimeType"),
    app_name: assertString(own(opts, "appName"), "appName"),
    exec: assertString(own(opts, "exec"), "exec"),
  };
  const icon = own(opts, "icon");
  if (icon !== undefined && icon !== null) entry.icon = assertString(icon, "icon");
  const description = own(opts, "description");
  if (description !== undefined && description !== null) {
    entry.description = assertString(description, "description");
  }
  record(entry);
}

export function extractArchive(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("extractArchive requires an options object");
  }
  const strip = own(opts, "stripComponents");
  const entry = {
    action: "extract_archive",
    src: assertString(own(opts, "src"), "src"),
    format: assertString(own(opts, "format"), "format"),
    root: assertString(own(opts, "root"), "root"),
    dest: assertString(own(opts, "dest"), "dest"),
    strip_components: typeof strip === "number" ? strip : 0,
    members: stringList(own(opts, "members")),
    overwrite: Boolean(own(opts, "overwrite")),
    allow_relative_symlinks: Boolean(own(opts, "allowRelativeSymlinks")),
  };
  const sha = own(opts, "sha256");
  if (sha !== undefined && sha !== null) entry.sha256 = assertString(sha, "sha256");
  record(entry);
}

export function setPermissions(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("setPermissions requires an options object");
  }
  const entry = {
    action: "set_permissions",
    root: assertString(own(opts, "root"), "root"),
    path: assertString(own(opts, "path"), "path"),
    recursive: Boolean(own(opts, "recursive")),
  };
  const preset = own(opts, "preset");
  if (preset !== undefined && preset !== null) entry.preset = assertString(preset, "preset");
  const unixMode = own(opts, "unixMode");
  if (typeof unixMode === "number") entry.unix_mode = unixMode;
  const winAcl = own(opts, "windowsAcl");
  if (winAcl && typeof winAcl === "object") {
    const rawGrants = own(winAcl, "grants");
    const grants = isArray(rawGrants)
      ? mapArray.call(rawGrants, (g) => ({
          principal: assertString(own(g, "principal"), "principal"),
          access: assertString(own(g, "access"), "access"),
        }))
      : [];
    entry.windows_acl = {
      protected: Boolean(own(winAcl, "protected")),
      grants,
    };
  }
  record(entry);
}

function buildTrigger(opts, fnName) {
  const trigger = own(opts, "trigger");
  if (!trigger || typeof trigger !== "object") {
    throw new TypeError(`${fnName} requires trigger`);
  }
  const kind = assertString(own(trigger, "kind"), "trigger.kind");
  if (kind === "always") {
    return { kind: "always", keep_alive: Boolean(own(trigger, "keepAlive")) };
  }
  if (kind === "on_boot") {
    return { kind: "on_boot" };
  }
  if (kind === "on_logon") {
    return { kind: "on_logon" };
  }
  if (kind === "interval") {
    return { kind: "interval", seconds: Number(own(trigger, "seconds")) };
  }
  if (kind === "daily") {
    return {
      kind: "daily",
      hour: Number(own(trigger, "hour")),
      minute: Number(own(trigger, "minute")),
    };
  }
  if (kind === "weekly") {
    return {
      kind: "weekly",
      weekday: Number(own(trigger, "weekday")),
      hour: Number(own(trigger, "hour")),
      minute: Number(own(trigger, "minute")),
    };
  }
  throw new TypeError(`unsupported service trigger kind: ${kind}`);
}

function buildServiceSpec(opts, actionName, fnName) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError(`${fnName} requires an options object`);
  }
  const rawEnv = own(opts, "env");
  const env = createNull();
  if (rawEnv && typeof rawEnv === "object") {
    for (const k of Object.keys(rawEnv)) {
      env[k] = String(rawEnv[k]);
    }
  }
  const entry = {
    action: actionName,
    name: assertString(own(opts, "name"), "name"),
    description: assertString(own(opts, "description"), "description"),
    exec: assertString(own(opts, "exec"), "exec"),
    args: stringList(own(opts, "args")),
    env,
    trigger: buildTrigger(opts, fnName),
    enable: own(opts, "enable") === undefined ? true : Boolean(own(opts, "enable")),
    start_now: Boolean(own(opts, "startNow")),
  };
  const wd = own(opts, "workingDir");
  if (wd !== undefined && wd !== null) entry.working_dir = assertString(wd, "workingDir");
  return entry;
}

export function installService(opts) {
  record(buildServiceSpec(opts, "install_service", "installService"));
}

export function installScheduledTask(opts) {
  record(buildServiceSpec(opts, "install_scheduled_task", "installScheduledTask"));
}

export function killProcess(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("killProcess requires an options object");
  }
  const timeout = own(opts, "gracefulTimeoutMs");
  record({
    action: "kill_process",
    name: assertString(own(opts, "name"), "name"),
    graceful_timeout_ms: typeof timeout === "number" ? timeout : 5000,
    force: Boolean(own(opts, "force")),
  });
}

export function setRegistryValue(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("setRegistryValue requires an options object");
  }
  const val = own(opts, "value");
  if (!val || typeof val !== "object") {
    throw new TypeError("setRegistryValue requires value");
  }
  const valType = assertString(own(val, "type"), "value.type");
  const rawData = own(val, "data");
  let cleanVal;
  if (valType === "string" || valType === "expand_string") {
    cleanVal = { type: valType, data: String(rawData ?? "") };
  } else if (valType === "dword" || valType === "qword") {
    cleanVal = { type: valType, data: Number(rawData) };
  } else if (valType === "multi_string") {
    cleanVal = { type: valType, data: stringList(rawData) };
  } else if (valType === "binary") {
    cleanVal = {
      type: valType,
      data: isArray(rawData) ? mapArray.call(rawData, (n) => Number(n)) : [],
    };
  } else {
    throw new TypeError(`unsupported registry value type: ${valType}`);
  }

  const name = own(opts, "name");
  record({
    action: "set_registry_value",
    hive: assertString(own(opts, "hive"), "hive"),
    subkey: assertString(own(opts, "subkey"), "subkey"),
    name: typeof name === "string" ? name : "",
    value: cleanVal,
    overwrite: Boolean(own(opts, "overwrite")),
  });
}

export function setEnv(opts) {
  if (!opts || typeof opts !== "object" || isArray(opts)) {
    throw new TypeError("setEnv requires an options object");
  }
  const key = assertString(own(opts, "key"), "key");
  const val = own(opts, "value");
  const root = own(opts, "root");
  const rel = own(opts, "path");
  const op = own(opts, "op");
  const entry = {
    action: "set_env",
    key,
  };
  if (val !== undefined && val !== null) {
    if (typeof val !== "string") {
      throw new TypeError("value must be a string");
    }
    entry.value = val;
  }
  if (root !== undefined && root !== null) {
    entry.root = assertString(root, "root");
  }
  if (rel !== undefined && rel !== null) {
    entry.rel_path = assertString(rel, "path");
  }
  if (
    (val === undefined || val === null) &&
    (root === undefined || root === null) &&
    rel !== undefined &&
    rel !== null
  ) {
    entry.root = "system";
  }
  if (op !== undefined && op !== null) {
    entry.op = assertString(op, "op");
  }
  record(entry);
}

export function addToPath(opts) {
  if (opts === undefined) {
    record({
      action: "add_to_path",
      root: "bin",
    });
    return;
  }
  if (!opts || typeof opts !== "object" || isArray(opts)) {
    throw new TypeError("addToPath requires an options object");
  }
  const root = own(opts, "root");
  const rel = own(opts, "path");
  const entry = {
    action: "add_to_path",
    root: root !== undefined && root !== null ? assertString(root, "root") : "bin",
  };
  if (rel !== undefined && rel !== null) {
    entry.rel_path = assertString(rel, "path");
  }
  record(entry);
}

export function getActions() {
  return mapArray.call(actions, (entry) => entry);
}

function serializeValue(value) {
  if (value === null || typeof value !== "object") {
    return jsonStringify(value);
  }
  if (isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      pushArray.call(parts, item === undefined ? "null" : serializeValue(item));
    }
    return `[${joinArray.call(parts, ",")}]`;
  }
  const keys = objectKeys(value);
  const parts = [];
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    const prop = value[key];
    if (prop !== undefined) {
      pushArray.call(parts, `${jsonStringify(key)}:${serializeValue(prop)}`);
    }
  }
  return `{${joinArray.call(parts, ",")}}`;
}

export function __serializeActions() {
  // Serialize cloned null-prototype entries manually so `Object.prototype.toJSON`
  // and `Array.prototype.toJSON` cannot intercept `JSON.stringify`.
  return serializeValue(actions);
}

export const sdk = freeze({
  context,
  mkdir,
  copyFile,
  copyDir,
  writeFile,
  writeConfig,
  installBin,
  installFont,
  installIcon,
  installDesktopIcon,
  installMenuEntry,
  registerFileExtension,
  extractArchive,
  setPermissions,
  installService,
  installScheduledTask,
  killProcess,
  setRegistryValue,
  setEnv,
  addToPath,
  getActions,
});

export default sdk;
