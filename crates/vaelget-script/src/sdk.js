import { readTextFile } from "vael:fs";

const rawContext = readTextFile("/vaelget/context.json");
const parsedContext = JSON.parse(rawContext);

export const context = Object.freeze({
  packageId: parsedContext.package_id,
  version: parsedContext.version,
  name: parsedContext.name,
  os: parsedContext.os,
  arch: parsedContext.arch,
  scope: parsedContext.scope,
  stagingFiles: Object.freeze([...(parsedContext.staging_files ?? [])]),
  vars: Object.freeze({ ...(parsedContext.vars ?? {}) }),
});

const actions = [];

function assertString(value, field) {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${field} must be a non-empty string`);
  }
  return value;
}

export function mkdir(root, path) {
  actions.push({
    action: "create_dir",
    root: assertString(root, "root"),
    path: assertString(path, "path"),
  });
}

export function copyFile(src, root, dest, opts = {}) {
  actions.push({
    action: "copy_file",
    src: assertString(src, "src"),
    root: assertString(root, "root"),
    dest: assertString(dest, "dest"),
    executable: Boolean(opts.executable),
    overwrite: Boolean(opts.overwrite),
  });
}

export function copyDir(src, root, dest, opts = {}) {
  actions.push({
    action: "copy_dir",
    src: assertString(src, "src"),
    root: assertString(root, "root"),
    dest: assertString(dest, "dest"),
    overwrite: Boolean(opts.overwrite),
  });
}

export function writeFile(root, dest, content, opts = {}) {
  if (typeof content !== "string") {
    throw new TypeError("content must be a string");
  }
  actions.push({
    action: "write_file",
    root: assertString(root, "root"),
    dest: assertString(dest, "dest"),
    content,
    executable: Boolean(opts.executable),
    overwrite: Boolean(opts.overwrite),
  });
}

export function writeConfig(dest, content, opts = {}) {
  writeFile("config", dest, content, opts);
}

export function installBin(src, name) {
  actions.push({
    action: "install_bin",
    src: assertString(src, "src"),
    ...(name !== undefined && name !== null ? { name: assertString(name, "name") } : {}),
  });
}

export function installFont(src, name) {
  actions.push({
    action: "install_font",
    src: assertString(src, "src"),
    ...(name !== undefined && name !== null ? { name: assertString(name, "name") } : {}),
  });
}

export function installIcon(src, name, size) {
  actions.push({
    action: "install_icon",
    src: assertString(src, "src"),
    name: assertString(name, "name"),
    ...(size !== undefined && size !== null ? { size: assertString(size, "size") } : {}),
  });
}

export function installDesktopIcon(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("installDesktopIcon requires an options object");
  }
  actions.push({
    action: "install_desktop_icon",
    name: assertString(opts.name, "name"),
    exec: assertString(opts.exec, "exec"),
    ...(opts.icon ? { icon: assertString(opts.icon, "icon") } : {}),
    ...(opts.comment ? { comment: assertString(opts.comment, "comment") } : {}),
    categories: Array.isArray(opts.categories) ? opts.categories.map(String) : [],
    terminal: Boolean(opts.terminal),
  });
}

export function installMenuEntry(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("installMenuEntry requires an options object");
  }
  actions.push({
    action: "install_menu_entry",
    name: assertString(opts.name, "name"),
    exec: assertString(opts.exec, "exec"),
    ...(opts.icon ? { icon: assertString(opts.icon, "icon") } : {}),
    ...(opts.comment ? { comment: assertString(opts.comment, "comment") } : {}),
    categories: Array.isArray(opts.categories) ? opts.categories.map(String) : [],
    terminal: Boolean(opts.terminal),
    mime_types: Array.isArray(opts.mimeTypes) ? opts.mimeTypes.map(String) : [],
  });
}

export function registerFileExtension(opts) {
  if (!opts || typeof opts !== "object") {
    throw new TypeError("registerFileExtension requires an options object");
  }
  actions.push({
    action: "register_file_extension",
    extension: assertString(opts.extension, "extension"),
    mime_type: assertString(opts.mimeType, "mimeType"),
    app_name: assertString(opts.appName, "appName"),
    exec: assertString(opts.exec, "exec"),
    ...(opts.icon ? { icon: assertString(opts.icon, "icon") } : {}),
    ...(opts.description ? { description: assertString(opts.description, "description") } : {}),
  });
}

export function getActions() {
  return actions.map((entry) => ({ ...entry }));
}

export const sdk = Object.freeze({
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
  getActions,
});

export default sdk;
