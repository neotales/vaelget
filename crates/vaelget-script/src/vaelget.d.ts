// Type definitions for Vaelget `vpkg.ts` / `vpkg.vts` (`defineConfig`)
// and optional `scripts/install.ts` (`install(vg)`).

export {};

export type TargetOs = "linux" | "macos" | "windows" | "any";
export type TargetArch = "x86_64" | "aarch64" | "x86" | "arm" | "riscv64" | "any";
export type PackageKind = "package" | "meta" | "external";
/** Builder passed to lifecycle scripts. Actions remain subject to manifest demands. */
export interface VaelgetContext {
  readonly context: {
    readonly packageId: string;
    readonly version: string;
    readonly name: string;
    readonly os: string;
    readonly arch: string;
    readonly scope: string;
    readonly stagingFiles: readonly string[];
    readonly vars: Readonly<Record<string, string>>;
  };
  mkdir(root: SafeRoot, path: string): void;
  /** Publish an executable into `SafeRoot::Bin` from staging, `tmp:<rel>`, or `app:<rel>` (e.g. `"app:bin/java"`). */
  installBin(src: string, name?: string): void;
  writeConfig(dest: string, content: string, opts?: { overwrite?: boolean }): void;
}
/** Optional uninstall lifecycle entry point in package scripts. */
export function uninstall(vg: VaelgetContext): void | Promise<void>;
export type SafeRoot =
  | "bin"
  | "app"
  | "data"
  | "config"
  | "cache"
  | "fonts"
  | "icons"
  | "desktop"
  | "menu"
  | "mime"
  | "completions"
  | "man"
  | "env"
  | "tmp";
export type PackagePrivateRoot = "app" | "data" | "config" | "cache";
export type PathRoot = "bin" | "app" | "data";
export type ArchiveFormat = "raw" | "tar" | "tar.gz" | "tgz" | "tar.zst" | "tzst" | "tar.xz" | "zip";
export type CompletionShell = "bash" | "zsh" | "fish" | "powershell" | "nushell";
export type PermissionPreset = "private" | "read_only" | "private_read_only" | "standard";
export type WindowsAclPrincipal = "current_user" | "administrators" | "system" | "users";
export type WindowsAclAccess = "read" | "read_execute" | "modify" | "full_control";
export type RegistryHive = "hkcu" | "hklm";

export interface PackageMetadataConfig {
  id: string;
  name?: string;
  version: string;
  kind?: PackageKind;
  description?: string;
  homepage?: string;
  license?: string;
  authors?: string[];
  aliases?: string[];
  tags?: string[];
}

export interface FolderDemandConfig {
  root: PackagePrivateRoot;
  path: string;
  allow_chmod?: boolean;
  allowChmod?: boolean;
  allow_acl?: boolean;
  allowAcl?: boolean;
  allow_extract?: boolean;
  allowExtract?: boolean;
}

export interface ManifestDemandsConfig {
  tmp?: boolean;
  folders?: FolderDemandConfig[];
  services?: boolean;
  scheduled_tasks?: boolean;
  scheduledTasks?: boolean;
  kill_processes?: string[];
  killProcesses?: string[];
  win_registry?: string[];
  winRegistry?: string[];
  env?: boolean;
  file_extensions?: boolean;
  fileExtensions?: boolean;
  desktop_shortcuts?: boolean;
  desktopShortcuts?: boolean;
  menu_entries?: boolean;
  menuEntries?: boolean;
  script?: boolean;
  script_modules?: string[];
  scriptModules?: string[];
  network?: boolean;
  machine?: boolean;
}

export interface DependencySpecConfig {
  id: string;
  version_req?: string;
  versionReq?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
  optional?: boolean;
}

export interface OspmTargetConfig {
  provider: string;
  package: string;
  version?: string;
}

export interface MetaTargetConfig {
  os: TargetOs;
  arch: TargetArch;
  abi?: string;
  package?: string;
  version?: string;
  url?: string;
  sha256?: string;
  ospm?: OspmTargetConfig;
}

export interface GithubReleaseRefConfig {
  repo: string;
  tag: string;
  asset: string;
}

export interface ExternalSourceConfig {
  os: TargetOs;
  arch: TargetArch;
  abi?: string;
  url?: string;
  github?: GithubReleaseRefConfig;
  sha256: string;
  blake3?: string;
  format?: ArchiveFormat;
  strip_components?: number;
  stripComponents?: number;
  members?: string[];
  verify_bin?: string;
  verifyBin?: string;
  allow_relative_symlinks?: boolean;
  /** Allow contained relative file symlinks on Unix targets (default: `false`). Rejects escaping, absolute, chained, directory, and dangling targets. */
  allowRelativeSymlinks?: boolean;
}

export interface BinSpecConfig {
  /** Source executable path in staging, `tmp:<rel>`, or `app:<rel>` trampoline shim (e.g. `"app:bin/java"`). */
  src: string;
  name?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export type BinEntryConfig = string | BinSpecConfig;

export interface DirSpecConfig {
  root: SafeRoot;
  path: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface FileCopySpecConfig {
  src: string;
  root: SafeRoot;
  dest: string;
  executable?: boolean;
  overwrite?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface DirCopySpecConfig {
  /** Source directory in staging, `tmp:<rel>`, or `"."` / `"tmp:."` for the root itself. */
  src: string;
  root: SafeRoot;
  dest: string;
  overwrite?: boolean;
  allow_relative_symlinks?: boolean;
  /** Allow contained relative file symlinks on Unix targets (default: `false`). Rejects escaping, absolute, chained, directory, and dangling targets. */
  allowRelativeSymlinks?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface FontSpecConfig {
  src: string;
  name?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface IconSpecConfig {
  src: string;
  name: string;
  size?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface DesktopEntrySpecConfig {
  name: string;
  exec: string;
  icon?: string;
  comment?: string;
  categories?: string[];
  terminal?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface MenuEntrySpecConfig {
  name: string;
  exec: string;
  icon?: string;
  comment?: string;
  categories?: string[];
  terminal?: boolean;
  mime_types?: string[];
  mimeTypes?: string[];
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface FileExtensionSpecConfig {
  extension: string;
  mime_type?: string;
  mimeType?: string;
  app_name?: string;
  appName?: string;
  exec: string;
  icon?: string;
  description?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface CompletionSpecConfig {
  src: string;
  shell: CompletionShell;
  name?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface ManPageSpecConfig {
  src: string;
  section: number;
  name?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

/** Operation applied when setting or updating a managed environment variable. */
export type EnvVarOp = "set" | "default" | "prepend_path" | "append_path";

/** Base filesystem or host-environment anchor for path-based `[[install.env]]` entries. */
export type EnvPathRoot =
  | "app"
  | "bin"
  | "data"
  | "config"
  | "cache"
  | "system"
  | "/"
  | `\${${string}}`;

/** Declarative `[[install.env]]` entry specifying either `value` or `root`/`path`. */
export interface EnvVarSpecConfig {
  key: string;
  /** Literal or token-expanded value; mutually exclusive with `root` and `path`. */
  value?: string;
  /** Base path anchor (defaults to `"system"` when `path` is provided without `root`). */
  root?: EnvPathRoot;
  /** Relative path joined onto `root` (or `"system"` if `root` is omitted); mutually exclusive with `value`. */
  path?: string;
  /** How to apply the value to the target environment (defaults to `"set"`). */
  op?: EnvVarOp;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface PathEntrySpecConfig {
  root?: PathRoot;
  path?: string;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface ConfigFileSpecConfig {
  path: string;
  content: string;
  template?: boolean;
  overwrite?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface ExtractArchiveSpecConfig {
  src: string;
  format: Exclude<ArchiveFormat, "raw">;
  root: SafeRoot;
  dest: string;
  strip_components?: number;
  stripComponents?: number;
  members?: string[];
  sha256?: string;
  overwrite?: boolean;
  allow_relative_symlinks?: boolean;
  /** Allow contained relative file symlinks on Unix targets (default: `false`). Rejects escaping, absolute, chained, directory, and dangling targets. */
  allowRelativeSymlinks?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface WindowsAclGrantConfig {
  principal: WindowsAclPrincipal;
  access: WindowsAclAccess;
}

export interface WindowsAclSpecConfig {
  protected?: boolean;
  grants: WindowsAclGrantConfig[];
}

export interface PermissionSpecConfig {
  root: PackagePrivateRoot;
  path: string;
  preset?: PermissionPreset;
  unix_mode?: number;
  unixMode?: number;
  windows_acl?: WindowsAclSpecConfig;
  windowsAcl?: WindowsAclSpecConfig;
  recursive?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export type ServiceTriggerConfig =
  | { kind: "always"; keep_alive?: boolean; keepAlive?: boolean }
  | { kind: "on_boot" }
  | { kind: "on_logon" }
  | { kind: "interval"; seconds: number }
  | { kind: "daily"; hour: number; minute: number }
  | { kind: "weekly"; weekday: number; hour: number; minute: number };

export interface ServiceSpecConfig {
  name: string;
  description: string;
  exec: string;
  args?: string[];
  working_dir?: PackagePrivateRoot;
  workingDir?: PackagePrivateRoot;
  env?: Record<string, string>;
  trigger: ServiceTriggerConfig;
  enable?: boolean;
  start_now?: boolean;
  startNow?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface KillProcessSpecConfig {
  name: string;
  graceful_timeout_ms?: number;
  gracefulTimeoutMs?: number;
  force?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export type RegistryValueDataConfig =
  | { type: "string"; data: string }
  | { type: "expand_string"; data: string }
  | { type: "dword"; data: number }
  | { type: "qword"; data: number }
  | { type: "multi_string"; data: string[] }
  | { type: "binary"; data: number[] };

export interface WinRegistrySpecConfig {
  hive: RegistryHive;
  subkey: string;
  name: string;
  value: RegistryValueDataConfig;
  overwrite?: boolean;
  os?: TargetOs[];
  arch?: TargetArch[];
}

export interface InstallSpecConfig {
  reboot_required?: boolean;
  rebootRequired?: boolean;
  reboot_reason?: string;
  rebootReason?: string;
  script?: string;
  uninstall_script?: string;
  uninstallScript?: string;
  bin?: BinEntryConfig;
  dirs?: DirSpecConfig[];
  files?: FileCopySpecConfig[];
  copy_dirs?: DirCopySpecConfig[];
  copyDirs?: DirCopySpecConfig[];
  bins?: BinEntryConfig[];
  fonts?: FontSpecConfig[];
  icons?: IconSpecConfig[];
  desktop_icons?: DesktopEntrySpecConfig[];
  desktopIcons?: DesktopEntrySpecConfig[];
  menu_entries?: MenuEntrySpecConfig[];
  menuEntries?: MenuEntrySpecConfig[];
  file_extensions?: FileExtensionSpecConfig[];
  fileExtensions?: FileExtensionSpecConfig[];
  completions?: CompletionSpecConfig[];
  man_pages?: ManPageSpecConfig[];
  manPages?: ManPageSpecConfig[];
  env?: EnvVarSpecConfig[];
  add_to_path?: PathEntrySpecConfig[];
  addToPath?: PathEntrySpecConfig[];
  configs?: ConfigFileSpecConfig[];
  extract_archives?: ExtractArchiveSpecConfig[];
  extractArchives?: ExtractArchiveSpecConfig[];
  permissions?: PermissionSpecConfig[];
  services?: ServiceSpecConfig[];
  scheduled_tasks?: ServiceSpecConfig[];
  scheduledTasks?: ServiceSpecConfig[];
  kill_processes?: KillProcessSpecConfig[];
  killProcesses?: KillProcessSpecConfig[];
  win_registry?: WinRegistrySpecConfig[];
  winRegistry?: WinRegistrySpecConfig[];
}

export interface VaelManifestConfig {
  schema_version?: 1;
  schemaVersion?: 1;
  package: PackageMetadataConfig;
  demands?: ManifestDemandsConfig;
  dependencies?: DependencySpecConfig[];
  targets?: MetaTargetConfig[];
  sources?: ExternalSourceConfig[];
  install?: InstallSpecConfig;
}

/**
 * Project section of a `vaelenv.ts` file evaluated via `"vael:env"`.
 * Extra tool-specific fields are allowed by the index signature.
 */
export interface VaelEnvProjectConfig extends Record<string, unknown | undefined> {
  id?: string;
  name?: string;
  version?: string;
  description?: string;
}

/**
 * Shared multi-tool config object for `vaelenv.ts` files evaluated via
 * `"vael:env"` (pure pass-through helpers; host sections such as `env`,
 * `tasks`, and `vault` stay inert for `vget`, which extracts only
 * `packages`). The index signature allows sibling tools' sections.
 */
export interface VaelEnvConfig extends Record<string, unknown | undefined> {
  project?: VaelEnvProjectConfig;
  packages?: DesiredPackagesConfig;
  env?: Record<string, unknown | undefined>;
  tasks?: Record<string, unknown | undefined>;
  jobs?: Record<string, unknown | undefined>;
  hooks?: Record<string, unknown | undefined>;
  context?: Record<string, unknown | undefined>;
  vault?: Record<string, unknown | undefined>;
}

export interface ConfigEvalContext {
  vars: Record<string, string>;
  dirFiles: string[];
}

export type InstallScope = "project" | "user" | "machine" | "global" | "system" | "host";
export type EnsureState = "present" | "absent" | "latest";
export type RebootPolicy = "defer" | "prompt" | "auto" | "never";
export type RebootBehavior = "none" | "if_required" | "required";
export type DesiredPackageSource =
  | { type: "vpkg"; package?: string; path?: string; registry?: string }
  | { type: "ospm"; provider: string; package: string };
export interface DesiredPackageSpec {
  /** Step/package identifier. Optional in map form (the key is the id) or when inferable. */
  id?: string;
  source?: DesiredPackageSource;
  /** Flat OSPM provider shorthand (alternative to `source`). */
  provider?: string;
  /** Flat package name shorthand (alternative to `source`). */
  package?: string;
  /** Flat local package/manifest path shorthand (alternative to `source`). */
  path?: string;
  /** Flat registry name shorthand (alternative to `source`). */
  registry?: string;
  scope?: InstallScope;
  /** Alias for `scope`. */
  target?: InstallScope;
  version?: string;
  ensure?: EnsureState;
  /** Single OS selector or list of selectors. */
  os?: TargetOs | TargetOs[];
  /** Single architecture selector or list of selectors. */
  arch?: TargetArch | TargetArch[];
  dependsOn?: string[];
  depends_on?: string[];
  reboot?: RebootBehavior;
  rebootReason?: string;
  reboot_reason?: string;
  acceptDemands?: string[];
  accept_demands?: string[];
  sideBySide?: boolean;
  side_by_side?: boolean;
}
/** Concise packages form: list of shorthand strings/objects, or a map keyed by id/provider shorthand. */
export type DesiredPackagesConfig =
  | Array<string | DesiredPackageSpec>
  | Record<string, string | DesiredPackageSpec>;
/** Concise registries form: list of entries, or a map of name to location. */
export type MachineRegistriesConfig =
  | Array<{ name: string; location: string }>
  | Record<string, string>;
export interface MachineProfileConfig {
  schemaVersion?: 1;
  schema_version?: 1;
  /** Machine identity. Optional in concise host configs (derived from filename/fallback). */
  machine?: { id: string; name?: string; version?: string; description?: string };
  defaults?: {
    scope?: InstallScope;
    rebootPolicy?: RebootPolicy;
    reboot_policy?: RebootPolicy;
    allowMajorUpgrades?: boolean;
    allow_major_upgrades?: boolean;
  };
  registries?: MachineRegistriesConfig;
  packages?: DesiredPackagesConfig;
  /** Alias for `packages`. */
  tools?: DesiredPackagesConfig;
  /** Embedded Vaelget section inside a host document. */
  vaelget?: MachineProfileConfig;
}
/** Result of `definePackages`: a machine profile carrying only `packages`. */
export interface DefinePackagesResult {
  __vaelgetKind: "machine_profile";
  packages: DesiredPackagesConfig;
}
/** Identity/factory helper for a concise desired-packages list or map. */
export function definePackages(
  packages: DesiredPackagesConfig | ((ctx: ConfigEvalContext) => DesiredPackagesConfig | Promise<DesiredPackagesConfig>),
): DefinePackagesResult | ((ctx: ConfigEvalContext) => Promise<DefinePackagesResult>);
export type MachineConfigFactory<T extends MachineProfileConfig = MachineProfileConfig> =
  (ctx: ConfigEvalContext) => T | Promise<T>;

export type ConfigFactory<T extends VaelManifestConfig = VaelManifestConfig> = (
  ctx: ConfigEvalContext,
) => T | Promise<T>;

export interface BundleFileMapping {
  src: string;
  dest?: string;
  executable?: boolean;
}

export interface BundlePackageConfig {
  manifest: VaelManifestConfig;
  binDir?: string;
  bin_dir?: string;
  filesDir?: string;
  files_dir?: string;
  scriptsDir?: string;
  scripts_dir?: string;
  bins?: BundleFileMapping[];
  files?: BundleFileMapping[];
  scripts?: BundleFileMapping[];
}

export interface VaelBundleConfig {
  packages: BundlePackageConfig[];
  meta?: VaelManifestConfig;
  latest?: string;
}

export interface SourceMatrixTargetInfo {
  readonly target: string;
  readonly os: TargetOs | string;
  readonly arch: TargetArch | string;
  readonly abi?: string;
}

export interface SourceMatrixEntry {
  target?: string;
  os?: TargetOs | string;
  arch?: TargetArch | string;
  abi?: string;
  url?: string;
  asset?: string;
  sha256?: string;
  sha512?: string;
  blake3?: string;
  format?: ArchiveFormat;
  strip_components?: number;
  stripComponents?: number;
  verify_bin?: string;
  verifyBin?: string;
  allow_relative_symlinks?: boolean;
  allowRelativeSymlinks?: boolean;
  extract?: boolean;
  members?: string[];
  github?: GithubReleaseRefConfig;
  [key: string]: unknown;
}

export interface SourceMatrixGithubOptions {
  repo: string;
  tag: string;
  asset?: string;
}

export interface SourceMatrixOptions {
  github?:
    | { repo: string; tag: string }
    | ((
        target: SourceMatrixTargetInfo,
        entry: SourceMatrixEntry,
      ) => SourceMatrixGithubOptions | undefined);
  url?:
    | string
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => string | undefined);
  format?:
    | ArchiveFormat
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => ArchiveFormat | string | undefined);
  stripComponents?:
    | number
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => number | undefined);
  strip_components?:
    | number
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => number | undefined);
  verifyBin?:
    | string
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => string | undefined);
  verify_bin?:
    | string
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => string | undefined);
  extract?:
    | boolean
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => boolean | undefined);
  allowRelativeSymlinks?:
    | boolean
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => boolean | undefined);
  allow_relative_symlinks?:
    | boolean
    | ((target: SourceMatrixTargetInfo, entry: SourceMatrixEntry) => boolean | undefined);
  omitAbi?: string[];
  defaultArchiveFormat?: boolean;
  map?: (
    source: ExternalSourceConfig,
    target: SourceMatrixTargetInfo,
    entry: SourceMatrixEntry,
  ) => ExternalSourceConfig;
}

export type SourceMatrixOptionsFactory = (
  target: SourceMatrixTargetInfo,
  entry: SourceMatrixEntry,
) => Partial<ExternalSourceConfig> | SourceMatrixOptions | undefined;

export function sourceMatrix(
  entries: Record<string, SourceMatrixEntry> | SourceMatrixEntry[],
  options?: SourceMatrixOptions | SourceMatrixOptionsFactory,
): ExternalSourceConfig[];

export type ExternalReleaseData = Record<string, unknown>;

export interface ExternalReleasesConfig {
  schemaVersion?: 1;
  schema_version?: 1;
  package: Omit<PackageMetadataConfig, "version" | "kind">;
  latest?: string;
  demands?:
    | ManifestDemandsConfig
    | ((rel: ExternalReleaseData, version: string) => ManifestDemandsConfig);
  releases:
    | Record<string, ExternalReleaseData>
    | Array<ExternalReleaseData & { version: string }>;
  sources: (rel: ExternalReleaseData, version: string) => ExternalSourceConfig[];
  install?:
    | InstallSpecConfig
    | ((rel: ExternalReleaseData, version: string) => InstallSpecConfig);
  dependencies?:
    | DependencySpecConfig[]
    | ((rel: ExternalReleaseData, version: string) => DependencySpecConfig[]);
}

export type ExternalReleasesFactory<T extends ExternalReleasesConfig = ExternalReleasesConfig> = (
  ctx: ConfigEvalContext,
) => T | Promise<T>;

export function defineExternalReleases<T extends ExternalReleasesConfig>(
  spec: T | ExternalReleasesFactory<T>,
): VaelBundleConfig | ExternalReleasesFactory<T>;

export type BundleFactory<T extends VaelBundleConfig = VaelBundleConfig> = (
  ctx: ConfigEvalContext,
) => T | Promise<T>;

export interface TargetMatrixEntry {
  os: TargetOs;
  arch: TargetArch;
  abi?: string;
  id?: string;
  name?: string;
  versionReq?: string;
  version_req?: string;
  binDir?: string;
  bin_dir?: string;
  filesDir?: string;
  files_dir?: string;
  scriptsDir?: string;
  scripts_dir?: string;
  bins?: BundleFileMapping[];
  files?: BundleFileMapping[];
  scripts?: BundleFileMapping[];
  install?: InstallSpecConfig;
  demands?: ManifestDemandsConfig;
  dependencies?: DependencySpecConfig[];
}

export interface TargetMatrixConfig {
  schemaVersion?: 1;
  schema_version?: 1;
  package: Omit<PackageMetadataConfig, "kind">;
  demands?: ManifestDemandsConfig;
  dependencies?: DependencySpecConfig[];
  filesDir?: string;
  files_dir?: string;
  scriptsDir?: string;
  scripts_dir?: string;
  install?: InstallSpecConfig | ((target: TargetMatrixEntry) => InstallSpecConfig);
  versionReq?: string;
  version_req?: string;
  targets: TargetMatrixEntry[];
  extraMetaTargets?: MetaTargetConfig[];
  extra_meta_targets?: MetaTargetConfig[];
}

export type TargetMatrixFactory<T extends TargetMatrixConfig = TargetMatrixConfig> = (
  ctx: ConfigEvalContext,
) => T | Promise<T>;

export interface VaelInstallSdk {
  readonly context: {
    readonly packageId: string;
    readonly version: string;
    readonly name: string;
    readonly os: string;
    readonly arch: string;
    readonly scope: string;
    readonly stagingFiles: readonly string[];
    readonly vars: Readonly<Record<string, string>>;
  };
  mkdir(root: SafeRoot, path: string): void;
  copyFile(
    src: string,
    root: SafeRoot,
    dest: string,
    opts?: { executable?: boolean; overwrite?: boolean },
  ): void;
  /**
   * Copy a directory from staging or `tmp:` (including `"."` or `"tmp:."` for the root) into a target root.
   *
   * `opts.allowRelativeSymlinks` defaults to `false` and is Unix-only; escaping, absolute, chained, directory, and dangling symlinks are rejected.
   */
  copyDir(
    src: string,
    root: SafeRoot,
    dest: string,
    opts?: { overwrite?: boolean; allowRelativeSymlinks?: boolean },
  ): void;
  writeFile(
    root: SafeRoot,
    dest: string,
    content: string,
    opts?: { executable?: boolean; overwrite?: boolean },
  ): void;
  writeConfig(
    dest: string,
    content: string,
    opts?: { executable?: boolean; overwrite?: boolean },
  ): void;
  /** Publish an executable into `SafeRoot::Bin` from staging, `tmp:<rel>`, or `app:<rel>` trampoline shim (e.g. `"app:bin/java"`). */
  installBin(src: string, name?: string): void;
  installFont(src: string, name?: string): void;
  installIcon(src: string, name: string, size?: string): void;
  installDesktopIcon(opts: {
    name: string;
    exec: string;
    icon?: string;
    comment?: string;
    categories?: string[];
    terminal?: boolean;
  }): void;
  installMenuEntry(opts: {
    name: string;
    exec: string;
    icon?: string;
    comment?: string;
    categories?: string[];
    terminal?: boolean;
    mimeTypes?: string[];
  }): void;
  registerFileExtension(opts: {
    extension: string;
    mimeType: string;
    appName: string;
    exec: string;
    icon?: string;
    description?: string;
  }): void;
  /**
   * Extract a bounded archive into a target root.
   *
   * `opts.allowRelativeSymlinks` defaults to `false` and is Unix-only; escaping, absolute, chained, directory, and dangling symlinks are rejected.
   */
  extractArchive(opts: {
    src: string;
    format: Exclude<ArchiveFormat, "raw">;
    root: SafeRoot;
    dest: string;
    stripComponents?: number;
    members?: string[];
    sha256?: string;
    overwrite?: boolean;
    allowRelativeSymlinks?: boolean;
  }): void;
  setPermissions(opts: {
    root: PackagePrivateRoot;
    path: string;
    preset?: PermissionPreset;
    unixMode?: number;
    windowsAcl?: WindowsAclSpecConfig;
    recursive?: boolean;
  }): void;
  installService(opts: ServiceSpecConfig): void;
  installScheduledTask(opts: ServiceSpecConfig): void;
  killProcess(opts: { name: string; gracefulTimeoutMs?: number; force?: boolean }): void;
  setRegistryValue(opts: {
    hive: RegistryHive;
    subkey: string;
    name?: string;
    value: RegistryValueDataConfig;
    overwrite?: boolean;
  }): void;
  /**
   * Set or update a managed environment variable (`demands.env = true`).
   *
   * `value` is mutually exclusive with `root` and `path`, and at least one of
   * `value`, `root`, or `path` is required. Providing `path` without `root`
   * defaults `root` to `"system"` (`/` on Unix, `%SystemDrive%\\` on Windows);
   * `op` defaults to `"set"`. Blocked keys (`PATH`, `LD_*`, `PROMPT_COMMAND`,
   * etc.) and empty `prepend_path`/`append_path` values fail validation.
   * `{{project_dir}}` expands only in `project` scope, and unset `${ENV_VAR}`
   * roots are skipped at activation.
   */
  setEnv(
    opts:
      | {
          /** Environment variable name (blocked keys such as `PATH`, `LD_*`, and `PROMPT_COMMAND` are rejected). */
          key: string;
          /** Literal or token-expanded value (`{{project_dir}}` in `project` scope); mutually exclusive with `root` and `path`. */
          value: string;
          root?: never;
          path?: never;
          /** How to apply the value to the target environment (defaults to `"set"`). */
          op?: EnvVarOp;
        }
      | {
          /** Environment variable name (blocked keys such as `PATH`, `LD_*`, and `PROMPT_COMMAND` are rejected). */
          key: string;
          value?: never;
          /** Base path anchor (`"app"`, `"bin"`, `"data"`, `"config"`, `"cache"`, `"system"`, `"/"`, or `"${ENV_VAR}"`). */
          root: EnvPathRoot;
          /** Relative path joined onto `root`; mutually exclusive with `value`. */
          path?: string;
          /** How to apply the value to the target environment (defaults to `"set"`). */
          op?: EnvVarOp;
        }
      | {
          /** Environment variable name (blocked keys such as `PATH`, `LD_*`, and `PROMPT_COMMAND` are rejected). */
          key: string;
          value?: never;
          root?: never;
          /** Relative path joined onto `"system"` when `root` is omitted; mutually exclusive with `value`. */
          path: string;
          /** How to apply the value to the target environment (defaults to `"set"`). */
          op?: EnvVarOp;
        },
  ): void;
  /**
   * Prepend a package directory (`"bin"`, `"app"`, or `"data"`) to `PATH` (`demands.env = true`).
   *
   * Omitting `opts` or `opts.root` defaults `root` to `"bin"`.
   */
  addToPath(opts?: {
    /** Package directory anchor (`"bin"`, `"app"`, or `"data"`; defaults to `"bin"`). */
    root?: PathRoot;
    /** Optional relative subdirectory joined onto `root`. */
    path?: string;
  }): void;
  getActions(): readonly unknown[];
}

declare module "vaelget:config" {
  export const ENSURE: { readonly PRESENT: "present"; readonly ABSENT: "absent"; readonly LATEST: "latest" };
  export const REBOOT_POLICY: { readonly DEFER: "defer"; readonly PROMPT: "prompt"; readonly AUTO: "auto"; readonly NEVER: "never" };
  export const REBOOT: { readonly NONE: "none"; readonly IF_REQUIRED: "if_required"; readonly REQUIRED: "required" };
  export function defineMachineConfig<T extends MachineProfileConfig>(profile: T | MachineConfigFactory<T>): T | MachineConfigFactory<T>;
  export function definePackages(packages: DesiredPackagesConfig | ((ctx: ConfigEvalContext) => DesiredPackagesConfig | Promise<DesiredPackagesConfig>)): DefinePackagesResult | ((ctx: ConfigEvalContext) => Promise<DefinePackagesResult>);
  export const OS: {
    readonly LINUX: "linux";
    readonly MACOS: "macos";
    readonly WINDOWS: "windows";
    readonly ANY: "any";
  };
  export const ARCH: {
    readonly X86_64: "x86_64";
    readonly AARCH64: "aarch64";
    readonly X86: "x86";
    readonly ARM: "arm";
    readonly RISCV64: "riscv64";
    readonly ANY: "any";
  };
  export const KIND: {
    readonly PACKAGE: "package";
    readonly META: "meta";
    readonly EXTERNAL: "external";
  };
  export function defineConfig<T extends VaelManifestConfig>(config: T | ConfigFactory<T>): T | ConfigFactory<T>;
  export function defineBundle<T extends VaelBundleConfig>(
    bundle: T | BundleFactory<T>,
  ): T | BundleFactory<T>;
  export function defineTargetMatrix<T extends TargetMatrixConfig>(
    spec: T | TargetMatrixFactory<T>,
  ): VaelBundleConfig | TargetMatrixFactory<T>;
  export function defineExternalReleases<T extends ExternalReleasesConfig>(
    spec: T | ExternalReleasesFactory<T>,
  ): VaelBundleConfig | ExternalReleasesFactory<T>;
  export function sourceMatrix(
    entries: Record<string, SourceMatrixEntry> | SourceMatrixEntry[],
    options?: SourceMatrixOptions | SourceMatrixOptionsFactory,
  ): ExternalSourceConfig[];
  export function matrix<Axes extends Record<string, readonly unknown[]>>(
    axes: Axes,
  ): Array<{ [K in keyof Axes]: Axes[K][number] }>;
  export function matrix<Axes extends Record<string, readonly unknown[]>, Out>(
    axes: Axes,
    mapFn: (combo: { [K in keyof Axes]: Axes[K][number] }, index: number) => Out | readonly Out[] | null | undefined,
  ): Out[];
  const _default: {
    defineConfig: typeof defineConfig;
    defineMachineConfig: typeof defineMachineConfig;
    definePackages: typeof definePackages;
    ENSURE: typeof ENSURE;
    REBOOT_POLICY: typeof REBOOT_POLICY;
    REBOOT: typeof REBOOT;
    defineBundle: typeof defineBundle;
    defineTargetMatrix: typeof defineTargetMatrix;
    defineExternalReleases: typeof defineExternalReleases;
    sourceMatrix: typeof sourceMatrix;
    matrix: typeof matrix;
    OS: typeof OS;
    ARCH: typeof ARCH;
    KIND: typeof KIND;
  };
  export default _default;
}

declare module "vaelget:vpkg" {
  export * from "vaelget:config";
  export { default } from "vaelget:config";
}

/**
 * Canonical shared multi-tool config shim for `vaelenv.ts` files.
 * Zero-privilege pure pass-through helpers: each returns its input
 * unchanged so declarative files evaluate inside `vaelget-script` and
 * only the `packages` section is extracted by `vget`.
 */
declare module "vael:env" {
  export function defineConfig<T extends VaelEnvConfig = VaelEnvConfig>(config: T): T;
  export function defineProject<T extends VaelEnvProjectConfig = VaelEnvProjectConfig>(project: T): T;
  export function definePackages(packages: DesiredPackagesConfig): DesiredPackagesConfig;
  export function defineTask<T extends Record<string, unknown | undefined>>(task: T): T;
  export function defineJob<T extends Record<string, unknown | undefined>>(job: T): T;
  export function defineContext<T extends Record<string, unknown | undefined>>(context: T): T;
  export function defineEnv<T extends Record<string, unknown | undefined>>(env: T): T;
  export function defineVault<T extends Record<string, unknown | undefined>>(vault: T): T;
  const _default: {
    defineConfig: typeof defineConfig;
    defineProject: typeof defineProject;
    definePackages: typeof definePackages;
    defineTask: typeof defineTask;
    defineJob: typeof defineJob;
    defineContext: typeof defineContext;
    defineEnv: typeof defineEnv;
    defineVault: typeof defineVault;
  };
  export default _default;
}

declare global {
  function defineMachineConfig<T extends MachineProfileConfig>(profile: T | MachineConfigFactory<T>): T | MachineConfigFactory<T>;
  function definePackages(packages: DesiredPackagesConfig | ((ctx: ConfigEvalContext) => DesiredPackagesConfig | Promise<DesiredPackagesConfig>)): DefinePackagesResult | ((ctx: ConfigEvalContext) => Promise<DefinePackagesResult>);
  function defineConfig<T extends VaelManifestConfig>(
    config: T | ConfigFactory<T>,
  ): T | ConfigFactory<T>;
  function defineBundle<T extends VaelBundleConfig>(
    bundle: T | BundleFactory<T>,
  ): T | BundleFactory<T>;
  function defineTargetMatrix<T extends TargetMatrixConfig>(
    spec: T | TargetMatrixFactory<T>,
  ): VaelBundleConfig | TargetMatrixFactory<T>;
  function defineExternalReleases<T extends ExternalReleasesConfig>(
    spec: T | ExternalReleasesFactory<T>,
  ): VaelBundleConfig | ExternalReleasesFactory<T>;
  function sourceMatrix(
    entries: Record<string, SourceMatrixEntry> | SourceMatrixEntry[],
    options?: SourceMatrixOptions | SourceMatrixOptionsFactory,
  ): ExternalSourceConfig[];
}
