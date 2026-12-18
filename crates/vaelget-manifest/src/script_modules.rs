//! Allowlist and privilege classification for `vaeljs-lite-core` `vael:*` script modules.
//!
//! Hermetic `PURE_VAEL_MODULES` run safely inside `VirtualFs` without host authority.
//! Host-capable `PRIVILEGED_VAEL_MODULES` require explicit declaration in
//! `[demands] script_modules` AND user acceptance (or explicit config auto-accept).

use std::collections::BTreeSet;

use vaelget_core::{CoreError, Outcome};

/// Canonical `vael:*` specifiers that have no host OS/filesystem/network/process authority
/// (safe to expose inside `VirtualFs` mode without elevated module approval).
pub const PURE_VAEL_MODULES: &[&str] = &[
    "vael:ansi",
    "vael:assert",
    "vael:chars",
    "vael:concurrency",
    "vael:console",
    "vael:crypto",
    "vael:darwin/plist",
    "vael:dotenv",
    "vael:error",
    "vael:fmt",
    "vael:fmt/bytes",
    "vael:fmt/duration",
    "vael:fmt/inspect",
    "vael:fmt/printf",
    "vael:fmt/strip-ansi-code",
    "vael:html",
    "vael:os",
    "vael:os/dirs",
    "vael:path",
    "vael:resilience",
    "vael:resilience/http",
    "vael:results",
    "vael:slices",
    "vael:strings",
    "vael:template",
    "vael:test",
    "vael:uuid",
    "vael:uuid/v4",
    "vael:uuid/v7",
    "vael:win32/pe",
];

/// Canonical `vael:*` specifiers that access host filesystem, processes, network,
/// environment, registry, services, or OS credentials and MUST be explicitly demanded
/// in `[demands] script_modules` and accepted before execution.
pub const PRIVILEGED_VAEL_MODULES: &[&str] = &[
    "vael:archive",
    "vael:darwin/keychain",
    "vael:darwin/launchd",
    "vael:exec",
    "vael:fetch",
    "vael:freebsd/jails",
    "vael:freebsd/rc",
    "vael:fs",
    "vael:fs/acl",
    "vael:linux/keyring",
    "vael:linux/libsecret",
    "vael:linux/mounts",
    "vael:linux/systemd",
    "vael:os/env",
    "vael:os/keyring",
    "vael:os/proc",
    "vael:os/release",
    "vael:os/service",
    "vael:os/signals",
    "vael:os/sysinfo",
    "vael:os/user",
    "vael:unix/rlimit",
    "vael:unix/signals",
    "vael:unix/user",
    "vael:win32/accounts",
    "vael:win32/cred",
    "vael:win32/env",
    "vael:win32/registry",
    "vael:win32/scheduler",
    "vael:win32/service",
    "vael:win32/shortcut",
];

/// Validates a declared `vael:*` script module specifier and returns its canonical form.
pub fn validate_script_module(raw: &str) -> Outcome<&'static str> {
    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_once(':')
        && scheme.eq_ignore_ascii_case("vael")
    {
        let normalized = format!("vael:{rest}");
        if let Some(&canonical) = PURE_VAEL_MODULES
            .iter()
            .chain(PRIVILEGED_VAEL_MODULES.iter())
            .find(|&&m| m == normalized)
        {
            return Ok(canonical);
        }
    }
    if trimmed.eq_ignore_ascii_case("vael:env") {
        return Err(CoreError::Manifest(format!(
            "script module demand {raw:?} is deprecated: `vael:env` is now the zero-privilege declarative config shim, not a script module; use `vael:os/env` for host environment access"
        )));
    }
    Err(CoreError::Manifest(format!(
        "unknown or unsupported script module demand {raw:?}; expected a canonical `vael:*` specifier"
    )))
}

/// Returns `true` if `spec` is a host-capable privileged `vael:*` module.
pub fn is_privileged_script_module(spec: &str) -> bool {
    validate_script_module(spec).is_ok_and(|canonical| PRIVILEGED_VAEL_MODULES.contains(&canonical))
}

/// Returns the sorted deduplicated list of canonical privileged `vael:*` modules
/// present in `declared`.
pub fn privileged_script_modules(declared: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for raw in declared {
        if let Ok(canonical) = validate_script_module(raw)
            && PRIVILEGED_VAEL_MODULES.contains(&canonical)
        {
            set.insert(canonical.to_owned());
        }
    }
    set.into_iter().collect()
}
