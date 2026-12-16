//! Integration tests for `vaelget-core` contracts.

use std::io::Write;
use std::str::FromStr;
use tempfile::NamedTempFile;
use vaelget_core::{
    Checksum, EnvPathRoot, EnvVarOp, InstallScope, PackageId, PackageTarget, ProviderId, SafeRoot,
    Sha256Hasher, SourceRef, TargetArch, TargetOs, TargetTriple, is_dangerous_file_extension,
    is_reserved_system_binary, is_safe_env_root, sha256_hex, validate_env_key,
    validate_env_root_var_name, validate_exec_ref, validate_extension, validate_filename,
    validate_mime_type, validate_registry_subkey, validate_relative_path, validate_safe_label,
    validate_service_name,
};

#[test]
fn project_scope_and_host_alias_contract() {
    assert_eq!(
        InstallScope::from_str("project").unwrap(),
        InstallScope::Project
    );
    assert_eq!(InstallScope::Project.as_str(), "project");
    assert_eq!(InstallScope::Project.display_label(), "project");
    assert_eq!(
        InstallScope::from_str("host").unwrap(),
        InstallScope::Global
    );
    assert_eq!(
        serde_json::to_string(&InstallScope::Project).unwrap(),
        "\"project\""
    );
    assert_eq!(
        serde_json::from_str::<InstallScope>("\"host\"").unwrap(),
        InstallScope::Global
    );
}

#[test]
fn target_parsing_preserves_scoped_and_exact_versions() {
    let parsed = PackageTarget::parse("npm:@scope/pkg@1.2.3").unwrap();
    assert_eq!(parsed.provider.unwrap().as_str(), "npm");
    assert_eq!(parsed.name, "@scope/pkg");
    assert_eq!(parsed.exact_version.as_deref(), Some("1.2.3"));

    assert!(PackageTarget::parse("-flag").is_err());
    assert!(PackageTarget::parse("apt:curl ").is_err());
    assert!(PackageTarget::parse("apt:foo@").is_err());
    assert!(ProviderId::new("UPPER").is_err());
}

#[test]
fn package_id_validation() {
    assert!(PackageId::new("neotales/hello-world_1.0").is_ok());
    assert!(PackageId::new("hello-world_1.0").is_err());
    assert!(PackageId::new("neotales/.hidden").is_err());
    assert!(PackageId::new("neotales/-dash").is_err());
    assert!(PackageId::new("neotales/a..b").is_err());
    assert!(PackageId::new("Neotales/hello").is_err());
    assert!(PackageId::new("neotales/BadCase").is_err());
    assert!(PackageId::new("con/hello").is_err());
    assert!(PackageId::new("neotales/nul").is_err());
    assert!(PackageId::new("a/b/c").is_err());
}

#[test]
fn validates_exec_refs_services_env_and_registry_subkeys() {
    assert!(SourceRef::parse("tmp:bin/tool").unwrap().is_tmp());
    assert!(!SourceRef::parse("bin/tool").unwrap().is_tmp());
    assert!(SourceRef::parse("tmp:../escape").is_err());

    assert!(validate_exec_ref("hello-vpkg").is_ok());
    assert!(validate_exec_ref("bin:hello").is_ok());
    assert!(validate_exec_ref("app:bin/helper").is_ok());
    assert!(validate_exec_ref("foo\" & calc.exe").is_err());
    assert!(validate_exec_ref("sh -c id").is_err());

    assert!(validate_service_name("worker-1").is_ok());
    assert!(validate_service_name("-bad").is_err());

    assert!(validate_env_key("VAELGET_PORT").is_ok());
    for blocked in [
        "PATH",
        "IFS",
        "BASH_ENV",
        "ENV",
        "COMSPEC",
        "PATHEXT",
        "PROMPT_COMMAND",
        "ZDOTDIR",
        "SHELLOPTS",
        "PS4",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    ] {
        assert!(
            validate_env_key(blocked).is_err(),
            "{blocked} must be blocked"
        );
    }

    assert!(validate_registry_subkey(r"Software\NeoTales\Hello").is_ok());
    assert!(validate_registry_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run").is_err());
    assert!(validate_registry_subkey(r"Software\Classes\exefile").is_err());
    assert!(validate_registry_subkey(r"SYSTEM\CurrentControlSet").is_err());

    assert!(is_dangerous_file_extension(".exe"));
    assert!(!is_dangerous_file_extension(".vhello"));

    assert!(is_reserved_system_binary("sudo"));
    assert!(is_reserved_system_binary("PowerShell.EXE"));
    assert!(is_reserved_system_binary("vget"));
    assert!(!is_reserved_system_binary("hello"));

    assert!(validate_exec_ref("bash").is_err());
    assert!(validate_exec_ref("bin:sudo").is_err());
    assert!(validate_exec_ref("cmd.exe").is_err());
}

#[test]
fn target_triple_specificity_ranking() {
    let host = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, Some("gnu".into())).unwrap();

    let exact_abi =
        TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, Some("gnu".into())).unwrap();
    let exact_os_arch = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let os_only = TargetTriple::new(TargetOs::Linux, TargetArch::Any, None).unwrap();
    let any = TargetTriple::new(TargetOs::Any, TargetArch::Any, None).unwrap();
    let wrong_os = TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap();

    assert!(exact_abi.specificity(&host) > exact_os_arch.specificity(&host));
    assert!(exact_os_arch.specificity(&host) > os_only.specificity(&host));
    assert!(os_only.specificity(&host) > any.specificity(&host));
    assert_eq!(wrong_os.specificity(&host), None);
}

#[test]
fn checksum_verifies_bytes_and_files() {
    let payload = b"vaelget deterministic test payload";
    let hex = sha256_hex(payload);
    let csum = Checksum::sha256(hex.to_uppercase()).unwrap();
    csum.verify_bytes(payload).unwrap();
    assert!(csum.verify_bytes(b"tampered").is_err());

    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(payload).unwrap();
    csum.verify_file(tmp.path()).unwrap();

    let mut hasher = Sha256Hasher::new();
    hasher.update(b"vaelget deterministic ");
    hasher.update(b"test payload");
    assert_eq!(hasher.finalize_hex(), hex);
}

#[test]
fn path_safety_rejects_traversal_and_reserved_names() {
    assert!(validate_relative_path("bin/app").is_ok());
    assert!(validate_relative_path("../etc/passwd").is_err());
    assert!(validate_relative_path("/abs/path").is_err());
    assert!(validate_relative_path("a\\b").is_err());
    assert!(validate_relative_path("C:foo").is_err());
    assert!(validate_relative_path("dir/CON.txt").is_err());
    assert!(validate_filename("foo/bar").is_err());
    assert!(validate_filename("-bad").is_err());
    assert!(validate_relative_path("-bad").is_err());
    assert!(validate_relative_path("-bad/file.txt").is_err());
    assert!(
        validate_relative_path("go/src/embed/internal/embedtest/testdata/-not-hidden/fortune.txt")
            .is_ok()
    );
    assert!(validate_relative_path("a/-b/..").is_err());
    assert_eq!(validate_extension("vhello").unwrap(), ".vhello");
    assert!(validate_extension("../bad").is_err());
    assert_eq!(
        validate_mime_type("application/x-vaelget").unwrap(),
        "application/x-vaelget"
    );
    assert!(validate_safe_label("ok\nbad", "name", 64).is_err());
}

#[cfg(feature = "signing")]
#[test]
fn signing_round_trip_and_tamper_rejection() {
    use vaelget_core::{SigningKeyPair, VerifyingKey, verify_envelope_against_keys};
    let key = SigningKeyPair::generate().unwrap();
    let pem = key.to_pkcs8_pem();
    let restored = SigningKeyPair::from_pkcs8_pem(&pem).unwrap();
    let public = restored.public_key();
    assert_eq!(VerifyingKey::parse(&public.to_encoded()).unwrap(), public);
    let env = key.sign_bytes(b"hello").unwrap();
    public.verify_bytes(b"hello", &env).unwrap();
    assert!(public.verify_bytes(b"other", &env).is_err());
    assert!(
        SigningKeyPair::generate()
            .unwrap()
            .public_key()
            .verify_bytes(b"hello", &env)
            .is_err()
    );
    assert!(!format!("{key:?}").contains(pem.as_str()));
    assert!(!format!("{public:?}").contains(&public.to_encoded()));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("payload");
    std::fs::write(&path, b"hello").unwrap();
    let file_env = key.sign_file(&path).unwrap();
    assert_eq!(file_env, env);
    assert_eq!(
        verify_envelope_against_keys(&path, &env, std::slice::from_ref(&public)).unwrap(),
        public
    );
    let key_path = dir.path().join("private");
    key.write_private_key_file(&key_path).unwrap();
    assert_eq!(
        SigningKeyPair::read_private_key_file(&key_path)
            .unwrap()
            .public_key(),
        public
    );
    std::fs::write(&path, b"tampered").unwrap();
    assert!(public.verify_file(&path, &env).is_err());
}

#[test]
fn env_var_op_and_path_root_contracts() {
    assert_eq!(EnvVarOp::default(), EnvVarOp::Set);
    for (op, expected_json) in [
        (EnvVarOp::Set, "\"set\""),
        (EnvVarOp::Default, "\"default\""),
        (EnvVarOp::PrependPath, "\"prepend_path\""),
        (EnvVarOp::AppendPath, "\"append_path\""),
    ] {
        let json = serde_json::to_string(&op).unwrap();
        assert_eq!(json, expected_json);
        assert_eq!(serde_json::from_str::<EnvVarOp>(&json).unwrap(), op);
    }

    assert!(is_safe_env_root(SafeRoot::App));
    assert!(is_safe_env_root(SafeRoot::Bin));
    assert!(is_safe_env_root(SafeRoot::Data));
    assert!(is_safe_env_root(SafeRoot::Config));
    assert!(is_safe_env_root(SafeRoot::Cache));
    assert!(!is_safe_env_root(SafeRoot::Env));
    assert!(!is_safe_env_root(SafeRoot::Services));
    assert!(!is_safe_env_root(SafeRoot::Desktop));

    for (raw, expected, serialized) in [
        ("app", EnvPathRoot::Safe(SafeRoot::App), "app"),
        ("bin", EnvPathRoot::Safe(SafeRoot::Bin), "bin"),
        ("data", EnvPathRoot::Safe(SafeRoot::Data), "data"),
        ("config", EnvPathRoot::Safe(SafeRoot::Config), "config"),
        ("cache", EnvPathRoot::Safe(SafeRoot::Cache), "cache"),
        ("system", EnvPathRoot::SystemRoot, "system"),
        ("/", EnvPathRoot::SystemRoot, "system"),
        (
            "${Program Files}",
            EnvPathRoot::EnvVar("Program Files".into()),
            "${Program Files}",
        ),
        (
            "${ProgramFiles(x86)}",
            EnvPathRoot::EnvVar("ProgramFiles(x86)".into()),
            "${ProgramFiles(x86)}",
        ),
        ("${HOME}", EnvPathRoot::EnvVar("HOME".into()), "${HOME}"),
    ] {
        let parsed = EnvPathRoot::parse(raw).unwrap();
        assert_eq!(parsed, expected, "raw={raw}");
        assert_eq!(parsed.to_string(), serialized);
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(json, format!("\"{serialized}\""));
        assert_eq!(serde_json::from_str::<EnvPathRoot>(&json).unwrap(), parsed);
    }

    assert_eq!(
        validate_env_root_var_name("Program Files").unwrap(),
        "Program Files"
    );
    assert_eq!(
        validate_env_root_var_name("ProgramFiles(x86)").unwrap(),
        "ProgramFiles(x86)"
    );
    for invalid in [
        "",
        " ",
        " leading",
        "trailing ",
        "a/b",
        "a\\b",
        "a=b",
        "a;b",
        "a$b",
        "a{b}",
        "a'b",
        "a\"b",
        "a`b",
        "a\nb",
        "a\0b",
    ] {
        assert!(
            validate_env_root_var_name(invalid).is_err(),
            "var name {invalid:?} must be rejected"
        );
    }
    assert!(validate_env_root_var_name(&"A".repeat(129)).is_err());

    for invalid_root in [
        "",
        "env",
        "services",
        "desktop",
        "tmp",
        "${",
        "${}",
        "${ }",
        "${ leading}",
        "${a/b}",
        "${a;b}",
        "${a\\b}",
        "${a=b}",
        "${a$b}",
        "HOME",
        "/usr/local",
    ] {
        assert!(
            EnvPathRoot::parse(invalid_root).is_err(),
            "root {invalid_root:?} must be rejected"
        );
    }
}
