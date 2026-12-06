//! Integration tests for `vaelget-ospm` adapters and `vendor/rs-ospm` bindings.

use std::sync::{Arc, Mutex};

use neotales_ospm_core::{Install, List, PackageName, QueryOptions};
use vaelget_core::TargetOs;
use vaelget_ospm::{
    Apt, Brew, CancellationToken, Cargo, Chocolatey, Dnf, ExecutableProbe, Go, Invocation, Pacman,
    Pnpm, ProcessError, ProcessEvent, ProcessRunner, ProviderOp, Scoop, Winget, Yum,
    execute_operation, list_providers, plan_invocation,
};

#[derive(Debug)]
struct MockRunner {
    calls: Mutex<Vec<Invocation>>,
    stdout: String,
}

impl MockRunner {
    fn new(stdout: &str) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            stdout: stdout.to_owned(),
        }
    }

    fn take_calls(&self) -> Vec<Invocation> {
        self.calls.lock().unwrap().clone()
    }
}

impl ProcessRunner for MockRunner {
    fn run(
        &self,
        invocation: &Invocation,
        _cancellation: &CancellationToken,
        sink: &mut dyn FnMut(ProcessEvent),
    ) -> Result<i32, ProcessError> {
        self.calls.lock().unwrap().push(invocation.clone());
        if !self.stdout.is_empty() {
            sink(ProcessEvent::Stdout(self.stdout.clone()));
        }
        Ok(0)
    }
}

struct FakeProbe(&'static [&'static str]);
impl ExecutableProbe for FakeProbe {
    fn available(&self, executable: &str) -> bool {
        self.0.contains(&executable)
    }
}

#[test]
fn plans_and_executes_extended_ospm_providers() {
    let choco_plan = plan_invocation("chocolatey", ProviderOp::List, None).unwrap();
    assert_eq!(choco_plan.program, "choco");
    assert_eq!(choco_plan.args, vec!["list"]);
    assert!(!choco_plan.args.contains(&"--local-only".to_owned()));

    let winget_runner = Arc::new(MockRunner::new(
        "Name Version\n---- -------\nripgrep 14.1.0\n",
    ));
    let winget = Winget::with_runner("winget", winget_runner.clone());
    winget
        .install(&PackageName::new("BurntSushi.ripgrep.MSVC").unwrap())
        .unwrap();
    let listed = winget.list("", &QueryOptions::default()).unwrap();
    assert_eq!(listed[0].name, "ripgrep");
    assert_eq!(winget_runner.take_calls()[0].args[0], "install");

    for (prov, expected_bin) in [
        ("chocolatey", "choco"),
        ("dnf", "dnf"),
        ("yum", "yum"),
        ("scoop", "scoop"),
    ] {
        let runner = Arc::new(MockRunner::new("ripgrep 14.1.0\n"));
        let out =
            execute_operation(prov, ProviderOp::Install, Some("ripgrep"), runner.clone()).unwrap();
        assert_eq!(out.code, 0);
        assert_eq!(runner.take_calls()[0].program, expected_bin);
    }

    // Verify trait calls directly on Dnf/Yum/Scoop/Chocolatey.
    let runner = Arc::new(MockRunner::new("ripgrep 14.1.0\n"));
    let _ = Chocolatey::with_runner("choco", runner.clone())
        .list("", &QueryOptions::default())
        .unwrap();
    let _ = Dnf::with_runner("dnf", runner.clone())
        .list("", &QueryOptions::default())
        .unwrap();
    let _ = Yum::with_runner("yum", runner.clone())
        .list("", &QueryOptions::default())
        .unwrap();
    let _ = Scoop::with_runner("scoop", runner)
        .list("", &QueryOptions::default())
        .unwrap();
}

#[test]
fn lists_providers_with_applicability_and_availability() {
    let probe = FakeProbe(&["apt-get", "cargo"]);
    let providers = list_providers(TargetOs::Linux, &probe);
    let apt = providers.iter().find(|p| p.id == "apt").unwrap();
    assert!(apt.applies_to_host);
    assert!(apt.available);
    assert_eq!(apt.origin, "rs-ospm");

    let winget = providers.iter().find(|p| p.id == "winget").unwrap();
    assert!(!winget.applies_to_host);
    assert!(!winget.available);
}

#[test]
fn rs_ospm_submodule_backends_instantiate_and_link() {
    let _ = Apt::new();
    let _ = Pacman::new();
    let _ = Cargo::new();
    let _ = Brew::new();
    let _ = Go::new();
    let _ = Pnpm::new();
}
