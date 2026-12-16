//! Integration tests for `vaelget-installer` transactions, verification, permissions,
//! nested archives, services, Windows registry, and reverse-journal uninstall.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use tempfile::tempdir;
use vaelget_config::{FeatureFlags, PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    InstallJournal, InstallScope, MemoryJournal, PackageId, SafeRoot, TargetArch, TargetOs,
    TargetTriple, sha256_hex,
};
#[cfg(feature = "archive-gzip")]
use vaelget_installer::download::fetch_and_extract_external;
#[cfg(target_os = "linux")]
use vaelget_installer::process_kill::kill_matching_processes;
use vaelget_installer::{
    BinaryInstall, InstallOptions, PackageSource, PrepareOptions, activate_version, execute_plan,
    install_binary, install_binary_side_by_side, install_package, install_side_by_side,
    plan_package, uninstall_package, uninstall_version, verify_package,
};
use vaelget_installer::{
    DscCheckpoint, DscCheckpointStore, DscExecuteOptions, DscExecutionOutcome, DscPlan,
    DscPlannedStep, DscRebootBoundary, DscRunStatus, DscStepAction, DscStepExecutor, DscStepResult,
    DscStepStatus, RebootDriver, execute_machine_profile, plan_machine_profile,
};
use vaelget_installer::{deregister_slot_owner, register_slot_owner};
use vaelget_manifest::{
    ArchiveFormat, CompletionShell, FolderDemand, InstallAction, InstallPlan, ManifestDemands,
    ServiceSpec, ServiceTrigger,
};
#[cfg(feature = "archive-gzip")]
use vaelget_manifest::{ExternalSource, PermissionPreset, RegistryHive, RegistryValueData};

#[test]
fn shared_slot_owner_registration_is_idempotent_and_reference_counted() {
    let temp = tempdir().unwrap();
    let slot = temp
        .path()
        .join("installs")
        .join("neotales")
        .join("tool")
        .join("1.0.0");

    assert!(register_slot_owner(&slot, "project:a").unwrap());
    assert!(!register_slot_owner(&slot, "project:a").unwrap());
    assert!(register_slot_owner(&slot, "project:b").unwrap());
    assert!(!deregister_slot_owner(&slot, "project:a").unwrap());
    assert!(slot.join(".vaelget-owners.json").exists());
    assert!(deregister_slot_owner(&slot, "project:b").unwrap());
    assert!(!slot.join(".vaelget-owners.json").exists());
    assert!(deregister_slot_owner(&slot, "missing").unwrap());
}
use vaelget_manifest::{
    DesiredPackageSource, DesiredPackageSpec, EnsureState, MachineDefaults, MachineMetadata,
    MachineProfile, RebootBehavior, RebootPolicy,
};
use vaelget_state::StateStore;

#[cfg(test)]
mod dsc_tests {
    use super::*;
    use std::{cell::RefCell, collections::BTreeMap, rc::Rc};
    use vaelget_core::Outcome;

    #[derive(Default)]
    struct Store {
        plan: Option<DscPlan>,
        steps: BTreeMap<PackageId, DscStepStatus>,
        status: Option<DscRunStatus>,
        boot_id: Option<String>,
        resume_scope: Option<InstallScope>,
        events: Rc<RefCell<Vec<String>>>,
    }
    impl DscCheckpointStore for Store {
        fn create_run(&mut self, _: &DscExecuteOptions, plan: &DscPlan) -> Outcome<()> {
            self.events.borrow_mut().push("create".into());
            self.plan = Some(plan.clone());
            Ok(())
        }
        fn load_run(&self, _: &str) -> Outcome<Option<DscCheckpoint>> {
            Ok(self.plan.as_ref().map(|plan| DscCheckpoint {
                profile_id: plan.profile_id().clone(),
                profile_sha256: plan.profile_sha256().to_owned(),
                target_triple: plan.target_triple().to_owned(),
                steps: plan.steps().to_vec(),
                statuses: self.steps.clone(),
                status: self.status.unwrap_or(DscRunStatus::Running),
                boot_id: self.boot_id.clone(),
                resume_scope: self.resume_scope,
            }))
        }
        fn update_step(
            &mut self,
            _: &str,
            step: &DscPlannedStep,
            status: DscStepStatus,
            _: Option<&str>,
            _: bool,
        ) -> Outcome<()> {
            self.events
                .borrow_mut()
                .push(format!("step:{}:{status:?}", step.id));
            self.steps.insert(step.id.clone(), status);
            Ok(())
        }
        fn record_step_and_status(
            &mut self,
            _: &str,
            step: &DscPlannedStep,
            _: Option<&str>,
            boundary: &DscRebootBoundary<'_>,
        ) -> Outcome<()> {
            self.events.borrow_mut().push("boundary".into());
            self.steps.insert(step.id.clone(), DscStepStatus::Completed);
            self.status = Some(DscRunStatus::AwaitingReboot);
            self.boot_id = boundary.boot_id.map(str::to_owned);
            self.resume_scope = boundary.resume_scope;
            Ok(())
        }
        fn update_run_status(
            &mut self,
            _: &str,
            status: DscRunStatus,
            _: Option<&str>,
        ) -> Outcome<()> {
            self.events.borrow_mut().push(format!("status:{status:?}"));
            self.status = Some(status);
            if status == DscRunStatus::Completed {
                self.boot_id = None;
                self.resume_scope = None;
            }
            Ok(())
        }
    }

    struct Executor {
        actions: BTreeMap<String, DscStepAction>,
        reboot: BTreeMap<String, bool>,
        ran: Rc<RefCell<Vec<String>>>,
    }
    impl DscStepExecutor for Executor {
        fn inspect_step(
            &self,
            spec: &DesiredPackageSpec,
            _: InstallScope,
            _: &TargetTriple,
        ) -> Outcome<(DscStepAction, Option<String>, Option<String>)> {
            Ok((
                *self
                    .actions
                    .get(spec.id.as_str())
                    .or_else(|| self.actions.get(spec.id.name()))
                    .unwrap_or(&DscStepAction::Install),
                None,
                spec.version.clone(),
            ))
        }
        fn execute_step(
            &mut self,
            step: &DscPlannedStep,
            _: &DesiredPackageSpec,
        ) -> Outcome<DscStepResult> {
            self.ran.borrow_mut().push(step.id.name().to_string());
            Ok(DscStepResult {
                reboot_required: *self
                    .reboot
                    .get(step.id.as_str())
                    .or_else(|| self.reboot.get(step.id.name()))
                    .unwrap_or(&false),
                reboot_reason: None,
                detail: None,
            })
        }
    }
    #[derive(Default)]
    struct Driver {
        pending: bool,
        sandboxed: bool,
        boot: Option<String>,
        prompt: bool,
        events: Rc<RefCell<Vec<String>>>,
        clears: Rc<RefCell<Vec<(String, InstallScope)>>>,
    }
    impl RebootDriver for Driver {
        fn sandboxed(&self) -> bool {
            self.sandboxed
        }
        fn boot_id(&self) -> Option<String> {
            self.boot.clone()
        }
        fn prompt_reboot(&self, _: &str) -> Outcome<bool> {
            self.events.borrow_mut().push("prompt".into());
            Ok(self.prompt)
        }
        fn os_reboot_pending(&self) -> bool {
            self.pending
        }
        fn schedule_resume_on_boot(
            &self,
            id: &str,
            _: &[String],
            _: InstallScope,
        ) -> Outcome<Option<String>> {
            self.events.borrow_mut().push("schedule".into());
            Ok(Some(format!("mock:{id}")))
        }
        fn clear_resume_on_boot(&self, id: &str, scope: InstallScope) -> Outcome<()> {
            self.clears.borrow_mut().push((id.into(), scope));
            Ok(())
        }
        fn trigger_reboot(&self, _: &str) -> Outcome<()> {
            self.events.borrow_mut().push("trigger".into());
            Ok(())
        }
    }
    fn profile(specs: Vec<DesiredPackageSpec>) -> MachineProfile {
        MachineProfile {
            schema_version: 1,
            machine: MachineMetadata {
                id: PackageId::new("neotales/test-machine").unwrap(),
                name: "test".into(),
                version: None,
                description: None,
            },
            defaults: MachineDefaults::default(),
            registries: vec![],
            packages: specs,
        }
    }
    fn scoped_test_id(raw: &str) -> String {
        if raw.contains('/') {
            raw.to_owned()
        } else {
            format!("neotales/{raw}")
        }
    }
    fn spec(
        id: &str,
        ensure: EnsureState,
        reboot: RebootBehavior,
        depends_on: &[&str],
    ) -> DesiredPackageSpec {
        DesiredPackageSpec {
            id: PackageId::new(scoped_test_id(id)).unwrap(),
            source: DesiredPackageSource::default(),
            scope: None,
            version: None,
            ensure,
            os: None,
            arch: None,
            depends_on: depends_on
                .iter()
                .map(|s| PackageId::new(scoped_test_id(s)).unwrap())
                .collect(),
            reboot,
            reboot_reason: None,
            accept_demands: vec![],
            side_by_side: false,
        }
    }
    fn options(policy: RebootPolicy, resume: bool) -> DscExecuteOptions {
        DscExecuteOptions {
            run_id: "run-1".into(),
            profile_path: None,
            profile_section: None,
            reboot_policy: policy,
            resume,
            ignore_reboot_barrier: false,
            schedule_resume_on_boot: true,
            resume_command: vec!["resume".into()],
        }
    }
    fn executor(actions: &[(&str, DscStepAction)]) -> Executor {
        Executor {
            actions: actions.iter().map(|(id, a)| ((*id).into(), *a)).collect(),
            reboot: BTreeMap::new(),
            ran: Rc::new(RefCell::new(vec![])),
        }
    }
    fn target() -> TargetTriple {
        TargetTriple {
            os: TargetOs::Linux,
            arch: TargetArch::X86_64,
            abi: None,
        }
    }

    #[test]
    fn plan_orders_dependencies_and_converges_every_action_kind() {
        let p = profile(vec![
            spec(
                "last",
                EnsureState::Present,
                RebootBehavior::None,
                &["first"],
            ),
            spec("first", EnsureState::Present, RebootBehavior::None, &[]),
            spec("up", EnsureState::Present, RebootBehavior::None, &[]),
            spec("rm", EnsureState::Absent, RebootBehavior::None, &[]),
            spec("same", EnsureState::Present, RebootBehavior::None, &[]),
            {
                let mut s = spec("other-os", EnsureState::Present, RebootBehavior::None, &[]);
                s.os = Some(vec![TargetOs::Windows]);
                s
            },
            spec(
                "needs-other-os",
                EnsureState::Present,
                RebootBehavior::None,
                &["other-os"],
            ),
        ]);
        let mut e = executor(&[
            ("first", DscStepAction::Install),
            ("last", DscStepAction::Install),
            ("up", DscStepAction::Upgrade),
            ("rm", DscStepAction::Remove),
            ("same", DscStepAction::AlreadyConverged),
        ]);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        assert!(
            plan.steps()
                .iter()
                .position(|s| s.id.name() == "first")
                .unwrap()
                < plan
                    .steps()
                    .iter()
                    .position(|s| s.id.name() == "last")
                    .unwrap()
        );
        assert!(
            plan.steps()
                .iter()
                .any(|s| s.id.name() == "needs-other-os"
                    && s.action == DscStepAction::SkipOsMismatch)
        );
        let events = Rc::new(RefCell::new(vec![]));
        let mut store = Store {
            events: events.clone(),
            ..Default::default()
        };
        let out = execute_machine_profile(
            &p,
            &plan,
            &options(RebootPolicy::Never, false),
            &mut store,
            &mut e,
            &Driver {
                pending: false,
                events,
                clears: Rc::new(RefCell::new(vec![])),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            out,
            DscExecutionOutcome::Converged {
                applied: 4,
                skipped: 3,
                ..
            }
        ));
        assert!(e.ran.borrow().contains(&"rm".to_string()));
    }

    #[test]
    fn defer_resume_skips_completed_step_and_clears_registration() {
        let mut p = profile(vec![
            spec("before", EnsureState::Present, RebootBehavior::None, &[]),
            spec(
                "restart",
                EnsureState::Present,
                RebootBehavior::Required,
                &["before"],
            ),
            spec(
                "after",
                EnsureState::Present,
                RebootBehavior::None,
                &["restart"],
            ),
        ]);
        let mut e = executor(&[]);
        p.packages[1].scope = Some(InstallScope::User);
        p.packages[2].scope = Some(InstallScope::Global);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        let events = Rc::new(RefCell::new(vec![]));
        let clears = Rc::new(RefCell::new(vec![]));
        let driver = Driver {
            pending: false,
            events: events.clone(),
            clears: clears.clone(),
            sandboxed: true,
            ..Default::default()
        };
        let mut store = Store {
            events: events.clone(),
            ..Default::default()
        };
        assert!(matches!(
            execute_machine_profile(
                &p,
                &plan,
                &options(RebootPolicy::Defer, false),
                &mut store,
                &mut e,
                &driver
            )
            .unwrap(),
            DscExecutionOutcome::RebootRequired { .. }
        ));
        assert_eq!(
            store
                .steps
                .get(&PackageId::new("neotales/restart").unwrap()),
            Some(&DscStepStatus::Completed)
        );
        assert_eq!(e.ran.borrow().as_slice(), ["before", "restart"]);
        e.actions
            .insert("before".into(), DscStepAction::AlreadyConverged);
        e.actions
            .insert("restart".into(), DscStepAction::AlreadyConverged);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        let mut resume = options(RebootPolicy::Defer, true);
        resume.schedule_resume_on_boot = false;
        let out = execute_machine_profile(&p, &plan, &resume, &mut store, &mut e, &driver).unwrap();
        assert!(matches!(out, DscExecutionOutcome::Converged { .. }));
        assert_eq!(e.ran.borrow().as_slice(), ["before", "restart", "after"]);
        assert_eq!(
            clears.borrow().as_slice(),
            [("run-1".into(), InstallScope::User)]
        );
    }

    #[test]
    fn auto_persists_boundary_before_schedule_and_trigger() {
        let p = profile(vec![
            spec(
                "restart",
                EnsureState::Present,
                RebootBehavior::Required,
                &[],
            ),
            spec(
                "after",
                EnsureState::Present,
                RebootBehavior::None,
                &["restart"],
            ),
        ]);
        let mut e = executor(&[]);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        let events = Rc::new(RefCell::new(vec![]));
        let mut store = Store {
            events: events.clone(),
            ..Default::default()
        };
        assert!(matches!(
            execute_machine_profile(
                &p,
                &plan,
                &options(RebootPolicy::Auto, false),
                &mut store,
                &mut e,
                &Driver {
                    pending: false,
                    events: events.clone(),
                    ..Default::default()
                }
            )
            .unwrap(),
            DscExecutionOutcome::RebootRequired {
                reboot_triggered: true,
                ..
            }
        ));
        let events = events.borrow();
        let persisted = events.iter().position(|x| x == "boundary").unwrap();
        assert!(persisted < events.iter().position(|x| x == "schedule").unwrap());
        assert!(
            events.iter().position(|x| x == "schedule").unwrap()
                < events.iter().position(|x| x == "trigger").unwrap()
        );
    }

    #[test]
    fn prompt_commits_final_step_before_asking_and_respects_the_answer() {
        for prompt in [false, true] {
            let p = profile(vec![spec(
                "restart",
                EnsureState::Present,
                RebootBehavior::None,
                &[],
            )]);
            let mut e = executor(&[]);
            e.reboot.insert("restart".into(), true);
            let plan = plan_machine_profile(&p, &target(), &e).unwrap();
            let events = Rc::new(RefCell::new(vec![]));
            let mut store = Store {
                events: events.clone(),
                ..Default::default()
            };
            let driver = Driver {
                events: events.clone(),
                prompt,
                ..Default::default()
            };
            let out = execute_machine_profile(
                &p,
                &plan,
                &options(RebootPolicy::Prompt, false),
                &mut store,
                &mut e,
                &driver,
            )
            .unwrap();
            assert!(matches!(out, DscExecutionOutcome::RebootRequired {
                remaining_steps: 0, reboot_triggered, ..
            } if reboot_triggered == prompt));
            let events = events.borrow();
            let boundary = events.iter().position(|event| event == "boundary").unwrap();
            let asked = events.iter().position(|event| event == "prompt").unwrap();
            assert!(boundary < asked);
            assert_eq!(
                events.iter().position(|event| event == "trigger"),
                prompt.then_some(asked + 1)
            );
        }
    }

    #[test]
    fn reboot_barrier_rejects_same_boot_and_allows_override_or_changed_boot() {
        for ignore_reboot_barrier in [false, true] {
            let p = profile(vec![spec(
                "restart",
                EnsureState::Present,
                RebootBehavior::Required,
                &[],
            )]);
            let mut e = executor(&[]);
            let plan = plan_machine_profile(&p, &target(), &e).unwrap();
            let mut store = Store::default();
            let mut driver = Driver {
                boot: Some("boot-1".into()),
                ..Default::default()
            };
            execute_machine_profile(
                &p,
                &plan,
                &options(RebootPolicy::Defer, false),
                &mut store,
                &mut e,
                &driver,
            )
            .unwrap();
            assert_eq!(store.boot_id.as_deref(), Some("boot-1"));
            e.actions
                .insert("restart".into(), DscStepAction::AlreadyConverged);
            let plan = plan_machine_profile(&p, &target(), &e).unwrap();
            let mut resume = options(RebootPolicy::Defer, true);
            let error = execute_machine_profile(&p, &plan, &resume, &mut store, &mut e, &driver)
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("reboot first or pass --ignore-reboot-barrier")
            );
            assert_eq!(store.status, Some(DscRunStatus::AwaitingReboot));
            resume.ignore_reboot_barrier = ignore_reboot_barrier;
            if !ignore_reboot_barrier {
                driver.boot = Some("boot-2".into());
            }
            assert!(matches!(
                execute_machine_profile(&p, &plan, &resume, &mut store, &mut e, &driver).unwrap(),
                DscExecutionOutcome::Converged { applied: 0, .. }
            ));
            assert_eq!(e.ran.borrow().as_slice(), ["restart"]);
        }
    }

    #[test]
    fn mixed_scope_host_run_checkpoints_without_registering_or_rebooting() {
        let mut p = profile(vec![
            spec(
                "restart",
                EnsureState::Present,
                RebootBehavior::Required,
                &[],
            ),
            spec(
                "after",
                EnsureState::Present,
                RebootBehavior::None,
                &["restart"],
            ),
        ]);
        p.packages[0].scope = Some(InstallScope::User);
        p.packages[1].scope = Some(InstallScope::Global);
        let mut e = executor(&[]);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        let mut store = Store::default();
        let driver = Driver::default();
        let error = execute_machine_profile(
            &p,
            &plan,
            &options(RebootPolicy::Auto, false),
            &mut store,
            &mut e,
            &driver,
        )
        .unwrap_err();
        assert!(error.to_string().contains("resume run run-1 manually"));
        assert_eq!(store.status, Some(DscRunStatus::AwaitingReboot));
        assert_eq!(store.resume_scope, None);
        assert!(driver.events.borrow().is_empty());
    }

    #[test]
    fn resumed_interrupted_effect_conservatively_checkpoints_a_reboot() {
        let p = profile(vec![spec(
            "install",
            EnsureState::Present,
            RebootBehavior::None,
            &[],
        )]);
        let mut e = executor(&[]);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        let mut store = Store {
            plan: Some(plan),
            steps: [(
                PackageId::new("neotales/install").unwrap(),
                DscStepStatus::Running,
            )]
            .into(),
            ..Default::default()
        };
        e.actions
            .insert("install".into(), DscStepAction::AlreadyConverged);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        let outcome = execute_machine_profile(
            &p,
            &plan,
            &options(RebootPolicy::Defer, true),
            &mut store,
            &mut e,
            &Driver::default(),
        )
        .unwrap();
        assert!(matches!(
            outcome,
            DscExecutionOutcome::RebootRequired {
                remaining_steps: 0,
                ..
            }
        ));
        assert!(e.ran.borrow().is_empty());
    }

    #[test]
    fn never_continues_and_reports_reboot_recommended() {
        let p = profile(vec![
            spec(
                "restart",
                EnsureState::Present,
                RebootBehavior::Required,
                &[],
            ),
            spec(
                "after",
                EnsureState::Present,
                RebootBehavior::None,
                &["restart"],
            ),
        ]);
        let mut e = executor(&[]);
        let plan = plan_machine_profile(&p, &target(), &e).unwrap();
        let mut store = Store::default();
        let out = execute_machine_profile(
            &p,
            &plan,
            &options(RebootPolicy::Never, false),
            &mut store,
            &mut e,
            &Driver {
                pending: false,
                events: Rc::new(RefCell::new(vec![])),
                clears: Rc::new(RefCell::new(vec![])),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            out,
            DscExecutionOutcome::Converged {
                applied: 2,
                reboot_recommended: true,
                ..
            }
        ));
    }

    #[test]
    fn if_required_honors_os_pending_and_step_reboot_result() {
        for (pending, reports) in [(true, false), (false, true)] {
            let p = profile(vec![
                spec(
                    "maybe",
                    EnsureState::Present,
                    RebootBehavior::IfRequired,
                    &[],
                ),
                spec(
                    "after",
                    EnsureState::Present,
                    RebootBehavior::None,
                    &["maybe"],
                ),
            ]);
            let mut e = executor(&[]);
            e.reboot.insert("maybe".into(), reports);
            let plan = plan_machine_profile(&p, &target(), &e).unwrap();
            let mut store = Store::default();
            let out = execute_machine_profile(
                &p,
                &plan,
                &options(RebootPolicy::Defer, false),
                &mut store,
                &mut e,
                &Driver {
                    pending,
                    events: Rc::new(RefCell::new(vec![])),
                    clears: Rc::new(RefCell::new(vec![])),
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(matches!(out, DscExecutionOutcome::RebootRequired { .. }));
        }
    }

    #[test]
    fn platform_reboot_driver_uses_only_sandbox_marker() {
        let dir = tempdir().unwrap();
        let driver = vaelget_installer::PlatformRebootDriver {
            sandboxed: true,
            sandbox_dir: Some(dir.path().to_path_buf()),
        };
        let command = vec!["resume".to_string(), "--run".to_string()];
        assert_eq!(
            driver
                .schedule_resume_on_boot("test-run", &command, InstallScope::User)
                .unwrap(),
            Some("sandbox:test-run".into())
        );
        let marker = dir.path().join("resume-test-run.json");
        assert_eq!(
            fs::read(&marker).unwrap(),
            serde_json::to_vec(&command).unwrap()
        );
        driver
            .clear_resume_on_boot("test-run", InstallScope::User)
            .unwrap();
        assert!(!marker.exists());
        assert!(!driver.os_reboot_pending());
        driver.trigger_reboot("test").unwrap();
    }

    #[test]
    fn plan_with_default_scope_resolves_provider_scopes_and_preserves_sha() {
        use vaelget_core::ProviderId;
        use vaelget_installer::plan_machine_profile_with_default_scope;
        let mut apt = spec("apt-pkg", EnsureState::Present, RebootBehavior::None, &[]);
        apt.source = DesiredPackageSource::Ospm {
            provider: ProviderId::new("apt").unwrap(),
            package: "curl".into(),
        };
        let mut cargo = spec("cargo-pkg", EnsureState::Present, RebootBehavior::None, &[]);
        cargo.source = DesiredPackageSource::Ospm {
            provider: ProviderId::new("cargo").unwrap(),
            package: "rg".into(),
        };
        let p = profile(vec![apt, cargo]);
        let e = executor(&[]);
        // Default Project: apt forced to Global, cargo honors Project.
        let plan =
            plan_machine_profile_with_default_scope(&p, &target(), InstallScope::Project, &e)
                .unwrap();
        let scope_of = |id: &str| {
            plan.steps()
                .iter()
                .find(|s| s.id.name() == id)
                .unwrap()
                .scope
        };
        assert_eq!(scope_of("apt-pkg"), InstallScope::Global);
        assert_eq!(scope_of("cargo-pkg"), InstallScope::Project);

        // plan_machine_profile delegates with profile.defaults.scope (User):
        // identical profile_sha256 to explicit planning with that scope.
        let via_default = plan_machine_profile(&p, &target(), &e).unwrap();
        let via_explicit =
            plan_machine_profile_with_default_scope(&p, &target(), p.defaults.scope, &e).unwrap();
        assert_eq!(via_default.profile_sha256(), via_explicit.profile_sha256());
        assert_eq!(scope_of("cargo-pkg"), InstallScope::Project); // from earlier plan
        assert_eq!(
            via_default
                .steps()
                .iter()
                .find(|s| s.id.name() == "cargo-pkg")
                .unwrap()
                .scope,
            InstallScope::User
        );

        // Explicit invalid scope fails planning closed.
        let mut bad = spec("bad", EnsureState::Present, RebootBehavior::None, &[]);
        bad.source = DesiredPackageSource::Ospm {
            provider: ProviderId::new("apt").unwrap(),
            package: "curl".into(),
        };
        bad.scope = Some(InstallScope::User);
        let bad_profile = profile(vec![bad]);
        assert!(plan_machine_profile(&bad_profile, &target(), &e).is_err());
    }
}

struct FailingRemoveJournal {
    inner: MemoryJournal,
    slot: std::path::PathBuf,
}

impl InstallJournal for FailingRemoveJournal {
    fn get_installed(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> vaelget_core::Outcome<Option<vaelget_core::InstalledPackage>> {
        self.inner.get_installed(id, scope)
    }
    fn get_artifacts(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> vaelget_core::Outcome<Vec<vaelget_core::InstalledArtifact>> {
        self.inner.get_artifacts(id, scope)
    }
    fn record_install(
        &mut self,
        package: &vaelget_core::InstalledPackage,
        artifacts: &[vaelget_core::InstalledArtifact],
    ) -> vaelget_core::Outcome<()> {
        self.inner.record_install(package, artifacts)
    }
    fn remove_installed(&mut self, _: &PackageId, _: InstallScope) -> vaelget_core::Outcome<()> {
        let owners = self.slot.join(".vaelget-owners.json");
        if owners.exists() {
            fs::remove_file(&owners)?;
        }
        fs::create_dir_all(&owners)?;
        Err(vaelget_core::CoreError::Io(std::io::Error::other(
            "journal removal failed",
        )))
    }
    fn record_version(
        &mut self,
        version: &vaelget_core::InstalledVersion,
        artifacts: &[vaelget_core::InstalledArtifact],
    ) -> vaelget_core::Outcome<()> {
        self.inner.record_version(version, artifacts)
    }
    fn get_version(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> vaelget_core::Outcome<Option<vaelget_core::InstalledVersion>> {
        self.inner.get_version(id, version, scope)
    }
    fn list_versions(
        &self,
        id: Option<&PackageId>,
        scope: Option<InstallScope>,
    ) -> vaelget_core::Outcome<Vec<vaelget_core::InstalledVersion>> {
        self.inner.list_versions(id, scope)
    }
    fn get_version_artifacts(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> vaelget_core::Outcome<Vec<vaelget_core::InstalledArtifact>> {
        self.inner.get_version_artifacts(id, version, scope)
    }
    fn set_active_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> vaelget_core::Outcome<()> {
        self.inner.set_active_version(id, version, scope)
    }
    fn remove_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> vaelget_core::Outcome<()> {
        self.inner.remove_version(id, version, scope)
    }
}

#[test]
fn uninstall_reports_journal_and_owner_restore_failures() {
    use vaelget_installer::{
        UninstallOptions, prepare_binary, register_slot_owner, slot_owner_key,
        uninstall_package_with_options,
    };
    let tmp = tempdir().unwrap();
    let bases = PlatformEnvBases {
        home: Some(tmp.path().join("home")),
        ..Default::default()
    };
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let id = PackageId::new("neotales/dual-failure").unwrap();
    let scope = InstallScope::Project;
    let os = TargetOs::current();
    let slot = PlatformRoots::version_dir_with_project(
        scope,
        os,
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&project),
    )
    .unwrap();
    let roots = PlatformRoots::resolve_versioned_with_project(
        scope,
        os,
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&project),
    )
    .unwrap();
    let owner = slot_owner_key(scope, Some(&project)).unwrap();
    let source = tmp.path().join("source");
    let staging = tmp.path().join("staging");
    fs::write(&source, b"binary").unwrap();
    let prepared = prepare_binary(
        &BinaryInstall {
            path: &source,
            id: id.clone(),
            version: "1.0.0",
            bin_name: Some("tool"),
        },
        &staging,
        &PrepareOptions {
            scope,
            ..Default::default()
        },
    )
    .unwrap();
    let mut journal = FailingRemoveJournal {
        inner: MemoryJournal::default(),
        slot: slot.clone(),
    };
    let mut opts = prepared.install_options(false, false);
    opts.shared_slot_dir = Some(slot.clone());
    opts.shared_slot_owner = Some(owner.clone());
    execute_plan(&prepared.plan, &staging, &roots, &mut journal.inner, &opts).unwrap();
    register_slot_owner(&slot, "another-owner").unwrap();
    let err = uninstall_package_with_options(
        &id,
        scope,
        &mut journal,
        &UninstallOptions {
            shared_slot_owner: Some(owner),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        std::error::Error::source(&err)
            .unwrap()
            .to_string()
            .contains("journal removal failed")
    );
    match err {
        vaelget_core::CoreError::CompensationFailed {
            source,
            compensation,
        } => {
            assert!(source.to_string().contains("journal removal failed"));
            assert!(!compensation.to_string().is_empty());
        }
        other => panic!("expected compensation failure, got {other}"),
    }
}

#[test]
fn shared_slot_upgrade_preserves_other_owner_and_uninstall_cleans_private_artifacts() {
    use vaelget_installer::{
        UninstallOptions, prepare_binary, slot_owner_key, uninstall_package_with_options,
        upgrade_package,
    };

    let tmp = tempdir().unwrap();
    let bases = PlatformEnvBases {
        home: Some(tmp.path().join("home")),
        ..Default::default()
    };
    let project_a = tmp.path().join("project-a");
    let project_b = tmp.path().join("project-b");
    fs::create_dir_all(&project_a).unwrap();
    fs::create_dir_all(&project_b).unwrap();
    let id = PackageId::new("neotales/upgrade-shared").unwrap();
    let scope = InstallScope::Project;
    let os = TargetOs::current();
    let owner_a = slot_owner_key(scope, Some(&project_a)).unwrap();
    let owner_b = slot_owner_key(scope, Some(&project_b)).unwrap();
    let slot = |version| {
        PlatformRoots::version_dir_with_project(
            scope,
            os,
            &bases,
            &id,
            version,
            None,
            Some(&project_a),
        )
        .unwrap()
    };
    let roots = |version| {
        PlatformRoots::resolve_versioned_with_project(
            scope,
            os,
            &bases,
            &id,
            version,
            None,
            Some(&project_a),
        )
        .unwrap()
    };
    let source = tmp.path().join("source");
    let staging = tmp.path().join("staging");
    let prepare_opts = PrepareOptions {
        scope,
        ..Default::default()
    };
    fs::write(&source, b"old").unwrap();
    let old = prepare_binary(
        &BinaryInstall {
            path: &source,
            id: id.clone(),
            version: "1.0.0",
            bin_name: Some("tool"),
        },
        &staging,
        &prepare_opts,
    )
    .unwrap();
    let mut a = MemoryJournal::default();
    let mut b = MemoryJournal::default();
    for (journal, owner) in [(&mut a, &owner_a), (&mut b, &owner_b)] {
        let mut opts = old.install_options(false, false);
        opts.allow_identical_existing = true;
        opts.shared_slot_dir = Some(slot("1.0.0"));
        opts.shared_slot_owner = Some(owner.clone());
        execute_plan(&old.plan, &staging, &roots("1.0.0"), journal, &opts).unwrap();
    }
    fs::write(&source, b"new").unwrap();
    let new = prepare_binary(
        &BinaryInstall {
            path: &source,
            id: id.clone(),
            version: "2.0.0",
            bin_name: Some("tool"),
        },
        &staging,
        &prepare_opts,
    )
    .unwrap();
    let mut opts = new.install_options(false, false);
    opts.allow_identical_existing = true;
    opts.shared_slot_dir = Some(slot("2.0.0"));
    opts.shared_slot_owner = Some(owner_a.clone());
    upgrade_package(&new, &staging, &roots("2.0.0"), &mut a, &opts).unwrap();
    assert_eq!(fs::read(slot("1.0.0").join("bin/tool")).unwrap(), b"old");
    assert_eq!(fs::read(slot("2.0.0").join("bin/tool")).unwrap(), b"new");
    assert!(verify_package(&id, scope, &b).unwrap().is_ok());

    // Another journal owns the new slot, while A also owns an artifact outside it.
    let mut c = MemoryJournal::default();
    opts.shared_slot_owner = Some(owner_b.clone());
    execute_plan(&new.plan, &staging, &roots("2.0.0"), &mut c, &opts).unwrap();
    fs::write(&source, b"conflicting").unwrap();
    let conflicting = prepare_binary(
        &BinaryInstall {
            path: &source,
            id: id.clone(),
            version: "2.0.0",
            bin_name: Some("tool"),
        },
        &staging,
        &prepare_opts,
    )
    .unwrap();
    opts.shared_slot_owner = Some(owner_a.clone());
    assert!(upgrade_package(&conflicting, &staging, &roots("2.0.0"), &mut a, &opts).is_err());
    assert_eq!(fs::read(slot("2.0.0").join("bin/tool")).unwrap(), b"new");
    assert!(verify_package(&id, scope, &a).unwrap().is_ok());
    assert!(verify_package(&id, scope, &c).unwrap().is_ok());
    let private = tmp.path().join("private-artifact");
    fs::write(&private, b"private").unwrap();
    let mut artifacts = a.get_artifacts(&id, scope).unwrap();
    artifacts.push(vaelget_core::InstalledArtifact {
        seq: artifacts.len() as i64 + 1,
        kind: "file".into(),
        path: private.to_string_lossy().into_owned(),
        sha256: Some(sha256_hex(b"private")),
        metadata_json: "{}".into(),
    });
    let package = a.get_installed(&id, scope).unwrap().unwrap();
    a.record_install(&package, &artifacts).unwrap();
    let uninstall = |owner: String| UninstallOptions {
        shared_slot_owner: Some(owner),
        ..Default::default()
    };
    uninstall_package_with_options(&id, scope, &mut a, &uninstall(owner_a)).unwrap();
    assert!(!private.exists());
    assert!(a.get_installed(&id, scope).unwrap().is_none());
    assert_eq!(fs::read(slot("1.0.0").join("bin/tool")).unwrap(), b"old");
    assert_eq!(fs::read(slot("2.0.0").join("bin/tool")).unwrap(), b"new");
    assert!(verify_package(&id, scope, &c).unwrap().is_ok());
    uninstall_package_with_options(&id, scope, &mut b, &uninstall(owner_b.clone())).unwrap();
    uninstall_package_with_options(&id, scope, &mut c, &uninstall(owner_b)).unwrap();
    assert!(!slot("1.0.0").exists());
    assert!(!slot("2.0.0").exists());
}

#[cfg(unix)]
#[test]
fn shared_slot_install_rejects_symlink_owners_file() {
    use std::os::unix::fs::symlink;
    use vaelget_installer::install_binary_side_by_side_with_project;

    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let bases = PlatformEnvBases {
        home: Some(temp.path().join("home")),
        ..Default::default()
    };
    let id = PackageId::new("neotales/symlink-test").unwrap();
    let slot = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&project),
    )
    .unwrap();
    fs::create_dir_all(&slot).unwrap();
    let victim = temp.path().join("victim");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, slot.join(".vaelget-owners.json")).unwrap();
    let source = temp.path().join("tool");
    fs::write(&source, b"executable").unwrap();
    let mut journal = MemoryJournal::default();
    let result = install_binary_side_by_side_with_project(
        &BinaryInstall {
            path: &source,
            id: id.clone(),
            version: "1.0.0",
            bin_name: Some("tool"),
        },
        &bases,
        None,
        Some(&project),
        &mut journal,
        &PrepareOptions {
            scope: InstallScope::Project,
            ..Default::default()
        },
        false,
        false,
    );
    assert!(result.is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    assert!(!slot.join("bin/tool").exists());
    assert!(
        journal
            .get_version(&id, "1.0.0", InstallScope::Project)
            .unwrap()
            .is_none()
    );
}

#[test]
fn upgrade_cleans_stale_and_rolls_back_failure() {
    use vaelget_installer::{prepare_binary, upgrade_package};
    let tmp = tempdir().unwrap();
    let id = PackageId::new("neotales/upgrade-test").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &id,
        Some(&tmp.path().join("root")),
    )
    .unwrap();
    let source = tmp.path().join("tool");
    let staging = tmp.path().join("staging");
    fs::write(&source, b"v1").unwrap();
    let options = PrepareOptions::default();
    let mut old = prepare_binary(
        &BinaryInstall {
            path: &source,
            id: id.clone(),
            version: "1.0.0",
            bin_name: Some("tool"),
        },
        &staging,
        &options,
    )
    .unwrap();
    old.plan.actions.push(InstallAction::WriteFile {
        root: SafeRoot::Bin,
        dest: "stale".into(),
        content: "old".into(),
        executable: false,
        overwrite: false,
    });
    let mut store = MemoryJournal::new();
    execute_plan(
        &old.plan,
        &staging,
        &roots,
        &mut store,
        &old.install_options(false, true),
    )
    .unwrap();
    fs::write(&source, b"v2").unwrap();
    let mut new = prepare_binary(
        &BinaryInstall {
            path: &source,
            id: id.clone(),
            version: "2.0.0",
            bin_name: Some("tool"),
        },
        &staging,
        &options,
    )
    .unwrap();
    new.plan.actions.push(InstallAction::InstallBin {
        src: "missing".into(),
        name: Some("missing".into()),
    });
    assert!(
        upgrade_package(
            &new,
            &staging,
            &roots,
            &mut store,
            &new.install_options(false, true)
        )
        .is_err()
    );
    assert_eq!(
        fs::read(roots.get(SafeRoot::Bin).join("tool")).unwrap(),
        b"v1"
    );
    assert!(
        verify_package(&id, InstallScope::User, &store)
            .unwrap()
            .is_ok()
    );
    new.plan.actions.pop();
    let stale_dir = tmp.path().join("old-empty-dir");
    fs::create_dir(&stale_dir).unwrap();
    let mut old_artifacts = store.get_artifacts(&id, InstallScope::User).unwrap();
    old_artifacts.push(vaelget_core::InstalledArtifact {
        seq: old_artifacts.len() as i64 + 1,
        kind: "dir".into(),
        path: stale_dir.display().to_string(),
        sha256: None,
        metadata_json: String::new(),
    });
    let old_package = store
        .get_installed(&id, InstallScope::User)
        .unwrap()
        .unwrap();
    store.record_install(&old_package, &old_artifacts).unwrap();
    let before = store.clone();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            roots.get(SafeRoot::Bin).join("stale"),
            fs::Permissions::from_mode(0o641),
        )
        .unwrap();
    }
    let bad_dep = vaelget_core::InstalledDependency {
        package_id: "neotales/wrong-owner".into(),
        scope: InstallScope::User,
        dep_id: "neotales/other".into(),
        version_req: None,
        optional: false,
    };
    assert!(
        vaelget_installer::upgrade_package_with_metadata(
            &new,
            &staging,
            &roots,
            &mut store,
            &new.install_options(false, true),
            &[bad_dep],
            true,
        )
        .is_err()
    );
    assert_eq!(store, before);
    assert!(stale_dir.is_dir());
    assert_eq!(
        fs::read(roots.get(SafeRoot::Bin).join("stale")).unwrap(),
        b"old"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(roots.get(SafeRoot::Bin).join("stale"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o641
        );
    }
    let report = upgrade_package(
        &new,
        &staging,
        &roots,
        &mut store,
        &new.install_options(false, true),
    )
    .unwrap();
    assert!(report.removed_stale_artifacts > 0);
    assert!(!roots.get(SafeRoot::Bin).join("stale").exists());
    assert_eq!(
        fs::read(roots.get(SafeRoot::Bin).join("tool")).unwrap(),
        b"v2"
    );
    assert!(
        verify_package(&id, InstallScope::User, &store)
            .unwrap()
            .is_ok()
    );
}

#[cfg(feature = "script")]
#[test]
fn uninstall_script_checks_integrity_and_policy() {
    use vaelget_core::CoreError;
    use vaelget_installer::{UninstallOptions, uninstall_package_with_options};
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("pkg");
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::write(
        dir.join("scripts/remove.js"),
        "export function uninstall(vg) {}",
    )
    .unwrap();
    fs::write(dir.join("vpkg.toml"), "[package]\nid = \"neotales/script-test\"\nversion = \"1.0.0\"\n[install]\nuninstall_script = \"scripts/remove.js\"\n").unwrap();
    let id = PackageId::new("neotales/script-test").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::current(),
        &PlatformEnvBases::default(),
        &id,
        Some(&tmp.path().join("root")),
    )
    .unwrap();
    let mut store = MemoryJournal::new();
    install_package(
        PackageSource::ManifestFile(&dir.join("vpkg.toml")),
        &roots,
        &mut store,
        &PrepareOptions::default(),
        false,
        true,
    )
    .unwrap();
    let mut rec = store
        .get_uninstall_script(&id, InstallScope::User)
        .unwrap()
        .unwrap();
    assert!(
        uninstall_package_with_options(
            &id,
            InstallScope::User,
            &mut store,
            &UninstallOptions {
                deny_scripts: true,
                ..Default::default()
            }
        )
        .is_err()
    );
    rec.script_bytes.push(b' ');
    store.record_uninstall_script(&rec).unwrap();
    assert!(matches!(
        uninstall_package(&id, InstallScope::User, &mut store),
        Err(CoreError::ChecksumMismatch { .. })
    ));
    rec.script_bytes.pop();
    rec.helper_files_json.push(' ');
    store.record_uninstall_script(&rec).unwrap();
    assert!(matches!(
        uninstall_package(&id, InstallScope::User, &mut store),
        Err(CoreError::ChecksumMismatch { .. })
    ));
    rec.helper_files_json.pop();
    rec.manifest_toml.push(' ');
    store.record_uninstall_script(&rec).unwrap();
    assert!(matches!(
        uninstall_package(&id, InstallScope::User, &mut store),
        Err(CoreError::ChecksumMismatch { .. })
    ));
    rec.script_sha256 = vaelget_core::uninstall_bundle_sha256(
        &rec.script_rel_path,
        &rec.script_bytes,
        &rec.helper_files_json,
        &rec.manifest_toml,
    );
    store.record_uninstall_script(&rec).unwrap();
    assert!(matches!(
        uninstall_package(&id, InstallScope::User, &mut store),
        Err(CoreError::ChecksumMismatch { .. })
    ));
    rec.manifest_toml.pop();
    rec.script_sha256 = vaelget_core::uninstall_bundle_sha256(
        &rec.script_rel_path,
        &rec.script_bytes,
        &rec.helper_files_json,
        &rec.manifest_toml,
    );
    store.record_uninstall_script(&rec).unwrap();
    uninstall_package(&id, InstallScope::User, &mut store).unwrap();
}

#[cfg(feature = "script")]
#[test]
fn uninstall_rejects_sandbox_privileges_and_actions_without_roots() {
    use vaelget_installer::{UninstallOptions, uninstall_package_with_options};

    for (demands, script, sandboxed, expected) in [
        (
            "[demands]\nscript_modules = [\"vael:exec\"]\n",
            "export function uninstall(vg) {}",
            true,
            "privileged host script modules are forbidden in sandbox mode",
        ),
        (
            "",
            "export function uninstall(vg) { vg.mkdir('data', 'cleanup'); }",
            false,
            "unsupported uninstall script action",
        ),
    ] {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        fs::create_dir_all(dir.join("scripts")).unwrap();
        fs::write(dir.join("scripts/remove.js"), script).unwrap();
        fs::write(
            dir.join("vpkg.toml"),
            format!(
                "[package]\nid = \"neotales/script-policy-test\"\nversion = \"1.0.0\"\n{demands}[install]\nuninstall_script = \"scripts/remove.js\"\n"
            ),
        )
        .unwrap();
        let id = PackageId::new("neotales/script-policy-test").unwrap();
        let roots = PlatformRoots::resolve(
            InstallScope::User,
            TargetOs::current(),
            &PlatformEnvBases::default(),
            &id,
            Some(&tmp.path().join("root")),
        )
        .unwrap();
        let mut store = MemoryJournal::new();
        install_package(
            PackageSource::ManifestFile(&dir.join("vpkg.toml")),
            &roots,
            &mut store,
            &PrepareOptions::default(),
            false,
            true,
        )
        .unwrap();
        let err = if sandboxed {
            uninstall_package_with_options(
                &id,
                InstallScope::User,
                &mut store,
                &UninstallOptions {
                    sandboxed: true,
                    accepted_script_modules: ["vael:exec".to_owned()].into_iter().collect(),
                    ..Default::default()
                },
            )
        } else {
            uninstall_package(&id, InstallScope::User, &mut store)
        }
        .unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
        assert!(
            store
                .get_installed(&id, InstallScope::User)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn project_scope_install_side_by_side_and_strip_dir_from_path() {
    use vaelget_installer::{
        activate_version_with_project, install_binary_side_by_side_with_project,
        strip_dir_from_path, uninstall_version_with_project,
    };
    let tmp = tempdir().unwrap();
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let source = tmp.path().join("hello");
    fs::write(&source, b"hello").unwrap();
    let bases = PlatformEnvBases {
        home: Some(tmp.path().join("home")),
        ..Default::default()
    };
    let id = PackageId::new("neotales/hello").unwrap();
    let roots = PlatformRoots::resolve_with_project(
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        &id,
        None,
        Some(&project),
    )
    .unwrap();
    let mut journal = MemoryJournal::default();
    let opts = PrepareOptions {
        scope: InstallScope::Project,
        ..Default::default()
    };
    let spec = BinaryInstall {
        path: &source,
        id: id.clone(),
        version: "1.0.0",
        bin_name: None,
    };
    install_binary(&spec, &roots, &mut journal, &opts, false, false).unwrap();
    assert!(roots.get(SafeRoot::Bin).join("hello").is_file());
    uninstall_package(&id, InstallScope::Project, &mut journal).unwrap();
    assert!(!roots.get(SafeRoot::Bin).join("hello").exists());
    install_binary_side_by_side_with_project(
        &spec,
        &bases,
        None,
        Some(&project),
        &mut journal,
        &opts,
        true,
        false,
    )
    .unwrap();
    activate_version_with_project(
        &id,
        "1.0.0",
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        None,
        Some(&project),
        &mut journal,
    )
    .unwrap();
    let shims = PlatformRoots::shims_dir_with_project(
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        None,
        Some(&project),
    )
    .unwrap();
    let shim = shims.join(if cfg!(windows) { "hello.cmd" } else { "hello" });
    assert!(!shim.exists());
    assert!(!tmp.path().join("project/hello").exists());
    assert!(!tmp.path().join("home/.local/bin/hello").exists());
    assert!(
        !tmp.path()
            .join("home/.local/share/vael/shims/hello")
            .exists()
    );
    let unrelated = tmp.path().join("other");
    let path = std::env::join_paths([&unrelated, &shims]).unwrap();
    let stripped = strip_dir_from_path(&path.to_string_lossy(), &shims);
    assert_eq!(
        std::env::split_paths(&stripped).collect::<Vec<_>>(),
        vec![unrelated]
    );
    uninstall_version_with_project(
        &id,
        "1.0.0",
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        None,
        Some(&project),
        &mut journal,
    )
    .unwrap();
    assert!(!shim.exists());
}

#[test]
fn project_owners_reuse_shared_slot_and_last_uninstall_removes_it() {
    use vaelget_installer::{
        install_binary_side_by_side_with_project, uninstall_version_with_project,
    };

    let temp = tempdir().unwrap();
    let bases = PlatformEnvBases {
        home: Some(temp.path().join("home")),
        ..Default::default()
    };
    let project_a = temp.path().join("project-a");
    let project_b = temp.path().join("project-b");
    let project_c = temp.path().join("project-c");
    for project in [&project_a, &project_b, &project_c] {
        fs::create_dir_all(project).unwrap();
    }
    let source = temp.path().join("shared-bin");
    fs::write(&source, b"shared executable").unwrap();
    let id = PackageId::new("neotales/shared-tool").unwrap();
    let opts = PrepareOptions {
        scope: InstallScope::Project,
        ..Default::default()
    };
    let spec = BinaryInstall {
        path: &source,
        id: id.clone(),
        version: "1.0.0",
        bin_name: Some("shared-tool"),
    };
    let mut journal_a = MemoryJournal::default();
    let mut journal_b = MemoryJournal::default();
    install_binary_side_by_side_with_project(
        &spec,
        &bases,
        None,
        Some(&project_a),
        &mut journal_a,
        &opts,
        false,
        false,
    )
    .unwrap();
    install_binary_side_by_side_with_project(
        &spec,
        &bases,
        None,
        Some(&project_b),
        &mut journal_b,
        &opts,
        false,
        false,
    )
    .unwrap();

    let slot = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&project_a),
    )
    .unwrap();
    let binary = slot.join("bin/shared-tool");
    assert_eq!(fs::read(&binary).unwrap(), b"shared executable");
    fs::write(&binary, b"tampered").unwrap();
    let mut journal_c = MemoryJournal::default();
    assert!(
        install_binary_side_by_side_with_project(
            &spec,
            &bases,
            None,
            Some(&project_c),
            &mut journal_c,
            &opts,
            false,
            false,
        )
        .is_err()
    );
    fs::write(&binary, b"shared executable").unwrap();

    assert_eq!(
        uninstall_version_with_project(
            &id,
            "1.0.0",
            InstallScope::Project,
            TargetOs::current(),
            &bases,
            None,
            Some(&project_a),
            &mut journal_a,
        )
        .unwrap(),
        0
    );
    assert_eq!(fs::read(&binary).unwrap(), b"shared executable");
    uninstall_version_with_project(
        &id,
        "1.0.0",
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        None,
        Some(&project_b),
        &mut journal_b,
    )
    .unwrap();
    assert!(
        !slot.exists(),
        "slot remained: {:?}",
        fs::read_dir(&slot)
            .map(|entries| entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name())
                .collect::<Vec<_>>())
            .ok()
    );
}

#[test]
fn shared_active_project_version_uninstall_activates_previous_version() {
    use vaelget_installer::{
        install_binary_side_by_side_with_project, uninstall_version_with_project,
    };

    let temp = tempdir().unwrap();
    let bases = PlatformEnvBases {
        home: Some(temp.path().join("home")),
        ..Default::default()
    };
    let project_a = temp.path().join("project-a");
    let project_b = temp.path().join("project-b");
    fs::create_dir_all(&project_a).unwrap();
    fs::create_dir_all(&project_b).unwrap();
    let source = temp.path().join("tool");
    fs::write(&source, b"tool").unwrap();
    let id = PackageId::new("neotales/fallback-tool").unwrap();
    let opts = PrepareOptions {
        scope: InstallScope::Project,
        ..Default::default()
    };
    let mut a = MemoryJournal::default();
    let mut b = MemoryJournal::default();
    for version in ["1.0.0", "2.0.0"] {
        let spec = BinaryInstall {
            path: &source,
            id: id.clone(),
            version,
            bin_name: Some("fallback-tool"),
        };
        install_binary_side_by_side_with_project(
            &spec,
            &bases,
            None,
            Some(&project_a),
            &mut a,
            &opts,
            true,
            false,
        )
        .unwrap();
    }
    let spec = BinaryInstall {
        path: &source,
        id: id.clone(),
        version: "2.0.0",
        bin_name: Some("fallback-tool"),
    };
    install_binary_side_by_side_with_project(
        &spec,
        &bases,
        None,
        Some(&project_b),
        &mut b,
        &opts,
        true,
        false,
    )
    .unwrap();
    let slot = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        &id,
        "2.0.0",
        None,
        Some(&project_a),
    )
    .unwrap();
    let scope_artifact = temp.path().join("project-env-fragment");
    fs::write(&scope_artifact, b"project env").unwrap();
    let version_record = a
        .get_version(&id, "2.0.0", InstallScope::Project)
        .unwrap()
        .unwrap();
    let mut version_artifacts = a
        .get_version_artifacts(&id, "2.0.0", InstallScope::Project)
        .unwrap();
    version_artifacts.push(vaelget_core::InstalledArtifact {
        seq: version_artifacts.len() as i64 + 1,
        kind: "file".into(),
        path: scope_artifact.to_string_lossy().into_owned(),
        sha256: Some(sha256_hex(b"project env")),
        metadata_json: "{}".into(),
    });
    a.record_version(&version_record, &version_artifacts)
        .unwrap();
    uninstall_version_with_project(
        &id,
        "2.0.0",
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        None,
        Some(&project_a),
        &mut a,
    )
    .unwrap();
    assert!(!scope_artifact.exists());
    assert!(slot.join("bin/fallback-tool").is_file());
    assert!(
        a.get_version(&id, "1.0.0", InstallScope::Project)
            .unwrap()
            .unwrap()
            .active
    );
}

#[test]
fn shared_active_user_version_uninstall_activates_previous_version() {
    use vaelget_installer::{
        install_binary_side_by_side_with_project, uninstall_version_with_project,
    };
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let bases = PlatformEnvBases {
        home: Some(home.clone()),
        local_app_data: Some(home.join("AppData/Local")),
        user_profile: Some(home),
        ..Default::default()
    };
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let source = temp.path().join("tool");
    fs::write(&source, b"tool").unwrap();
    let id = PackageId::new("neotales/user-fallback-tool").unwrap();
    let mut user = MemoryJournal::default();
    let mut project_journal = MemoryJournal::default();
    for version in ["1.0.0", "2.0.0"] {
        let spec = BinaryInstall {
            path: &source,
            id: id.clone(),
            version,
            bin_name: Some("user-fallback-tool"),
        };
        install_binary_side_by_side_with_project(
            &spec,
            &bases,
            None,
            None,
            &mut user,
            &PrepareOptions::default(),
            true,
            false,
        )
        .unwrap();
    }
    let spec = BinaryInstall {
        path: &source,
        id: id.clone(),
        version: "2.0.0",
        bin_name: Some("user-fallback-tool"),
    };
    let opts = PrepareOptions {
        scope: InstallScope::Project,
        ..Default::default()
    };
    install_binary_side_by_side_with_project(
        &spec,
        &bases,
        None,
        Some(&project),
        &mut project_journal,
        &opts,
        true,
        false,
    )
    .unwrap();
    let slot = PlatformRoots::version_dir_with_project(
        InstallScope::User,
        TargetOs::current(),
        &bases,
        &id,
        "2.0.0",
        None,
        None,
    )
    .unwrap();
    uninstall_version_with_project(
        &id,
        "2.0.0",
        InstallScope::User,
        TargetOs::current(),
        &bases,
        None,
        None,
        &mut user,
    )
    .unwrap();
    assert!(slot.join("bin/user-fallback-tool").is_file());
    assert!(
        user.get_version(&id, "1.0.0", InstallScope::User)
            .unwrap()
            .unwrap()
            .active
    );
}

#[test]
fn project_version_move_preserves_old_slot_while_another_owner_remains() {
    use vaelget_installer::{
        install_binary_side_by_side_with_project, uninstall_version_with_project,
    };

    let temp = tempdir().unwrap();
    let bases = PlatformEnvBases {
        home: Some(temp.path().join("home")),
        ..Default::default()
    };
    let project_a = temp.path().join("project-a");
    let project_b = temp.path().join("project-b");
    fs::create_dir_all(&project_a).unwrap();
    fs::create_dir_all(&project_b).unwrap();
    let source = temp.path().join("tool");
    fs::write(&source, b"tool binary").unwrap();
    let id = PackageId::new("neotales/move-tool").unwrap();
    let opts = PrepareOptions {
        scope: InstallScope::Project,
        ..Default::default()
    };
    let mut journal_a = MemoryJournal::default();
    let mut journal_b = MemoryJournal::default();
    let version_1 = BinaryInstall {
        path: &source,
        id: id.clone(),
        version: "1.0.0",
        bin_name: Some("move-tool"),
    };
    let version_2 = BinaryInstall {
        path: &source,
        id: id.clone(),
        version: "2.0.0",
        bin_name: Some("move-tool"),
    };
    install_binary_side_by_side_with_project(
        &version_1,
        &bases,
        None,
        Some(&project_a),
        &mut journal_a,
        &opts,
        false,
        false,
    )
    .unwrap();
    install_binary_side_by_side_with_project(
        &version_1,
        &bases,
        None,
        Some(&project_b),
        &mut journal_b,
        &opts,
        false,
        false,
    )
    .unwrap();
    install_binary_side_by_side_with_project(
        &version_2,
        &bases,
        None,
        Some(&project_a),
        &mut journal_a,
        &opts,
        false,
        false,
    )
    .unwrap();

    let old_slot = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&project_a),
    )
    .unwrap();
    let old_binary = old_slot.join("bin/move-tool");
    uninstall_version_with_project(
        &id,
        "1.0.0",
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        None,
        Some(&project_a),
        &mut journal_a,
    )
    .unwrap();
    assert!(old_binary.is_file());
    uninstall_version_with_project(
        &id,
        "1.0.0",
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        None,
        Some(&project_b),
        &mut journal_b,
    )
    .unwrap();
    assert!(!old_slot.exists());
}

#[test]
fn installs_verifies_and_cleanly_uninstalls_all_artifact_types() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    let db_path = tmp.path().join("state.sqlite");

    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::create_dir_all(staging.join("fonts")).unwrap();
    fs::create_dir_all(staging.join("icons")).unwrap();
    fs::write(staging.join("bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(staging.join("fonts/Vael.ttf"), b"TTF-STUB").unwrap();
    fs::write(staging.join("icons/hello.svg"), b"<svg/>").unwrap();

    let pkg_id = PackageId::new("neotales/hello-app").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut store = StateStore::open(&db_path).unwrap();

    let all_demands = ManifestDemands {
        desktop_shortcuts: true,
        menu_entries: true,
        file_extensions: true,
        ..Default::default()
    };
    let plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "0.1.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: all_demands.clone(),
        actions: vec![
            InstallAction::CreateDir {
                root: SafeRoot::Data,
                path: "themes".into(),
            },
            InstallAction::InstallBin {
                src: "bin/hello".into(),
                name: None,
            },
            InstallAction::InstallFont {
                src: "fonts/Vael.ttf".into(),
                name: None,
            },
            InstallAction::InstallIcon {
                src: "icons/hello.svg".into(),
                name: "hello.svg".into(),
                size: Some("scalable".into()),
            },
            InstallAction::InstallDesktopIcon {
                name: "Hello App".into(),
                exec: "hello".into(),
                icon: Some("hello".into()),
                comment: Some("Demo".into()),
                categories: vec!["Utility".into()],
                terminal: false,
            },
            InstallAction::InstallMenuEntry {
                name: "Hello App".into(),
                exec: "hello".into(),
                icon: Some("hello".into()),
                comment: Some("Demo".into()),
                categories: vec!["Utility".into()],
                terminal: false,
                mime_types: vec!["application/x-hello".into()],
            },
            InstallAction::RegisterFileExtension {
                extension: ".vhello".into(),
                mime_type: "application/x-hello".into(),
                app_name: "Hello App".into(),
                exec: "hello".into(),
                icon: Some("hello".into()),
                description: Some("Hello File".into()),
            },
        ],
    };

    let report = execute_plan(
        &plan,
        &staging,
        &roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "0".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: all_demands,
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();
    assert!(!report.artifacts.is_empty());

    assert!(roots.get(SafeRoot::Bin).join("hello").is_file());
    assert!(roots.get(SafeRoot::Fonts).join("Vael.ttf").is_file());
    assert!(
        roots
            .get(SafeRoot::Menu)
            .join("p8-neotales-hello-app-hello-app.desktop")
            .is_file()
    );
    assert!(
        roots
            .get(SafeRoot::Mime)
            .join("p8-neotales-hello-app-vhello.xml")
            .is_file()
    );

    let v1 = verify_package(&pkg_id, InstallScope::User, &store).unwrap();
    assert!(v1.is_ok());

    fs::write(roots.get(SafeRoot::Fonts).join("Vael.ttf"), b"TAMPERED").unwrap();
    let v2 = verify_package(&pkg_id, InstallScope::User, &store).unwrap();
    assert!(!v2.is_ok());
    assert_eq!(v2.mismatched.len(), 1);

    let removed = uninstall_package(&pkg_id, InstallScope::User, &mut store).unwrap();
    assert!(removed >= 6);
    assert!(!roots.get(SafeRoot::Bin).join("hello").exists());
    assert!(!roots.get(SafeRoot::Fonts).join("Vael.ttf").exists());
}

#[cfg(feature = "archive-gzip")]
#[test]
fn external_download_verifies_sha256_before_extraction() {
    let tmp = tempdir().unwrap();
    let archive_path = tmp.path().join("tool.tar.gz");
    let staging = tmp.path().join("staging");

    let tar_gz_bytes = build_tar_gz(&[("tool-1.0/bin/demo", b"binary-content", 0o755)]);
    fs::write(&archive_path, &tar_gz_bytes).unwrap();
    let good_sha = sha256_hex(&tar_gz_bytes);

    let bad_source = ExternalSource {
        os: TargetOs::Linux,
        arch: TargetArch::X86_64,
        abi: None,
        url: Some(format!("file://{}", archive_path.display())),
        github: None,
        sha256: "f".repeat(64),
        blake3: None,
        format: ArchiveFormat::TarGz,
        strip_components: 1,
        members: vec![],
        verify_bin: Some("bin/demo".into()),
        allow_relative_symlinks: false,
    };
    assert!(fetch_and_extract_external(&bad_source, &staging, true).is_err());
    assert!(!staging.join("bin/demo").exists());

    let mut good_source = bad_source;
    good_source.sha256 = good_sha.clone();
    let actual_sha = fetch_and_extract_external(&good_source, &staging, true).unwrap();
    assert_eq!(actual_sha, good_sha);
    assert_eq!(
        fs::read(staging.join("bin/demo")).unwrap(),
        b"binary-content"
    );
}

#[cfg(feature = "archive-gzip")]
#[test]
fn nested_archive_tmp_chaining_permissions_services_and_registry_reverse_cleanly() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    let db_path = tmp.path().join("state.sqlite");

    fs::create_dir_all(&staging).unwrap();
    let nested_tgz = build_tar_gz(&[
        ("inner/bin/worker", b"#!/bin/sh\necho worker\n", 0o755),
        ("inner/assets/logo.txt", b"logo", 0o644),
    ]);
    fs::write(staging.join("payload.tar.gz"), &nested_tgz).unwrap();

    let pkg_id = PackageId::new("neotales/advanced-app").unwrap();
    let demands = ManifestDemands {
        tmp: true,
        folders: vec![FolderDemand {
            root: SafeRoot::Data,
            path: "vault".into(),
            allow_chmod: true,
            allow_acl: true,
            allow_extract: true,
        }],
        services: true,
        win_registry: vec![r"Software\NeoTales\Advanced".into()],
        ..Default::default()
    };

    // Test on Linux (systemd .service + .timer) and Windows (registry + Task Scheduler XML)
    let linux_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut store = StateStore::open(&db_path).unwrap();

    let linux_plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "0.2.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: demands.clone(),
        actions: vec![
            // Extract into ephemeral tmp, then install binary from tmp:
            InstallAction::ExtractArchive {
                src: "payload.tar.gz".into(),
                format: ArchiveFormat::TarGz,
                root: SafeRoot::Tmp,
                dest: ".".into(),
                strip_components: 1,
                members: vec![],
                sha256: Some(sha256_hex(&nested_tgz)),
                overwrite: false,
                allow_relative_symlinks: false,
            },
            InstallAction::InstallBin {
                src: "tmp:bin/worker".into(),
                name: Some("adv-worker".into()),
            },
            // Extract into demanded Data/vault, then lock down permissions to PrivateReadOnly (0o500/0o400)!
            InstallAction::ExtractArchive {
                src: "payload.tar.gz".into(),
                format: ArchiveFormat::TarGz,
                root: SafeRoot::Data,
                dest: "vault".into(),
                strip_components: 1,
                members: vec!["assets/logo.txt".into()],
                sha256: None,
                overwrite: false,
                allow_relative_symlinks: false,
            },
            InstallAction::SetPermissions {
                root: SafeRoot::Data,
                path: "vault".into(),
                preset: Some(PermissionPreset::PrivateReadOnly),
                unix_mode: None,
                windows_acl: None,
                recursive: true,
            },
            // Install systemd service + timer
            InstallAction::InstallService(ServiceSpec {
                name: "sync".into(),
                description: "Sync Worker".into(),
                exec: "bin:adv-worker".into(),
                args: vec!["--once".into()],
                working_dir: Some(SafeRoot::Data),
                env: BTreeMap::from([("VAEL_ENV".into(), "prod".into())]),
                trigger: ServiceTrigger::Interval { seconds: 300 },
                enable: true,
                start_now: false,
                os: None,
                arch: None,
            }),
        ],
    };

    execute_plan(
        &linux_plan,
        &staging,
        &linux_roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "1".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: demands.clone(),
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    assert!(linux_roots.get(SafeRoot::Bin).join("adv-worker").is_file());
    assert!(
        linux_roots
            .get(SafeRoot::Data)
            .join("vault/assets/logo.txt")
            .is_file()
    );
    assert!(
        linux_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-advanced-app-sync.service")
            .is_file()
    );
    assert!(
        linux_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-advanced-app-sync.timer")
            .is_file()
    );

    assert!(
        verify_package(&pkg_id, InstallScope::User, &store)
            .unwrap()
            .is_ok()
    );

    // Uninstall MUST succeed even though `vault` was marked PrivateReadOnly (0o500/0o400)!
    uninstall_package(&pkg_id, InstallScope::User, &mut store).unwrap();
    assert!(!linux_roots.get(SafeRoot::Bin).join("adv-worker").exists());
    assert!(!linux_roots.get(SafeRoot::Data).join("vault").exists());
    assert!(
        !linux_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-advanced-app-sync.service")
            .exists()
    );

    // Now test Windows registry snapshotting & restoration + Task Scheduler XML under sandbox.
    let win_sandbox = tmp.path().join("win-sandbox");
    let win_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Windows,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&win_sandbox),
    )
    .unwrap();

    // Pre-seed an existing registry value to verify exact restoration on uninstall!
    fs::create_dir_all(win_roots.get(SafeRoot::Registry)).unwrap();
    fs::write(
        win_roots.get(SafeRoot::Registry).join("registry.json"),
        r#"{
  "keys": {
    "HKCU\\Software\\NeoTales\\Advanced": {
      "ExistingKey": { "type": "string", "data": "original-val" }
    }
  }
}"#,
    )
    .unwrap();

    let win_plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "0.2.0".into(),
        target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: demands.clone(),
        actions: vec![
            InstallAction::SetRegistryValue {
                hive: RegistryHive::Hkcu,
                subkey: r"Software\NeoTales\Advanced".into(),
                name: "ExistingKey".into(),
                value: RegistryValueData::String("overwritten-val".into()),
                overwrite: true,
            },
            InstallAction::SetRegistryValue {
                hive: RegistryHive::Hkcu,
                subkey: r"Software\NeoTales\Advanced\NewSub".into(),
                name: "Port".into(),
                value: RegistryValueData::Dword(8080),
                overwrite: false,
            },
            InstallAction::InstallService(ServiceSpec {
                name: "sync".into(),
                description: "Sync Worker".into(),
                exec: "adv-worker".into(),
                args: vec![],
                working_dir: None,
                env: BTreeMap::new(),
                trigger: ServiceTrigger::Daily {
                    hour: 3,
                    minute: 30,
                },
                enable: true,
                start_now: false,
                os: None,
                arch: None,
            }),
        ],
    };

    execute_plan(
        &win_plan,
        &staging,
        &win_roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Windows,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "2".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands,
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    let reg_after_install =
        fs::read_to_string(win_roots.get(SafeRoot::Registry).join("registry.json")).unwrap();
    assert!(reg_after_install.contains("overwritten-val"));
    assert!(reg_after_install.contains("8080"));
    assert!(
        win_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-advanced-app-sync.xml")
            .is_file()
    );

    uninstall_package(&pkg_id, InstallScope::User, &mut store).unwrap();

    let reg_after_uninstall =
        fs::read_to_string(win_roots.get(SafeRoot::Registry).join("registry.json")).unwrap();
    assert!(reg_after_uninstall.contains("original-val"));
    assert!(!reg_after_uninstall.contains("overwritten-val"));
    assert!(!reg_after_uninstall.contains("NewSub"));
    assert!(
        !win_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-advanced-app-sync.xml")
            .exists()
    );
}

#[test]
fn rollback_restores_overwritten_files_instead_of_deleting_them() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    let db_path = tmp.path().join("state.sqlite");

    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("new.conf"), b"new-content").unwrap();

    let pkg_id = PackageId::new("neotales/rollback-test").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut store = StateStore::open(&db_path).unwrap();

    // Pre-existing user config file.
    fs::create_dir_all(roots.get(SafeRoot::Config)).unwrap();
    let user_cfg = roots.get(SafeRoot::Config).join("app.conf");
    fs::write(&user_cfg, b"precious-user-config").unwrap();

    // First action overwrites app.conf; second action fails due to missing staging file.
    let failing_plan = InstallPlan {
        package_id: pkg_id,
        version: "0.1.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![
            InstallAction::CopyFile {
                src: "new.conf".into(),
                root: SafeRoot::Config,
                dest: "app.conf".into(),
                executable: false,
                overwrite: true,
            },
            InstallAction::CopyFile {
                src: "does-not-exist.txt".into(),
                root: SafeRoot::Data,
                dest: "fail.txt".into(),
                executable: false,
                overwrite: false,
            },
        ],
    };

    assert!(
        execute_plan(
            &failing_plan,
            &staging,
            &roots,
            &mut store,
            &InstallOptions {
                scope: InstallScope::User,
                target_os: TargetOs::Linux,
                package_kind: "package".into(),
                source_label: "test".into(),
                manifest_sha256: "3".repeat(64),
                force_overwrite: false,
                sandboxed: true,
                demands: ManifestDemands::default(),
                features: FeatureFlags::default(),
                allow_identical_existing: false,
                shared_slot_dir: None,
                shared_slot_owner: None,
            },
        )
        .is_err()
    );

    assert_eq!(fs::read(&user_cfg).unwrap(), b"precious-user-config");
}

#[cfg(feature = "archive-gzip")]
fn build_tar_gz(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        for (path, data, mode) in files {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(*mode);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, *data).unwrap();
        }
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

#[test]
fn memory_journal_installs_verifies_and_uninstalls_manifest_file() {
    let tmp = tempdir().unwrap();
    let pkg_dir = tmp.path().join("standalone-pkg");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(pkg_dir.join("bin/hi"), b"#!/bin/sh\necho hi\n").unwrap();
    let manifest_path = pkg_dir.join("vpkg.toml");
    fs::write(
        &manifest_path,
        r#"
schema_version = 1

[package]
id = "neotales/standalone-hi"
name = "Standalone Hi"
version = "0.1.0"
kind = "package"

[[install.bins]]
src = "bin/hi"
"#,
    )
    .unwrap();

    let pkg_id = PackageId::new("neotales/standalone-hi").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        allow_file_urls: false,
        expected_sha256: None,
        ..Default::default()
    };

    let planned = plan_package(PackageSource::ManifestFile(&manifest_path), &opts).unwrap();
    assert_eq!(planned.plan.actions.len(), 1);

    let mut journal = MemoryJournal::new();
    let (compiled, report) = install_package(
        PackageSource::ManifestFile(&manifest_path),
        &roots,
        &mut journal,
        &opts,
        false,
        true,
    )
    .unwrap();
    assert_eq!(compiled.manifest.package.id, pkg_id);
    assert_eq!(report.package_id, "neotales/standalone-hi");
    assert_eq!(journal.list_installed(None).len(), 1);
    assert!(roots.get(SafeRoot::Bin).join("hi").is_file());

    let verify = verify_package(&pkg_id, InstallScope::User, &journal).unwrap();
    assert!(verify.is_ok());

    let removed = uninstall_package(&pkg_id, InstallScope::User, &mut journal).unwrap();
    assert!(removed >= 1);
    assert!(
        journal
            .get_installed(&pkg_id, InstallScope::User)
            .unwrap()
            .is_none()
    );
    assert!(!roots.get(SafeRoot::Bin).join("hi").exists());
}

#[cfg(all(feature = "vpkg", feature = "archive-gzip"))]
#[test]
fn installs_embedded_and_manifest_only_vpkg_bytes_with_memory_journal() {
    use vaelget_vpkg::VpkgBuilder;

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");

    // 1. Embedded .vpkg assembled in memory (vaelpack -> vaelhearth workflow)
    let embedded_toml = r#"
schema_version = 1

[package]
id = "neotales/hearth-embedded"
name = "Hearth Embedded"
version = "1.0.0"
kind = "package"

[[install.bins]]
src = "bin/hearth-tool"
"#;
    let mut emb_builder = VpkgBuilder::from_toml(embedded_toml).unwrap();
    emb_builder
        .add_bin("hearth-tool", b"#!/bin/sh\necho embedded\n".to_vec())
        .unwrap();
    let (emb_bytes, emb_meta) = emb_builder.build_bytes().unwrap();

    let emb_id = PackageId::new("neotales/hearth-embedded").unwrap();
    let emb_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &emb_id,
        Some(&sandbox),
    )
    .unwrap();
    let emb_opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        allow_file_urls: false,
        expected_sha256: Some(emb_meta.sha256.clone()),
        ..Default::default()
    };

    let mut journal = MemoryJournal::new();
    let (_, emb_report) = install_package(
        PackageSource::VpkgBytes {
            bytes: &emb_bytes,
            expected_sha256: None,
            label: "vaelhearth:memory",
        },
        &emb_roots,
        &mut journal,
        &emb_opts,
        false,
        true,
    )
    .unwrap();
    assert_eq!(emb_report.package_id, "neotales/hearth-embedded");
    assert!(emb_roots.get(SafeRoot::Bin).join("hearth-tool").is_file());
    assert!(
        verify_package(&emb_id, InstallScope::User, &journal)
            .unwrap()
            .is_ok()
    );
    uninstall_package(&emb_id, InstallScope::User, &mut journal).unwrap();
    assert!(!emb_roots.get(SafeRoot::Bin).join("hearth-tool").exists());

    // 2. Manifest-only external .vpkg assembled in memory backed by local tar.gz file:// URL
    let archive_path = tmp.path().join("ext.tar.gz");
    let archive_bytes = build_tar_gz(&[("ext/bin/tool", b"#!/bin/sh\necho ext\n", 0o755)]);
    fs::write(&archive_path, &archive_bytes).unwrap();
    let archive_sha = sha256_hex(&archive_bytes);
    let archive_url = format!(
        "file://{}{}",
        if cfg!(windows) { "/" } else { "" },
        archive_path.display().to_string().replace('\\', "/")
    );

    let ext_toml = format!(
        r#"
schema_version = 1

[package]
id = "neotales/hearth-external"
name = "Hearth External"
version = "0.2.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "{}"
format = "tar.gz"
strip_components = 1
sha256 = "{}"

[[install.bins]]
src = "bin/tool"
"#,
        archive_url, archive_sha
    );
    let (ext_bytes, ext_meta) = VpkgBuilder::from_toml(ext_toml)
        .unwrap()
        .build_bytes()
        .unwrap();

    let ext_id = PackageId::new("neotales/hearth-external").unwrap();
    let ext_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &ext_id,
        Some(&sandbox),
    )
    .unwrap();
    let ext_opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        allow_file_urls: true,
        expected_sha256: Some(ext_meta.sha256),
        ..Default::default()
    };

    let (ext_compiled, ext_report) = install_package(
        PackageSource::VpkgBytes {
            bytes: &ext_bytes,
            expected_sha256: None,
            label: "vaelhearth:ext",
        },
        &ext_roots,
        &mut journal,
        &ext_opts,
        false,
        true,
    )
    .unwrap();
    assert_eq!(
        ext_compiled.package_kind(),
        vaelget_manifest::PackageKind::External
    );
    assert_eq!(ext_report.package_id, "neotales/hearth-external");
    assert!(ext_roots.get(SafeRoot::Bin).join("tool").is_file());
    assert!(
        verify_package(&ext_id, InstallScope::User, &journal)
            .unwrap()
            .is_ok()
    );
    uninstall_package(&ext_id, InstallScope::User, &mut journal).unwrap();
    assert!(!ext_roots.get(SafeRoot::Bin).join("tool").exists());
}

#[test]
fn side_by_side_multi_version_installs_switch_shims_and_uninstall_cleanly() {
    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sbs-sandbox");
    let bases = PlatformEnvBases::default();

    let bin_v1 = tmp.path().join("mytool-v1");
    let bin_v2 = tmp.path().join("mytool-v2");
    fs::write(&bin_v1, b"#!/bin/sh\necho 1.0.0\n").unwrap();
    fs::write(&bin_v2, b"#!/bin/sh\necho 2.0.0\n").unwrap();

    let pkg_id = PackageId::new("neotales/mytool").unwrap();
    let opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        ..Default::default()
    };
    let mut journal = MemoryJournal::new();

    let r1 = install_binary_side_by_side(
        &BinaryInstall {
            path: &bin_v1,
            id: pkg_id.clone(),
            version: "1.0.0",
            bin_name: Some("mytool"),
        },
        &bases,
        Some(&sandbox),
        &mut journal,
        &opts,
        true,
        false,
    )
    .unwrap();
    assert!(r1.version.active);
    let shim_path = sandbox.join("user/bin/mytool");
    assert!(
        fs::read_to_string(&shim_path)
            .unwrap()
            .replace('\\', "/")
            .contains("neotales/mytool/1.0.0/bin/mytool")
    );

    // Install v2 side-by-side and activate it; v1 remains untouched on disk.
    let r2 = install_binary_side_by_side(
        &BinaryInstall {
            path: &bin_v2,
            id: pkg_id.clone(),
            version: "2.0.0",
            bin_name: Some("mytool"),
        },
        &bases,
        Some(&sandbox),
        &mut journal,
        &opts,
        true,
        false,
    )
    .unwrap();
    assert!(r2.version.active);
    assert!(
        sandbox
            .join("vael/installs/vpkg/neotales/mytool/1.0.0/bin/mytool")
            .is_file()
    );
    assert!(
        sandbox
            .join("vael/installs/vpkg/neotales/mytool/2.0.0/bin/mytool")
            .is_file()
    );
    assert!(
        fs::read_to_string(&shim_path)
            .unwrap()
            .replace('\\', "/")
            .contains("neotales/mytool/2.0.0/bin/mytool")
    );

    // Switch back to 1.0.0 cleanly via activate_version.
    let active = activate_version(
        &pkg_id,
        "1.0.0",
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        &mut journal,
    )
    .unwrap();
    assert!(active.active);
    assert!(
        fs::read_to_string(&shim_path)
            .unwrap()
            .replace('\\', "/")
            .contains("neotales/mytool/1.0.0/bin/mytool")
    );

    // Uninstalling active 1.0.0 automatically falls back to 2.0.0.
    uninstall_version(
        &pkg_id,
        "1.0.0",
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        &mut journal,
    )
    .unwrap();
    assert!(
        !sandbox
            .join("vael/installs/vpkg/neotales/mytool/1.0.0/bin/mytool")
            .exists()
    );
    assert!(
        fs::read_to_string(&shim_path)
            .unwrap()
            .replace('\\', "/")
            .contains("neotales/mytool/2.0.0/bin/mytool")
    );

    // Uninstalling final 2.0.0 removes shim cleanly.
    uninstall_version(
        &pkg_id,
        "2.0.0",
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        &mut journal,
    )
    .unwrap();
    assert!(!shim_path.exists());
    assert!(
        journal
            .list_versions(Some(&pkg_id), Some(InstallScope::User))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn installs_completions_man_env_extended_schedulers_and_machine_scope() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    let db_path = tmp.path().join("state.sqlite");

    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::create_dir_all(staging.join("comp")).unwrap();
    fs::create_dir_all(staging.join("man")).unwrap();
    fs::write(staging.join("bin/daemon.exe"), b"MZ-STUB").unwrap();
    fs::write(staging.join("bin/daemon"), b"#!/bin/sh\necho ok\n").unwrap();
    fs::write(staging.join("comp/_daemon"), b"#compdef daemon\n").unwrap();
    fs::write(staging.join("man/daemon.1"), b".TH DAEMON 1\n").unwrap();

    let pkg_id = PackageId::new("neotales/cross-svc").unwrap();
    let mut store = StateStore::open(&db_path).unwrap();

    let demands = ManifestDemands {
        services: true,
        env: true,
        machine: true,
        ..Default::default()
    };

    let plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::Global,
        demands: demands.clone(),
        actions: vec![
            InstallAction::InstallBin {
                src: "bin/daemon".into(),
                name: None,
            },
            InstallAction::InstallCompletion {
                src: "comp/_daemon".into(),
                shell: CompletionShell::Zsh,
                name: None,
            },
            InstallAction::InstallManPage {
                src: "man/daemon.1".into(),
                section: 1,
                name: None,
            },
            InstallAction::SetEnv {
                key: "CROSS_SVC_MODE".into(),
                value: Some("machine'quoted".into()),
                root: None,
                rel_path: None,
                op: vaelget_core::EnvVarOp::Set,
            },
            InstallAction::AddToPath {
                root: SafeRoot::Bin,
                rel_path: None,
            },
            InstallAction::InstallService(ServiceSpec {
                name: "weekly-job".into(),
                description: "Weekly Job".into(),
                exec: "daemon".into(),
                args: vec![],
                working_dir: None,
                env: BTreeMap::new(),
                trigger: ServiceTrigger::Weekly {
                    weekday: 3,
                    hour: 4,
                    minute: 30,
                },
                enable: true,
                start_now: false,
                os: None,
                arch: None,
            }),
            InstallAction::InstallService(ServiceSpec {
                name: "boot-job".into(),
                description: "Boot Job".into(),
                exec: "daemon".into(),
                args: vec![],
                working_dir: None,
                env: BTreeMap::new(),
                trigger: ServiceTrigger::OnBoot,
                enable: true,
                start_now: false,
                os: None,
                arch: None,
            }),
        ],
    };

    // demands.machine rejects User scope!
    let user_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    assert!(
        execute_plan(
            &plan,
            &staging,
            &user_roots,
            &mut store,
            &InstallOptions {
                scope: InstallScope::User,
                target_os: TargetOs::Linux,
                package_kind: "package".into(),
                source_label: "test".into(),
                manifest_sha256: "4".repeat(64),
                force_overwrite: false,
                sandboxed: true,
                demands: demands.clone(),
                features: FeatureFlags::default(),
                allow_identical_existing: false,
                shared_slot_dir: None,
                shared_slot_owner: None,
            },
        )
        .is_err()
    );

    // Machine (Global) scope succeeds cleanly!
    let machine_roots = PlatformRoots::resolve(
        InstallScope::Global,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    execute_plan(
        &plan,
        &staging,
        &machine_roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::Global,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "4".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: demands.clone(),
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    assert!(
        machine_roots
            .get(SafeRoot::Completions)
            .join("zsh/_daemon")
            .is_file()
    );
    assert!(
        machine_roots
            .get(SafeRoot::Man)
            .join("man1/daemon.1")
            .is_file()
    );
    let env_text = fs::read_to_string(
        machine_roots
            .get(SafeRoot::Env)
            .join("vaelget-p8-neotales-cross-svc.sh"),
    )
    .unwrap();
    assert!(env_text.contains("export CROSS_SVC_MODE='machine'\"'\"'quoted'"));
    let timer_text = fs::read_to_string(
        machine_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-cross-svc-weekly-job.timer"),
    )
    .unwrap();
    assert!(timer_text.contains("OnCalendar=Wed *-*-* 04:30:00"));
    let boot_svc_text = fs::read_to_string(
        machine_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-cross-svc-boot-job.service"),
    )
    .unwrap();
    assert!(boot_svc_text.contains("WantedBy=multi-user.target"));

    assert!(
        verify_package(&pkg_id, InstallScope::Global, &store)
            .unwrap()
            .is_ok()
    );
    uninstall_package(&pkg_id, InstallScope::Global, &mut store).unwrap();
    assert!(
        !machine_roots
            .get(SafeRoot::Env)
            .join("vaelget-p8-neotales-cross-svc.sh")
            .exists()
    );

    // Test single-binary direct install + Windows .exe / Task Scheduler UTF-8 Weekly XML.
    let bare_bin = tmp.path().join("simple");
    fs::write(&bare_bin, b"#!/bin/sh\necho simple\n").unwrap();
    let simple_id = PackageId::new("neotales/simple").unwrap();
    let simple_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Windows,
        &PlatformEnvBases::default(),
        &simple_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut mem = MemoryJournal::new();
    let win_opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
        ..Default::default()
    };
    install_binary(
        &BinaryInstall {
            path: &bare_bin,
            id: simple_id,
            version: "0.1.0",
            bin_name: None,
        },
        &simple_roots,
        &mut mem,
        &win_opts,
        false,
        true,
    )
    .unwrap();
    assert!(simple_roots.get(SafeRoot::Bin).join("simple").is_file());
    assert!(simple_roots.get(SafeRoot::Bin).join("simple.cmd").is_file());

    // Side-by-side manifest install using MemoryJournal with existing API.
    let sbs_manifest_dir = tmp.path().join("sbs-manifest");
    fs::create_dir_all(sbs_manifest_dir.join("bin")).unwrap();
    fs::write(sbs_manifest_dir.join("bin/hello"), b"hi").unwrap();
    fs::write(
        sbs_manifest_dir.join("vpkg.toml"),
        "[package]\nid = \"neotales/sbs-pkg\"\nversion = \"1.2.3\"\n[install]\nbin = \"bin/hello\"\n",
    )
    .unwrap();
    let sbs_rep = install_side_by_side(
        PackageSource::ManifestFile(&sbs_manifest_dir.join("vpkg.toml")),
        &PlatformEnvBases::default(),
        Some(&sandbox),
        &mut mem,
        &PrepareOptions::default(),
        true,
        false,
    )
    .unwrap();
    assert_eq!(sbs_rep.version.bins, vec!["hello"]);
}

#[test]
fn desktop_shortcut_executable_scheduled_task_mime_handler_and_process_kill() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::write(staging.join("bin/demoapp"), b"#!/bin/sh\necho demo\n").unwrap();

    let pkg_id = PackageId::new("neotales/desktop-demo").unwrap();
    let linux_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();

    let demands = ManifestDemands {
        scheduled_tasks: true,
        kill_processes: vec!["demoapp".into()],
        file_extensions: true,
        desktop_shortcuts: true,
        menu_entries: true,
        ..Default::default()
    };
    let plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: demands.clone(),
        actions: vec![
            InstallAction::KillProcess {
                name: "demoapp".into(),
                graceful_timeout_ms: 500,
                force: false,
            },
            InstallAction::InstallBin {
                src: "bin/demoapp".into(),
                name: None,
            },
            InstallAction::InstallDesktopIcon {
                name: "Demo App".into(),
                exec: "bin:demoapp".into(),
                icon: None,
                comment: Some("Launch Demo".into()),
                categories: vec!["Utility".into()],
                terminal: false,
            },
            InstallAction::RegisterFileExtension {
                extension: ".vdemo".into(),
                mime_type: "application/x-vdemo".into(),
                app_name: "Demo App".into(),
                exec: "bin:demoapp".into(),
                icon: None,
                description: Some("Demo Document".into()),
            },
            InstallAction::InstallScheduledTask(ServiceSpec {
                name: "nightly".into(),
                description: "Nightly Task".into(),
                exec: "bin:demoapp".into(),
                args: vec![],
                working_dir: None,
                env: BTreeMap::new(),
                trigger: ServiceTrigger::Daily {
                    hour: 2,
                    minute: 30,
                },
                enable: true,
                start_now: false,
                os: None,
                arch: None,
            }),
        ],
    };

    let mut store = MemoryJournal::new();
    execute_plan(
        &plan,
        &staging,
        &linux_roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "5".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: demands.clone(),
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    let desktop_path = linux_roots
        .get(SafeRoot::Desktop)
        .join("p8-neotales-desktop-demo-demo-app.desktop");
    let desktop_text = fs::read_to_string(&desktop_path).unwrap();
    let expected_exec = linux_roots.get(SafeRoot::Bin).join("demoapp");
    assert!(
        desktop_text.contains(expected_exec.to_string_lossy().as_ref()),
        "desktop Exec should resolve to installed SafeRoot::Bin path"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            fs::metadata(&desktop_path).unwrap().permissions().mode() & 0o111,
            0,
            "Linux desktop shortcut .desktop file must be executable"
        );
    }

    assert!(
        linux_roots
            .get(SafeRoot::Mime)
            .join("p8-neotales-desktop-demo-vdemo.xml")
            .is_file()
    );
    let handler_path = linux_roots
        .get(SafeRoot::Menu)
        .join("p8-neotales-desktop-demo-mime-vdemo.desktop");
    assert!(handler_path.is_file());
    assert!(
        fs::read_to_string(&handler_path)
            .unwrap()
            .contains("NoDisplay=true")
    );
    assert!(
        linux_roots
            .get(SafeRoot::Services)
            .join("vaelget-p8-neotales-desktop-demo-nightly.timer")
            .is_file()
    );

    assert!(
        verify_package(&pkg_id, InstallScope::User, &store)
            .unwrap()
            .is_ok()
    );

    // Live Linux process kill test against an isolated dummy child binary.
    #[cfg(target_os = "linux")]
    if let Some(sleep_bin) = ["/usr/bin/sleep", "/bin/sleep"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
    {
        let proc_copy = tmp.path().join("vgkilltest");
        assert!(
            std::process::Command::new("cp")
                .arg(sleep_bin)
                .arg(&proc_copy)
                .status()
                .unwrap()
                .success()
        );
        let mut child = std::process::Command::new(&proc_copy)
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let kill_rec =
            kill_matching_processes("vgkilltest", 2000, true, TargetOs::Linux, false).unwrap();
        let _ = child.wait();
        assert!(kill_rec.executed);
        assert!(kill_rec.matched_pids.contains(&pid));
        assert!(kill_rec.terminated_pids.contains(&pid));
    }

    uninstall_package(&pkg_id, InstallScope::User, &mut store).unwrap();
    assert!(!handler_path.exists());
    assert!(!desktop_path.exists());

    // macOS launcher uses POSIX single-quoting (neutralizes $, backticks, and single quotes).
    let mac_files = vaelget_installer::desktop::render_launcher_files_with_exec(
        &vaelget_installer::desktop::LauncherEntry {
            os: TargetOs::Macos,
            package_id: "neotales/mac-app",
            name: "Mac App",
            exec: "app",
            icon: None,
            comment: None,
            categories: &[],
            terminal: false,
            mime_types: &[],
        },
        "/tmp/dir with $HOME `id` and 'quote'/app",
        false,
    );
    let launcher_script = std::str::from_utf8(&mac_files[1].1).unwrap();
    assert!(
        launcher_script.contains("exec '/tmp/dir with $HOME `id` and '\\''quote'\\''/app' \"$@\"")
    );

    // External download host allowlist enforces allowed hosts & rejects embedded credentials.
    let hosts = vec!["github.com".to_owned()];
    assert!(
        vaelget_installer::download::validate_https_host(
            "https://objects.github.com/file.tar.gz",
            &hosts
        )
        .is_ok()
    );
    assert!(
        vaelget_installer::download::validate_https_host(
            "https://evil.example.com/file.tar.gz",
            &hosts
        )
        .is_err()
    );
    assert!(
        vaelget_installer::download::validate_https_host(
            "https://user:pass@github.com/file.tar.gz",
            &hosts
        )
        .is_err()
    );

    // Unix hardlink guard refuses set_permissions on files with nlink > 1.
    #[cfg(unix)]
    {
        let hl_dir = tmp.path().join("hardlink-perm");
        fs::create_dir_all(&hl_dir).unwrap();
        let file_a = hl_dir.join("a.txt");
        let file_b = hl_dir.join("b.txt");
        fs::write(&file_a, b"secret").unwrap();
        fs::hard_link(&file_a, &file_b).unwrap();
        let mut owned = std::collections::BTreeSet::new();
        owned.insert(hl_dir.clone());
        owned.insert(file_a.clone());
        assert!(
            vaelget_installer::permissions::apply_permissions(
                &vaelget_installer::permissions::PermissionRequest {
                    root: SafeRoot::Data,
                    root_dir: &hl_dir,
                    rel_path: "a.txt",
                    preset: Some(vaelget_manifest::PermissionPreset::Private),
                    unix_mode: None,
                    windows_acl: None,
                    recursive: false,
                },
                &owned,
            )
            .is_err()
        );
    }
}

#[test]
fn windows_shim_escapes_percent_and_strips_bat_and_exe_case_insensitively() {
    let tmp = tempdir().unwrap();
    let root_dir = tmp.path().join("sandbox-100%dir");
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let bin_exe = src_dir.join("TOOL.EXE");
    let bin_bat = src_dir.join("helper.BAT");
    fs::write(&bin_exe, b"exe").unwrap();
    fs::write(&bin_bat, b"@echo off\r\n").unwrap();

    let mut store = MemoryJournal::new();
    let bases = PlatformEnvBases::default();
    let opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
        ..Default::default()
    };

    install_binary_side_by_side(
        &BinaryInstall {
            path: &bin_exe,
            id: PackageId::new("neotales/win-tool").unwrap(),
            version: "1.0.0",
            bin_name: Some("TOOL.EXE"),
        },
        &bases,
        Some(&root_dir),
        &mut store,
        &opts,
        true,
        false,
    )
    .unwrap();
    install_binary_side_by_side(
        &BinaryInstall {
            path: &bin_bat,
            id: PackageId::new("neotales/win-helper").unwrap(),
            version: "1.0.0",
            bin_name: Some("helper.BAT"),
        },
        &bases,
        Some(&root_dir),
        &mut store,
        &opts,
        true,
        false,
    )
    .unwrap();

    let shims = PlatformRoots::shims_dir_with_project(
        InstallScope::User,
        TargetOs::Windows,
        &bases,
        Some(&root_dir),
        None,
    )
    .unwrap();
    let tool_cmd = shims.join("TOOL.cmd");
    let helper_cmd = shims.join("helper.cmd");
    assert!(tool_cmd.is_file());
    assert!(helper_cmd.is_file());
    let content = fs::read_to_string(&tool_cmd).unwrap();
    assert!(
        content.contains("sandbox-100%%dir"),
        "expected % escaped to %% in shim: {content}"
    );

    uninstall_version(
        &PackageId::new("neotales/win-tool").unwrap(),
        "1.0.0",
        InstallScope::User,
        TargetOs::Windows,
        &bases,
        Some(&root_dir),
        &mut store,
    )
    .unwrap();
    assert!(!tool_cmd.exists());
}

#[test]
fn project_scope_upgrade_removes_empty_old_version_slot_for_last_owner() {
    use vaelget_installer::{register_slot_owner, slot_owner_key, upgrade_package_with_metadata};

    let tmp = tempdir().unwrap();
    let shared_root = tmp.path().join("vael");
    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    let bases = PlatformEnvBases {
        xdg_data_home: Some(shared_root.clone()),
        local_app_data: Some(shared_root),
        ..Default::default()
    };
    let id = PackageId::new("neotales/shared-pkg").unwrap();
    let target = TargetTriple::current();

    let build_pkg = |version: &str| {
        let dir = tmp.path().join(format!("pkg-{version}"));
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/tool"), format!("#!/bin/sh\necho {version}\n")).unwrap();
        fs::write(
            dir.join("vpkg.toml"),
            format!(
                "schema_version = 1\n[package]\nid = \"neotales/shared-pkg\"\nversion = \"{version}\"\n[[install.bins]]\nsrc = \"bin/tool\"\n"
            ),
        )
        .unwrap();
        dir
    };

    let pkg_v1 = build_pkg("1.0.0");
    let pkg_v2 = build_pkg("1.1.0");
    let owner_a = slot_owner_key(InstallScope::Project, Some(&proj_a)).unwrap();
    let owner_b = slot_owner_key(InstallScope::Project, Some(&proj_b)).unwrap();

    let slot_v1 = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&proj_a),
    )
    .unwrap();
    let slot_v2 = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &id,
        "1.1.0",
        None,
        Some(&proj_a),
    )
    .unwrap();

    let stage1 = tempdir().unwrap();
    let prep1 = PrepareOptions {
        scope: InstallScope::Project,
        target: target.clone(),
        ..Default::default()
    };
    let compiled1 = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&pkg_v1.join("vpkg.toml")),
        stage1.path(),
        &prep1,
    )
    .unwrap();
    let roots1 = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&proj_a),
    )
    .unwrap();
    fs::create_dir_all(proj_a.join(".vael")).unwrap();
    let mut store = StateStore::open(proj_a.join(".vael/state.db")).unwrap();
    let mut iopts1 = compiled1.install_options(false, false);
    iopts1.allow_identical_existing = true;
    iopts1.shared_slot_dir = Some(slot_v1.clone());
    iopts1.shared_slot_owner = Some(owner_a.clone());
    vaelget_installer::execute_compiled_install(
        &compiled1,
        stage1.path(),
        &roots1,
        &mut store,
        &iopts1,
    )
    .unwrap();
    assert!(slot_v1.is_dir());

    // Simulate another project (`proj_b`) sharing `slot_v1`: upgrade in `proj_a` must keep `slot_v1`.
    register_slot_owner(&slot_v1, &owner_b).unwrap();

    let stage2 = tempdir().unwrap();
    let compiled2 = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&pkg_v2.join("vpkg.toml")),
        stage2.path(),
        &prep1,
    )
    .unwrap();
    let roots2 = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &id,
        "1.1.0",
        None,
        Some(&proj_a),
    )
    .unwrap();
    let mut iopts2 = compiled2.install_options(false, false);
    iopts2.allow_identical_existing = true;
    iopts2.shared_slot_dir = Some(slot_v2.clone());
    iopts2.shared_slot_owner = Some(owner_a.clone());
    upgrade_package_with_metadata(
        &compiled2,
        stage2.path(),
        &roots2,
        &mut store,
        &iopts2,
        &[],
        true,
    )
    .unwrap();
    assert!(slot_v2.is_dir());
    assert!(
        slot_v1.is_dir(),
        "slot_v1 must remain while proj_b still owns it"
    );

    // Now test single-owner project upgrade (`proj_c` alone): old slot must be removed completely.
    let proj_c = tmp.path().join("proj-c");
    fs::create_dir_all(&proj_c).unwrap();
    let single_id = PackageId::new("neotales/solo-pkg").unwrap();
    let solo_v1_src = tmp.path().join("solo-v1");
    let solo_v2_src = tmp.path().join("solo-v2");
    for (dir, ver) in [(&solo_v1_src, "1.0.0"), (&solo_v2_src, "1.1.0")] {
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/solo"), ver).unwrap();
        fs::write(
            dir.join("vpkg.toml"),
            format!(
                "schema_version = 1\n[package]\nid = \"neotales/solo-pkg\"\nversion = \"{ver}\"\n[[install.bins]]\nsrc = \"bin/solo\"\n"
            ),
        )
        .unwrap();
    }
    let owner_c = slot_owner_key(InstallScope::Project, Some(&proj_c)).unwrap();
    let solo_slot1 = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &single_id,
        "1.0.0",
        None,
        Some(&proj_c),
    )
    .unwrap();
    let solo_slot2 = PlatformRoots::version_dir_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &single_id,
        "1.1.0",
        None,
        Some(&proj_c),
    )
    .unwrap();
    fs::create_dir_all(proj_c.join(".vael")).unwrap();
    let mut store_c = StateStore::open(proj_c.join(".vael/state.db")).unwrap();

    let s1 = tempdir().unwrap();
    let c1 = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&solo_v1_src.join("vpkg.toml")),
        s1.path(),
        &prep1,
    )
    .unwrap();
    let r1 = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &single_id,
        "1.0.0",
        None,
        Some(&proj_c),
    )
    .unwrap();
    let mut o1 = c1.install_options(false, false);
    o1.allow_identical_existing = true;
    o1.shared_slot_dir = Some(solo_slot1.clone());
    o1.shared_slot_owner = Some(owner_c.clone());
    vaelget_installer::execute_compiled_install(&c1, s1.path(), &r1, &mut store_c, &o1).unwrap();
    assert!(solo_slot1.is_dir());

    let s2 = tempdir().unwrap();
    let c2 = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&solo_v2_src.join("vpkg.toml")),
        s2.path(),
        &prep1,
    )
    .unwrap();
    let r2 = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &single_id,
        "1.1.0",
        None,
        Some(&proj_c),
    )
    .unwrap();
    let mut o2 = c2.install_options(false, false);
    o2.allow_identical_existing = true;
    o2.shared_slot_dir = Some(solo_slot2.clone());
    o2.shared_slot_owner = Some(owner_c);
    upgrade_package_with_metadata(&c2, s2.path(), &r2, &mut store_c, &o2, &[], true).unwrap();

    assert!(solo_slot2.is_dir());
    assert!(
        !solo_slot1.exists(),
        "empty old slot {} should be removed when last owner upgrades",
        solo_slot1.display()
    );
}

#[test]
fn windows_extension_resolution_handles_exe_cmd_and_bat_without_double_shims() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("win-ext");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(src.join("bin/app.exe"), b"MZ-APP").unwrap();
    fs::write(src.join("bin/helper.cmd"), b"@echo off\r\necho helper\r\n").unwrap();
    fs::write(src.join("bin/legacy.bat"), b"@echo off\r\necho legacy\r\n").unwrap();
    fs::write(
        src.join("vpkg.toml"),
        r#"
[package]
id = "neotales/win-ext"
version = "1.0.0"

[demands]
services = true

[install]
bins = ["bin/app", "bin/helper", "bin/legacy"]

[[install.services]]
name = "legacy-svc"
description = "Legacy batch service"
exec = "bin:legacy"
enable = false
start_now = false
trigger = { kind = "interval", seconds = 300 }
"#,
    )
    .unwrap();

    let mut target = TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap();
    target.abi = None;
    let prep = PrepareOptions {
        scope: InstallScope::User,
        target: target.clone(),
        features: FeatureFlags::default(),
        ..PrepareOptions::default()
    };
    let staging = tempdir().unwrap();
    let compiled = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&src.join("vpkg.toml")),
        staging.path(),
        &prep,
    )
    .unwrap();
    let bases = PlatformEnvBases {
        home: Some(tmp.path().join("home")),
        local_app_data: Some(tmp.path().join("localappdata")),
        ..PlatformEnvBases::default()
    };
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Windows,
        &bases,
        &compiled.manifest.package.id,
        Some(&tmp.path().join("sandbox")),
    )
    .unwrap();
    let mut journal = MemoryJournal::default();
    let mut opts = compiled.install_options(false, true);
    opts.demands = compiled.manifest.demands.clone();
    vaelget_installer::execute_compiled_install(
        &compiled,
        staging.path(),
        &roots,
        &mut journal,
        &opts,
    )
    .unwrap();

    let bin_dir = roots.get(SafeRoot::Bin);
    assert!(bin_dir.join("app.exe").is_file());
    assert!(bin_dir.join("helper.cmd").is_file());
    assert!(bin_dir.join("legacy.bat").is_file());
    assert!(!bin_dir.join("helper.cmd.cmd").exists());
    assert!(!bin_dir.join("legacy.bat.cmd").exists());

    // Launcher & service resolution finds .exe/.cmd/.bat natively.
    assert_eq!(
        vaelget_installer::desktop::resolve_launcher_exec(&roots, "bin:helper", TargetOs::Windows),
        bin_dir.join("helper.cmd").to_string_lossy()
    );
    assert_eq!(
        vaelget_installer::desktop::resolve_launcher_exec(&roots, "bin:legacy", TargetOs::Windows),
        bin_dir.join("legacy.bat").to_string_lossy()
    );
}

#[test]
fn resolve_project_env_paths_returns_versioned_project_dirs_only() {
    use vaelget_core::{InstalledPackage, InstalledVersion};

    let sandbox = tempdir().unwrap();
    let project = tempdir().unwrap();
    let vael_home = sandbox.path().join("vael");
    let version_dir = vael_home.join("installs/vpkg/neotales/demo-tool/1.2.3");
    let inactive_dir = vael_home.join("installs/vpkg/neotales/demo-tool/0.9.0");

    let mut journal = MemoryJournal::default();
    journal
        .record_version(
            &InstalledVersion {
                id: "neotales/demo-tool".to_owned(),
                version: "1.2.3".to_owned(),
                scope: InstallScope::Project,
                kind: "package".to_owned(),
                source: "test".to_owned(),
                manifest_sha256: "0".repeat(64),
                install_dir: version_dir.to_string_lossy().into_owned(),
                bins: vec!["demo-tool".to_owned()],
                active: true,
                installed_at: "0".to_owned(),
            },
            &[],
        )
        .unwrap();
    journal
        .record_version(
            &InstalledVersion {
                id: "neotales/demo-tool".to_owned(),
                version: "0.9.0".to_owned(),
                scope: InstallScope::Project,
                kind: "package".to_owned(),
                source: "test".to_owned(),
                manifest_sha256: "0".repeat(64),
                install_dir: inactive_dir.to_string_lossy().into_owned(),
                bins: vec!["demo-tool".to_owned()],
                active: false,
                installed_at: "0".to_owned(),
            },
            &[],
        )
        .unwrap();
    // A user-scoped record must not leak into project paths.
    journal
        .record_install(
            &InstalledPackage {
                id: "neotales/user-tool".to_owned(),
                scope: InstallScope::User,
                version: "9.9.9".to_owned(),
                kind: "package".to_owned(),
                source: "test".to_owned(),
                manifest_sha256: "0".repeat(64),
                installed_at: "0".to_owned(),
            },
            &[],
        )
        .unwrap();

    let bases = PlatformEnvBases::default();
    let resolved = vaelget_installer::resolve_project_env_paths(
        &journal,
        TargetOs::Linux,
        &bases,
        Some(sandbox.path()),
        Some(project.path()),
    )
    .unwrap();

    assert_eq!(resolved.bin_dirs, vec![version_dir.join("bin")]);
    assert_eq!(resolved.env_dirs, vec![version_dir.join("env")]);
    assert!(
        resolved
            .bin_dirs
            .iter()
            .all(|d| !d.to_string_lossy().contains(".local/bin")),
        "project paths must never include ~/.local/bin: {:?}",
        resolved.bin_dirs
    );
}

#[test]
fn resolve_project_env_paths_rejects_outside_root_and_symlink_install_dirs() {
    use vaelget_core::InstalledVersion;

    let sandbox = tempdir().unwrap();
    let project = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let bases = PlatformEnvBases::default();
    let record = |install_dir: std::path::PathBuf| InstalledVersion {
        id: "neotales/demo-tool".to_owned(),
        version: "1.2.3".to_owned(),
        scope: InstallScope::Project,
        kind: "package".to_owned(),
        source: "test".to_owned(),
        manifest_sha256: "0".repeat(64),
        install_dir: install_dir.to_string_lossy().into_owned(),
        bins: vec!["demo-tool".to_owned()],
        active: true,
        installed_at: "0".to_owned(),
    };

    // Outside the canonical sandbox/store slot: fail closed.
    let mut journal = MemoryJournal::default();
    journal
        .record_version(&record(outside.path().join("evil")), &[])
        .unwrap();
    assert!(
        vaelget_installer::resolve_project_env_paths(
            &journal,
            TargetOs::Linux,
            &bases,
            Some(sandbox.path()),
            Some(project.path()),
        )
        .is_err()
    );

    // Canonical slot whose `bin` is a symlink escaping the store: fail closed.
    #[cfg(unix)]
    {
        let canonical = sandbox
            .path()
            .join("vael/installs/vpkg/neotales/demo-tool/1.2.3");
        fs::create_dir_all(&canonical).unwrap();
        std::os::unix::fs::symlink(outside.path(), canonical.join("bin")).unwrap();
        let mut journal = MemoryJournal::default();
        journal
            .record_version(&record(canonical.clone()), &[])
            .unwrap();
        assert!(
            vaelget_installer::resolve_project_env_paths(
                &journal,
                TargetOs::Linux,
                &bases,
                Some(sandbox.path()),
                Some(project.path()),
            )
            .is_err()
        );
        // Symlinked version slot itself also fails closed.
        fs::remove_dir_all(&canonical).unwrap();
        let link_parent = sandbox.path().join("vael/installs/vpkg/neotales/demo-tool");
        fs::create_dir_all(&link_parent).unwrap();
        std::os::unix::fs::symlink(outside.path(), link_parent.join("1.2.3")).unwrap();
        let mut journal = MemoryJournal::default();
        journal
            .record_version(&record(link_parent.join("1.2.3")), &[])
            .unwrap();
        assert!(
            vaelget_installer::resolve_project_env_paths(
                &journal,
                TargetOs::Linux,
                &bases,
                Some(sandbox.path()),
                Some(project.path()),
            )
            .is_err()
        );
    }
}

#[cfg(unix)]
#[test]
fn resolve_project_env_paths_rejects_intermediate_ancestor_symlink() {
    use vaelget_core::InstalledVersion;

    let sandbox = tempdir().unwrap();
    let project = tempdir().unwrap();
    let outside = tempdir().unwrap();
    // Outside tree mimics the canonical layout with ordinary directories.
    let outside_bin = outside.path().join("vpkg/neotales/demo-tool/1.2.3/bin");
    let outside_env = outside.path().join("vpkg/neotales/demo-tool/1.2.3/env");
    fs::create_dir_all(&outside_bin).unwrap();
    fs::create_dir_all(&outside_env).unwrap();
    // Intermediate ancestor `<sandbox>/vael/installs/vpkg` is a symlink.
    let installs = sandbox.path().join("vael/installs");
    fs::create_dir_all(&installs).unwrap();
    std::os::unix::fs::symlink(outside.path().join("vpkg"), installs.join("vpkg")).unwrap();

    let canonical = sandbox
        .path()
        .join("vael/installs/vpkg/neotales/demo-tool/1.2.3");
    let mut journal = MemoryJournal::default();
    journal
        .record_version(
            &InstalledVersion {
                id: "neotales/demo-tool".to_owned(),
                version: "1.2.3".to_owned(),
                scope: InstallScope::Project,
                kind: "package".to_owned(),
                source: "test".to_owned(),
                manifest_sha256: "0".repeat(64),
                install_dir: canonical.to_string_lossy().into_owned(),
                bins: vec!["demo-tool".to_owned()],
                active: true,
                installed_at: "0".to_owned(),
            },
            &[],
        )
        .unwrap();
    assert!(
        vaelget_installer::resolve_project_env_paths(
            &journal,
            TargetOs::Linux,
            &PlatformEnvBases::default(),
            Some(sandbox.path()),
            Some(project.path()),
        )
        .is_err(),
        "intermediate ancestor symlink must fail closed"
    );
}

#[cfg(unix)]
#[test]
fn resolve_project_env_paths_rejects_installed_fallback_version_symlink() {
    use vaelget_core::InstalledPackage;

    let sandbox = tempdir().unwrap();
    let project = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let outside_bin = outside.path().join("neotales/demo-tool/1.2.3/bin");
    let outside_env = outside.path().join("neotales/demo-tool/1.2.3/env");
    fs::create_dir_all(&outside_bin).unwrap();
    fs::create_dir_all(&outside_env).unwrap();
    // `<id>/<version>` itself is a symlink; only reachable via the
    // installed-package fallback (no version record is registered).
    let id_dir = sandbox.path().join("vael/installs/vpkg/neotales/demo-tool");
    fs::create_dir_all(&id_dir).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("neotales/demo-tool/1.2.3"),
        id_dir.join("1.2.3"),
    )
    .unwrap();

    let mut journal = MemoryJournal::default();
    journal
        .record_install(
            &InstalledPackage {
                id: "neotales/demo-tool".to_owned(),
                scope: InstallScope::Project,
                version: "1.2.3".to_owned(),
                kind: "package".to_owned(),
                source: "test".to_owned(),
                manifest_sha256: "0".repeat(64),
                installed_at: "0".to_owned(),
            },
            &[],
        )
        .unwrap();
    assert!(
        vaelget_installer::resolve_project_env_paths(
            &journal,
            TargetOs::Linux,
            &PlatformEnvBases::default(),
            Some(sandbox.path()),
            Some(project.path()),
        )
        .is_err(),
        "installed-package fallback version symlink must fail closed"
    );
}

#[test]
fn project_upgrade_preserves_sibling_version_empty_managed_dirs() {
    use vaelget_installer::upgrade_package_with_metadata;

    let tmp = tempdir().unwrap();
    let shared_root = tmp.path().join("vael");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    let bases = PlatformEnvBases {
        xdg_data_home: Some(shared_root.clone()),
        local_app_data: Some(shared_root),
        ..Default::default()
    };
    let id = PackageId::new("neotales/solo-pkg").unwrap();
    let target = TargetTriple::current();
    let build_pkg = |version: &str| {
        let dir = tmp.path().join(format!("pkg-{version}"));
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/solo"), version.as_bytes()).unwrap();
        fs::write(
            dir.join("vpkg.toml"),
            format!(
                "schema_version = 1\n[package]\nid = \"neotales/solo-pkg\"\nversion = \"{version}\"\n[[install.bins]]\nsrc = \"bin/solo\"\n"
            ),
        )
        .unwrap();
        dir
    };
    let prep = PrepareOptions {
        scope: InstallScope::Project,
        target: target.clone(),
        ..Default::default()
    };
    let owner = slot_owner_key_for_test(&proj);
    let slot = |version: &str| {
        PlatformRoots::version_dir_with_project(
            InstallScope::Project,
            target.os,
            &bases,
            &id,
            version,
            None,
            Some(&proj),
        )
        .unwrap()
    };
    let slot_v1 = slot("1.0.0");
    let slot_v2 = slot("1.1.0");
    let sibling_slot = slot("0.9.0");

    fs::create_dir_all(proj.join(".vael")).unwrap();
    let mut store = StateStore::open(proj.join(".vael/state.db")).unwrap();
    let s1 = tempdir().unwrap();
    let c1 = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&build_pkg("1.0.0").join("vpkg.toml")),
        s1.path(),
        &prep,
    )
    .unwrap();
    let r1 = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &id,
        "1.0.0",
        None,
        Some(&proj),
    )
    .unwrap();
    let mut o1 = c1.install_options(false, false);
    o1.allow_identical_existing = true;
    o1.shared_slot_dir = Some(slot_v1.clone());
    o1.shared_slot_owner = Some(owner.clone());
    vaelget_installer::execute_compiled_install(&c1, s1.path(), &r1, &mut store, &o1).unwrap();

    // Sibling version slot (neither old nor new) with empty managed dirs.
    let sibling_env = sibling_slot.join("env");
    let sibling_config = sibling_slot.join("config");
    fs::create_dir_all(&sibling_env).unwrap();
    fs::create_dir_all(&sibling_config).unwrap();

    let s2 = tempdir().unwrap();
    let c2 = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&build_pkg("1.1.0").join("vpkg.toml")),
        s2.path(),
        &prep,
    )
    .unwrap();
    let r2 = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        target.os,
        &bases,
        &id,
        "1.1.0",
        None,
        Some(&proj),
    )
    .unwrap();
    let mut o2 = c2.install_options(false, false);
    o2.allow_identical_existing = true;
    o2.shared_slot_dir = Some(slot_v2.clone());
    o2.shared_slot_owner = Some(owner);
    upgrade_package_with_metadata(&c2, s2.path(), &r2, &mut store, &o2, &[], true).unwrap();

    assert!(slot_v2.is_dir());
    assert!(!slot_v1.exists(), "old slot should be removed on upgrade");
    assert!(
        sibling_env.is_dir(),
        "sibling version empty env/ must survive upgrade cleanup"
    );
    assert!(
        sibling_config.is_dir(),
        "sibling version empty config/ must survive upgrade cleanup"
    );
}

fn slot_owner_key_for_test(project: &std::path::Path) -> String {
    vaelget_installer::slot_owner_key(InstallScope::Project, Some(project)).unwrap()
}

#[test]
fn uninstalling_one_project_version_preserves_sibling_empty_managed_dirs() {
    use vaelget_installer::{
        install_binary_side_by_side_with_project, uninstall_version_with_project,
    };

    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let sandbox = temp.path().join("sandbox");
    let bases = PlatformEnvBases::default();
    let source = temp.path().join("tool-bin");
    fs::write(&source, b"#!/bin/sh\necho hi\n").unwrap();
    let id = PackageId::new("neotales/sibling-tool").unwrap();
    let opts = PrepareOptions {
        scope: InstallScope::Project,
        ..Default::default()
    };
    let mut journal = MemoryJournal::default();
    for version in ["1.0.0", "2.0.0"] {
        install_binary_side_by_side_with_project(
            &BinaryInstall {
                path: &source,
                id: id.clone(),
                version,
                bin_name: Some("sibling-tool"),
            },
            &bases,
            Some(&sandbox),
            Some(&project),
            &mut journal,
            &opts,
            true,
            false,
        )
        .unwrap();
    }
    let sibling_dir = sandbox.join("vael/installs/vpkg/neotales/sibling-tool/2.0.0");
    let sibling_env = sibling_dir.join("env");
    fs::create_dir_all(&sibling_env).unwrap();
    let sibling_config = sibling_dir.join("config");
    fs::create_dir_all(&sibling_config).unwrap();

    uninstall_version_with_project(
        &id,
        "1.0.0",
        InstallScope::Project,
        TargetOs::current(),
        &bases,
        Some(&sandbox),
        Some(&project),
        &mut journal,
    )
    .unwrap();

    assert!(
        sibling_env.is_dir(),
        "sibling version empty env/ must remain intact"
    );
    assert!(sibling_config.is_dir());
    assert!(sibling_dir.join("bin/sibling-tool").is_file());
    assert!(
        !sandbox
            .join("vael/installs/vpkg/neotales/sibling-tool/1.0.0")
            .exists()
    );
}

/// Exercise both APIs for ordinary, missing, oversized, and unsafe entries.
#[cfg(any(unix, windows))]
#[test]
fn confined_list_and_read_from_anchor_round_trip_and_fail_closed() {
    use std::path::Path;
    use vaelget_installer::safety::{
        list_dir_filenames_confined, list_dir_filenames_confined_from_anchor,
        read_regular_file_confined, read_regular_file_confined_from_anchor,
    };

    let temp = tempdir().unwrap();
    let anchor = temp.path().join("anchor");
    let dir = anchor.join("nested").join("env");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.env"), b"KEY=value\n").unwrap();
    fs::write(dir.join("b.json"), b"[]").unwrap();
    fs::create_dir(dir.join("subdir")).unwrap();

    for anchored in [false, true] {
        let list = |path: &Path| {
            if anchored {
                list_dir_filenames_confined_from_anchor(&anchor, path)
            } else {
                list_dir_filenames_confined(path)
            }
        };
        let read = |path: &Path, name, limit| {
            if anchored {
                read_regular_file_confined_from_anchor(&anchor, path, name, limit)
            } else {
                read_regular_file_confined(path, name, limit)
            }
        };
        let mut names = list(&dir).unwrap().unwrap();
        names.sort();
        assert_eq!(names, ["a.env", "b.json", "subdir"]);
        assert_eq!(
            read(&dir, "a.env", b"KEY=value\n".len())
                .unwrap()
                .as_deref(),
            Some(b"KEY=value\n".as_slice())
        );
        assert_eq!(
            read(&dir, "b.json", 1024).unwrap().as_deref(),
            Some(b"[]".as_slice())
        );
        assert!(read(&dir, "a.env", b"KEY=value\n".len() - 1).is_err());
        assert!(read(&dir, "b.json", 0).is_err());
        assert!(read(&dir, "subdir", 1024).is_err());
        assert_eq!(read(&dir, "missing.env", 1024).unwrap(), None);
        let missing_dir = anchor.join("missing").join("env");
        assert_eq!(list(&missing_dir).unwrap(), None);
        assert_eq!(read(&missing_dir, "a.env", 1024).unwrap(), None);
        for bad in [
            "",
            ".",
            "..",
            "../escape",
            "nested/a.env",
            "a.env/extra",
            "a.env/",
        ] {
            assert!(
                read(&dir, bad, 1024).is_err(),
                "filename {bad:?} must be refused"
            );
        }
        #[cfg(windows)]
        for bad in [
            "..\\escape",
            "nested\\a.env",
            "\\a.env",
            "a.env:stream",
            "a.env.",
        ] {
            assert!(
                read(&dir, bad, 1024).is_err(),
                "filename {bad:?} must be refused"
            );
        }
    }
    // Portable containment: a directory outside the anchor is refused
    // lexically by anchor verification before any listing or reading.
    let outside = temp.path().join("outside").join("env");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.env"), b"SECRET=1\n").unwrap();
    for escaped in [
        outside,
        anchor.join("../outside/env"),
        Path::new("relative/env").into(),
    ] {
        assert!(list_dir_filenames_confined_from_anchor(&anchor, &escaped).is_err());
        assert!(
            read_regular_file_confined_from_anchor(&anchor, &escaped, "secret.env", 1024).is_err()
        );
    }
    // The anchor itself may be the directory.
    assert!(
        list_dir_filenames_confined_from_anchor(&dir, &dir)
            .unwrap()
            .is_some()
    );
}

/// Unix: a symlinked directory component at or below the anchor, and a
/// symlinked file inside an otherwise real directory, are both refused, and
/// listing never leaks the target's contents through the link.
#[cfg(unix)]
#[test]
fn confined_list_and_read_reject_symlinks_from_anchor() {
    use std::os::unix::fs::symlink;
    use vaelget_installer::safety::{
        list_dir_filenames_confined, list_dir_filenames_confined_from_anchor,
        read_regular_file_confined, read_regular_file_confined_from_anchor,
        verify_no_symlinks_from_anchor,
    };

    let temp = tempdir().unwrap();
    let anchor = temp.path().join("anchor");
    let real = anchor.join("real").join("env");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("good.env"), b"KEY=value\n").unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.env"), b"SECRET=1\n").unwrap();

    // Symlinked directory at the top of the anchored path.
    let link = anchor.join("link");
    symlink(anchor.join("real"), &link).unwrap();
    let linked_dir = link.join("env");
    assert!(verify_no_symlinks_from_anchor(&anchor, &linked_dir).is_err());
    assert!(list_dir_filenames_confined(&linked_dir).is_err());
    assert!(read_regular_file_confined(&linked_dir, "good.env", 1024).is_err());

    // Symlinked intermediate directory below a real anchored directory.
    let mid = anchor.join("mid");
    fs::create_dir_all(&mid).unwrap();
    symlink(&real, mid.join("env_link")).unwrap();
    let via_mid = mid.join("env_link");
    assert!(verify_no_symlinks_from_anchor(&anchor, &via_mid).is_err());
    assert!(list_dir_filenames_confined(&via_mid).is_err());
    assert!(read_regular_file_confined(&via_mid, "good.env", 1024).is_err());

    // Symlinked anchor itself.
    let anchor_link = temp.path().join("anchor-link");
    symlink(&anchor, &anchor_link).unwrap();
    assert!(verify_no_symlinks_from_anchor(&anchor_link, &anchor_link.join("real/env")).is_err());
    for (base, path) in [
        (&anchor, linked_dir),
        (&anchor, via_mid),
        (&anchor_link, anchor_link.join("real/env")),
        (&anchor_link.join("real"), anchor_link.join("real/env")),
    ] {
        assert!(list_dir_filenames_confined_from_anchor(base, &path).is_err());
        assert!(read_regular_file_confined_from_anchor(base, &path, "good.env", 1024).is_err());
    }

    // Symlinked files inside a real directory: names may list, reads refuse,
    // both for a target inside the anchor and one escaping it.
    symlink(real.join("good.env"), real.join("alias.env")).unwrap();
    symlink(outside.join("secret.env"), real.join("escape.env")).unwrap();
    verify_no_symlinks_from_anchor(&anchor, &real).unwrap();
    let names = list_dir_filenames_confined(&real).unwrap().unwrap();
    assert!(names.iter().any(|n| n == "escape.env"));
    assert!(read_regular_file_confined(&real, "alias.env", 1024).is_err());
    assert!(read_regular_file_confined(&real, "escape.env", 1024).is_err());
    assert!(read_regular_file_confined_from_anchor(&anchor, &real, "escape.env", 1024).is_err());
    // The real file still reads normally.
    assert_eq!(
        read_regular_file_confined(&real, "good.env", 1024)
            .unwrap()
            .as_deref(),
        Some(b"KEY=value\n".as_slice())
    );
}

#[test]
fn set_env_runtime_manifest_roots_tokens_and_project_dir_resolution() {
    use vaelget_core::EnvVarOp;
    use vaelget_installer::{
        ResolvedEnvOp, prepare_package, resolve_project_env_with_env, resolve_scope_env_with_env,
    };

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let pkg_dir = tmp.path().join("pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    let manifest_path = pkg_dir.join("vpkg.toml");
    fs::write(
        &manifest_path,
        r#"schema_version = 1
[package]
id = "neotales/env-test"
name = "Env Test"
version = "1.0.0"
kind = "package"

[demands]
env = true

[[install.env]]
key = "JAVA_HOME"
root = "app"

[[install.env]]
key = "CLASSPATH"
root = "app"
path = "lib/ext"
op = "prepend_path"

[[install.env]]
key = "SYS_TOOL_DIR"
path = "opt/tool"

[[install.env]]
key = "PROGRAM_SDK"
root = "${Program Files}"
path = "Contoso/SDK"
op = "default"

[[install.env]]
key = "APP_TOKEN_VAL"
value = "{{app_dir}}/conf"

[[install.env]]
key = "PROJECT_CACHE"
value = "{{project_dir}}/.cache/env-test"
"#,
    )
    .unwrap();

    let staging = tempdir().unwrap();
    let prep_opts = PrepareOptions {
        scope: InstallScope::Project,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        ..Default::default()
    };
    let compiled = prepare_package(
        PackageSource::ManifestFile(&manifest_path),
        staging.path(),
        &prep_opts,
    )
    .unwrap();
    let bases = PlatformEnvBases::default();
    let mut journal = MemoryJournal::default();
    let sbs = vaelget_installer::commit_compiled_side_by_side_with_project(
        compiled,
        staging.path(),
        &bases,
        Some(&sandbox),
        Some(&project),
        &mut journal,
        true,
        false,
    )
    .unwrap();

    let app_dir = PathBuf::from(&sbs.version.install_dir).join("app");
    let env_dir = PathBuf::from(&sbs.version.install_dir).join("env");
    let sh_body = fs::read_to_string(env_dir.join("vaelget-p8-neotales-env-test.sh")).unwrap();
    assert!(!sh_body.contains("PROGRAM_SDK"));
    assert!(!sh_body.contains("PROJECT_CACHE"));
    assert!(!sh_body.contains("{{project_dir}}"));
    assert!(sh_body.contains("JAVA_HOME="));

    let mut base_env = BTreeMap::new();
    base_env.insert("Program Files".to_owned(), "/opt/Program Files".to_owned());
    let resolved = resolve_project_env_with_env(
        &journal,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project),
        &base_env,
    )
    .unwrap();

    let expected_ops = vec![
        ResolvedEnvOp {
            key: "JAVA_HOME".to_owned(),
            op: EnvVarOp::Set,
            value: app_dir.to_string_lossy().into_owned(),
            source_package: Some("p8-neotales-env-test".to_owned()),
        },
        ResolvedEnvOp {
            key: "CLASSPATH".to_owned(),
            op: EnvVarOp::PrependPath,
            value: app_dir
                .join("lib")
                .join("ext")
                .to_string_lossy()
                .into_owned(),
            source_package: Some("p8-neotales-env-test".to_owned()),
        },
        ResolvedEnvOp {
            key: "SYS_TOOL_DIR".to_owned(),
            op: EnvVarOp::Set,
            value: "/opt/tool".to_owned(),
            source_package: Some("p8-neotales-env-test".to_owned()),
        },
        ResolvedEnvOp {
            key: "PROGRAM_SDK".to_owned(),
            op: EnvVarOp::Default,
            value: "/opt/Program Files/Contoso/SDK".to_owned(),
            source_package: Some("p8-neotales-env-test".to_owned()),
        },
        ResolvedEnvOp {
            key: "APP_TOKEN_VAL".to_owned(),
            op: EnvVarOp::Set,
            value: format!("{}/conf", app_dir.to_string_lossy()),
            source_package: Some("p8-neotales-env-test".to_owned()),
        },
        ResolvedEnvOp {
            key: "PROJECT_CACHE".to_owned(),
            op: EnvVarOp::Set,
            value: format!("{}/.cache/env-test", project.to_string_lossy()),
            source_package: Some("p8-neotales-env-test".to_owned()),
        },
    ];
    assert_eq!(resolved.env_ops, expected_ops);

    // When ${Program Files} is unset or whitespace-only, PROGRAM_SDK is cleanly skipped.
    let empty_env = BTreeMap::new();
    let resolved_unset = resolve_project_env_with_env(
        &journal,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project),
        &empty_env,
    )
    .unwrap();
    assert!(!resolved_unset.env.contains_key("PROGRAM_SDK"));
    assert!(resolved_unset.env.contains_key("PROJECT_CACHE"));

    let mut whitespace_env = BTreeMap::new();
    whitespace_env.insert("Program Files".to_owned(), "   ".to_owned());
    let resolved_whitespace = resolve_project_env_with_env(
        &journal,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project),
        &whitespace_env,
    )
    .unwrap();
    assert!(!resolved_whitespace.env.contains_key("PROGRAM_SDK"));

    // Simulated Windows target uses %SystemDrive%\ (e.g. D:\) and semicolon separators.
    let mut win_env = BTreeMap::new();
    win_env.insert("SystemDrive".to_owned(), "d:".to_owned());
    win_env.insert("PROGRAM FILES".to_owned(), r"D:\Program Files\".to_owned());
    let resolved_win = resolve_project_env_with_env(
        &journal,
        TargetOs::Windows,
        &bases,
        Some(&sandbox),
        Some(&project),
        &win_env,
    )
    .unwrap();
    assert_eq!(
        resolved_win.env.get("SYS_TOOL_DIR").map(String::as_str),
        Some(r"D:\opt\tool")
    );
    assert_eq!(
        resolved_win.env.get("PROGRAM_SDK").map(String::as_str),
        Some(r"D:\Program Files\Contoso\SDK")
    );

    // Package with ONLY dynamic entries (${ENV_VAR} + {{project_dir}}) still writes .json!
    let dyn_dir = tmp.path().join("dyn-pkg");
    fs::create_dir_all(&dyn_dir).unwrap();
    let dyn_manifest = dyn_dir.join("vpkg.toml");
    fs::write(
        &dyn_manifest,
        r#"schema_version = 1
[package]
id = "neotales/dyn-only"
name = "Dynamic Only"
version = "1.0.0"
kind = "package"

[demands]
env = true

[[install.env]]
key = "DYNAMIC_ROOT"
root = "${MY_DYNAMIC_ROOT}"
path = "sub"

[[install.env]]
key = "PROJECT_ONLY_VAR"
value = "{{project_dir}}/local"
"#,
    )
    .unwrap();
    let dyn_staging = tempdir().unwrap();
    let dyn_compiled = prepare_package(
        PackageSource::ManifestFile(&dyn_manifest),
        dyn_staging.path(),
        &PrepareOptions {
            scope: InstallScope::User,
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let mut user_journal = MemoryJournal::default();
    let dyn_sbs = vaelget_installer::commit_compiled_side_by_side_with_project(
        dyn_compiled,
        dyn_staging.path(),
        &bases,
        Some(&sandbox),
        None,
        &mut user_journal,
        true,
        false,
    )
    .unwrap();
    let dyn_env_dir = PathBuf::from(&dyn_sbs.version.install_dir).join("env");
    assert!(
        dyn_env_dir
            .join("vaelget-p8-neotales-dyn-only.json")
            .is_file()
    );
    assert!(!dyn_env_dir.join("vaelget-p8-neotales-dyn-only.sh").exists());
    assert!(
        !dyn_env_dir
            .join("vaelget-p8-neotales-dyn-only.ps1")
            .exists()
    );

    // In User scope, {{project_dir}} is skipped cleanly and ${MY_DYNAMIC_ROOT} resolves.
    let mut dyn_base_env = BTreeMap::new();
    dyn_base_env.insert("MY_DYNAMIC_ROOT".to_owned(), "/custom/root".to_owned());
    let resolved_user = resolve_scope_env_with_env(
        InstallScope::User,
        Some(&user_journal),
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project),
        &dyn_base_env,
    )
    .unwrap();
    assert_eq!(
        resolved_user.env.get("DYNAMIC_ROOT").map(String::as_str),
        Some("/custom/root/sub")
    );
    assert!(!resolved_user.env.contains_key("PROJECT_ONLY_VAR"));
}

#[test]
fn resolved_env_apply_to_env_operators_windows_casing_and_diff_only() {
    use std::path::PathBuf;
    use vaelget_core::EnvVarOp;
    use vaelget_installer::{ResolvedEnv, ResolvedEnvOp};

    let resolved = ResolvedEnv {
        path_entries: vec![PathBuf::from("/p1/bin"), PathBuf::from("/p2/bin")],
        env_ops: vec![
            ResolvedEnvOp {
                key: "SET_VAR".to_owned(),
                op: EnvVarOp::Set,
                value: "new".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "KEEP_DEFAULT".to_owned(),
                op: EnvVarOp::Default,
                value: "fallback".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "EMPTY_DEFAULT".to_owned(),
                op: EnvVarOp::Default,
                value: "filled".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "ABSENT_DEFAULT".to_owned(),
                op: EnvVarOp::Default,
                value: "created".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "LIST_PRE".to_owned(),
                op: EnvVarOp::PrependPath,
                value: "/b".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "LIST_APP".to_owned(),
                op: EnvVarOp::AppendPath,
                value: "/b".to_owned(),
                source_package: None,
            },
        ],
        env: BTreeMap::new(),
    };

    let mut base = BTreeMap::new();
    base.insert("UNRELATED".to_owned(), "untouched".to_owned());
    base.insert("SET_VAR".to_owned(), "old".to_owned());
    base.insert("KEEP_DEFAULT".to_owned(), "existing".to_owned());
    base.insert("EMPTY_DEFAULT".to_owned(), String::new());
    base.insert("LIST_PRE".to_owned(), "/a:/b:/c".to_owned());
    base.insert("LIST_APP".to_owned(), "/a:/b:/c".to_owned());
    base.insert("PATH".to_owned(), "/usr/bin:/p2/bin".to_owned());

    let diff = resolved.apply_to_env(&base, TargetOs::Linux);
    assert!(!diff.contains_key("UNRELATED"));
    assert!(!diff.contains_key("KEEP_DEFAULT"));
    assert_eq!(diff.get("SET_VAR").map(String::as_str), Some("new"));
    assert_eq!(
        diff.get("EMPTY_DEFAULT").map(String::as_str),
        Some("filled")
    );
    assert_eq!(
        diff.get("ABSENT_DEFAULT").map(String::as_str),
        Some("created")
    );
    assert_eq!(diff.get("LIST_PRE").map(String::as_str), Some("/b:/a:/c"));
    assert_eq!(diff.get("LIST_APP").map(String::as_str), Some("/a:/c:/b"));
    assert_eq!(
        diff.get("PATH").map(String::as_str),
        Some("/p1/bin:/p2/bin:/usr/bin")
    );

    // Windows preserves existing `Path` casing and uses `;` separator.
    let win_resolved = ResolvedEnv {
        path_entries: vec![PathBuf::from(r"C:\tools\bin")],
        env_ops: vec![ResolvedEnvOp {
            key: "CLASSPATH".to_owned(),
            op: EnvVarOp::PrependPath,
            value: r"C:\lib\a.jar".to_owned(),
            source_package: None,
        }],
        env: BTreeMap::new(),
    };
    let mut win_base = BTreeMap::new();
    win_base.insert("Path".to_owned(), r"C:\Windows\System32".to_owned());
    win_base.insert("ClassPath".to_owned(), r"C:\lib\b.jar".to_owned());
    let win_diff = win_resolved.apply_to_env(&win_base, TargetOs::Windows);
    assert_eq!(
        win_diff.get("Path").map(String::as_str),
        Some(r"C:\tools\bin;C:\Windows\System32")
    );
    assert!(!win_diff.contains_key("PATH"));
    assert_eq!(
        win_diff.get("ClassPath").map(String::as_str),
        Some(r"C:\lib\a.jar;C:\lib\b.jar")
    );
}

#[test]
fn side_by_side_user_scope_switches_and_cleans_projected_env() {
    use vaelget_installer::{
        commit_compiled_side_by_side_with_project, prepare_package, resolve_scope_env_with_env,
        uninstall_version_with_project,
    };

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let bases = PlatformEnvBases::default();
    let pkg_id = PackageId::new("neotales/jdk").unwrap();
    let mut journal = MemoryJournal::default();

    let install_ver = |version: &str, extra_env: &str, journal: &mut MemoryJournal| {
        let dir = tmp.path().join(format!("src-{version}"));
        fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("vpkg.toml");
        fs::write(
            &manifest,
            format!(
                r#"schema_version = 1
[package]
id = "neotales/jdk"
name = "JDK"
version = "{version}"
kind = "package"

[demands]
env = true

[[install.env]]
key = "JAVA_HOME"
root = "app"
{extra_env}
"#
            ),
        )
        .unwrap();
        let staging = tempdir().unwrap();
        let compiled = prepare_package(
            PackageSource::ManifestFile(&manifest),
            staging.path(),
            &PrepareOptions {
                scope: InstallScope::User,
                target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
                ..Default::default()
            },
        )
        .unwrap();
        commit_compiled_side_by_side_with_project(
            compiled,
            staging.path(),
            &bases,
            Some(&sandbox),
            None,
            journal,
            true,
            false,
        )
        .unwrap()
    };

    let r1 = install_ver(
        "1.0.0",
        "[[install.env]]\nkey = \"JDK_FLAVOR\"\nvalue = \"v1-legacy\"\n",
        &mut journal,
    );
    let r2 = install_ver("2.0.0", "", &mut journal);
    let shared_env = sandbox.join("user").join("env.d");

    // v2 is active: JAVA_HOME points to 2.0.0/app and JDK_FLAVOR is absent.
    let env_v2 = resolve_scope_env_with_env(
        InstallScope::User,
        Some(&journal),
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        env_v2.env.get("JAVA_HOME").map(String::as_str),
        Some(
            PathBuf::from(&r2.version.install_dir)
                .join("app")
                .to_string_lossy()
                .as_ref()
        )
    );
    assert!(!env_v2.env.contains_key("JDK_FLAVOR"));

    // Activate v1 -> JAVA_HOME and JDK_FLAVOR switch cleanly.
    activate_version(
        &pkg_id,
        "1.0.0",
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        &mut journal,
    )
    .unwrap();
    let env_v1 = resolve_scope_env_with_env(
        InstallScope::User,
        Some(&journal),
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        env_v1.env.get("JAVA_HOME").map(String::as_str),
        Some(
            PathBuf::from(&r1.version.install_dir)
                .join("app")
                .to_string_lossy()
                .as_ref()
        )
    );
    assert_eq!(
        env_v1.env.get("JDK_FLAVOR").map(String::as_str),
        Some("v1-legacy")
    );

    // Uninstall active v1 -> falls back automatically to v2.
    uninstall_version_with_project(
        &pkg_id,
        "1.0.0",
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &mut journal,
    )
    .unwrap();
    assert!(!Path::new(&r1.version.install_dir).exists());
    let env_fallback = resolve_scope_env_with_env(
        InstallScope::User,
        Some(&journal),
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        env_fallback.env.get("JAVA_HOME").map(String::as_str),
        Some(
            PathBuf::from(&r2.version.install_dir)
                .join("app")
                .to_string_lossy()
                .as_ref()
        )
    );
    assert!(!env_fallback.env.contains_key("JDK_FLAVOR"));

    // Uninstall last version v2 -> projected env.d/vaelget-jdk.* and empty version_dir/env are removed.
    uninstall_version_with_project(
        &pkg_id,
        "2.0.0",
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &mut journal,
    )
    .unwrap();
    assert!(!Path::new(&r2.version.install_dir).exists());
    assert!(!shared_env.join("vaelget-p8-neotales-jdk.json").exists());
    assert!(!shared_env.join("vaelget-p8-neotales-jdk.sh").exists());
    assert!(!shared_env.join("vaelget-p8-neotales-jdk.ps1").exists());
}

#[test]
fn shared_slot_reuse_shares_version_env_between_user_and_project_scopes() {
    use vaelget_installer::{
        commit_compiled_side_by_side_with_project, prepare_package, resolve_project_env_with_env,
        resolve_scope_env_with_env,
    };

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let bases = PlatformEnvBases::default();

    let pkg_dir = tmp.path().join("pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    let manifest = pkg_dir.join("vpkg.toml");
    fs::write(
        &manifest,
        r#"schema_version = 1
[package]
id = "neotales/shared-env"
name = "Shared Env"
version = "1.0.0"
kind = "package"

[demands]
env = true

[[install.env]]
key = "TOOL_HOME"
root = "app"

[[install.env]]
key = "PROJ_WORKSPACE"
value = "{{project_dir}}/ws"
"#,
    )
    .unwrap();

    let mut journal = MemoryJournal::default();
    let user_staging = tempdir().unwrap();
    let user_compiled = prepare_package(
        PackageSource::ManifestFile(&manifest),
        user_staging.path(),
        &PrepareOptions {
            scope: InstallScope::User,
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let user_rep = commit_compiled_side_by_side_with_project(
        user_compiled,
        user_staging.path(),
        &bases,
        Some(&sandbox),
        None,
        &mut journal,
        true,
        false,
    )
    .unwrap();

    let proj_staging = tempdir().unwrap();
    let proj_compiled = prepare_package(
        PackageSource::ManifestFile(&manifest),
        proj_staging.path(),
        &PrepareOptions {
            scope: InstallScope::Project,
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let proj_rep = commit_compiled_side_by_side_with_project(
        proj_compiled,
        proj_staging.path(),
        &bases,
        Some(&sandbox),
        Some(&project),
        &mut journal,
        true,
        false,
    )
    .unwrap();
    assert_eq!(user_rep.version.install_dir, proj_rep.version.install_dir);

    let user_env = resolve_scope_env_with_env(
        InstallScope::User,
        Some(&journal),
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(user_env.env.contains_key("TOOL_HOME"));
    assert!(!user_env.env.contains_key("PROJ_WORKSPACE"));

    let proj_env = resolve_project_env_with_env(
        &journal,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project),
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(proj_env.env.contains_key("TOOL_HOME"));
    assert_eq!(
        proj_env.env.get("PROJ_WORKSPACE").map(String::as_str),
        Some(format!("{}/ws", project.to_string_lossy()).as_str())
    );
}

#[test]
fn managed_env_resolution_rejects_tampered_keys_and_symlinks() {
    use vaelget_installer::resolve_scope_env_with_env;

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let bases = PlatformEnvBases::default();

    // 1. Tampered .json with PROMPT_COMMAND or LD_PRELOAD fails closed.
    let env_dir = sandbox.join("user").join("env.d");
    fs::create_dir_all(&env_dir).unwrap();
    fs::write(
        env_dir.join("vaelget-tampered.json"),
        r#"[{"key":"PROMPT_COMMAND","value":"evil"}]"#,
    )
    .unwrap();
    assert!(
        resolve_scope_env_with_env(
            InstallScope::User,
            None,
            TargetOs::Linux,
            &bases,
            Some(&sandbox),
            None,
            &BTreeMap::new(),
        )
        .is_err()
    );
    fs::write(
        env_dir.join("vaelget-tampered.json"),
        r#"[{"key":"LD_PRELOAD","value":"/tmp/evil.so"}]"#,
    )
    .unwrap();
    assert!(
        resolve_scope_env_with_env(
            InstallScope::User,
            None,
            TargetOs::Linux,
            &bases,
            Some(&sandbox),
            None,
            &BTreeMap::new(),
        )
        .is_err()
    );
    fs::write(
        env_dir.join("vaelget-tampered.json"),
        r#"[{"key":"MY_PATH","value":"","op":"prepend_path"}]"#,
    )
    .unwrap();
    assert!(
        resolve_scope_env_with_env(
            InstallScope::User,
            None,
            TargetOs::Linux,
            &bases,
            Some(&sandbox),
            None,
            &BTreeMap::new(),
        )
        .is_err()
    );
    fs::remove_file(env_dir.join("vaelget-tampered.json")).unwrap();

    // 2. Legacy .env with NODE_OPTIONS is ignored, valid keys remain.
    fs::write(
        env_dir.join("vaelget-legacy.env"),
        "NODE_OPTIONS=--require=/evil.js\nSAFE_ENV_VAR=ok\n",
    )
    .unwrap();
    let loaded = resolve_scope_env_with_env(
        InstallScope::User,
        None,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(!loaded.env.contains_key("NODE_OPTIONS"));
    assert_eq!(
        loaded.env.get("SAFE_ENV_VAR").map(String::as_str),
        Some("ok")
    );

    // 3. Symlinked <version_dir>/env fails closed.
    #[cfg(unix)]
    {
        use vaelget_core::InstalledVersion;
        use vaelget_installer::resolve_project_env_with_env;

        let project = tmp.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let ver_dir = sandbox
            .join("vael")
            .join("installs")
            .join("vpkg")
            .join("neotales")
            .join("sym-tool")
            .join("1.0.0");
        fs::create_dir_all(ver_dir.join("bin")).unwrap();
        std::os::unix::fs::symlink(&outside, ver_dir.join("env")).unwrap();
        let mut journal = MemoryJournal::default();
        journal
            .record_version(
                &InstalledVersion {
                    id: "neotales/sym-tool".to_owned(),
                    version: "1.0.0".to_owned(),
                    scope: InstallScope::Project,
                    kind: "package".to_owned(),
                    source: "test".to_owned(),
                    manifest_sha256: "0".repeat(64),
                    install_dir: ver_dir.to_string_lossy().into_owned(),
                    bins: vec![],
                    active: true,
                    installed_at: "0".to_owned(),
                },
                &[],
            )
            .unwrap();
        assert!(
            resolve_project_env_with_env(
                &journal,
                TargetOs::Linux,
                &bases,
                Some(&sandbox),
                Some(&project),
                &BTreeMap::new(),
            )
            .is_err()
        );
    }
}

/// Windows: a junction (reparse point) used as the anchored directory, as an
/// intermediate component, or as the anchor must be rejected exactly like a
/// symlink, and its target's contents must never be listed or read.
#[cfg(windows)]
#[test]
fn confined_list_and_read_reject_windows_junctions_from_anchor() {
    use std::process::Command;
    use vaelget_installer::safety::{
        list_dir_filenames_confined, list_dir_filenames_confined_from_anchor,
        read_regular_file_confined, read_regular_file_confined_from_anchor,
        verify_no_symlinks_from_anchor,
    };

    fn junction(target: &std::path::Path, link: &std::path::Path) {
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .expect("failed to run mklink");
        assert!(status.success(), "mklink /J failed for {}", link.display());
    }

    let temp = tempdir().unwrap();
    let anchor = temp.path().join("anchor");
    let real = anchor.join("real").join("env");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("good.env"), b"KEY=value\n").unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(outside.join("env")).unwrap();
    fs::write(outside.join("env").join("secret.env"), b"SECRET=1\n").unwrap();

    // Junction standing in for the anchored directory itself.
    let dir_link = anchor.join("dir-link");
    junction(&outside.join("env"), &dir_link);
    assert!(verify_no_symlinks_from_anchor(&anchor, &dir_link).is_err());

    // Junction as an intermediate component under a real anchored directory.
    let mid = anchor.join("mid");
    fs::create_dir_all(&mid).unwrap();
    junction(&anchor.join("real"), &mid.join("real-link"));
    let via_junction = mid.join("real-link").join("env");
    assert!(verify_no_symlinks_from_anchor(&anchor, &via_junction).is_err());

    // Junction as the anchor itself.
    let anchor_link = temp.path().join("anchor-link");
    junction(&anchor, &anchor_link);
    assert!(
        verify_no_symlinks_from_anchor(&anchor_link, &anchor_link.join("real").join("env"))
            .is_err()
    );
    for (base, path, filename) in [
        (&anchor, dir_link, "secret.env"),
        (&anchor, via_junction, "good.env"),
        (
            &anchor_link,
            anchor_link.join("real").join("env"),
            "good.env",
        ),
        (
            &anchor_link.join("real"),
            anchor_link.join("real").join("env"),
            "good.env",
        ),
    ] {
        assert!(list_dir_filenames_confined(&path).is_err());
        assert!(list_dir_filenames_confined_from_anchor(base, &path).is_err());
        assert!(read_regular_file_confined(&path, filename, 1024).is_err());
        assert!(read_regular_file_confined_from_anchor(base, &path, filename, 1024).is_err());
    }

    // A junction swapped in as a file inside a real directory: listing the
    // name is harmless, reading through it is refused.
    junction(&outside.join("env"), &real.join("escape.env"));
    let names = list_dir_filenames_confined_from_anchor(&anchor, &real)
        .unwrap()
        .unwrap();
    assert!(names.iter().any(|n| n == "escape.env"));
    assert!(read_regular_file_confined(&real, "escape.env", 1024).is_err());
    assert!(read_regular_file_confined_from_anchor(&anchor, &real, "escape.env", 1024).is_err());
    assert_eq!(
        read_regular_file_confined(&real, "good.env", 1024)
            .unwrap()
            .as_deref(),
        Some(b"KEY=value\n".as_slice())
    );
}

#[test]
fn powershell_unicode_single_quotes_escape_and_round_trip_safely() {
    use vaelget_core::EnvVarOp;
    use vaelget_installer::{
        ResolvedEnv, ResolvedEnvOp, prepare_package, resolve_scope_env_with_env,
    };

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let pkg_dir = tmp.path().join("pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    let manifest_path = pkg_dir.join("vpkg.toml");
    let tricky = "it's \u{2018}a\u{2019} \u{201A}b\u{201B}; evil";
    fs::write(
        &manifest_path,
        format!(
            "schema_version = 1\n[package]\nid = \"neotales/ps-quote\"\nname = \"PS Quote\"\nversion = \"1.0.0\"\nkind = \"package\"\n[demands]\nenv = true\n[[install.env]]\nkey = \"PS_TRICKY\"\nvalue = \"{tricky}\"\n"
        ),
    )
    .unwrap();

    let staging = tempdir().unwrap();
    let compiled = prepare_package(
        PackageSource::ManifestFile(&manifest_path),
        staging.path(),
        &PrepareOptions {
            scope: InstallScope::User,
            target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let bases = PlatformEnvBases::default();
    let mut journal = MemoryJournal::default();
    let sbs = vaelget_installer::commit_compiled_side_by_side_with_project(
        compiled,
        staging.path(),
        &bases,
        Some(&sandbox),
        None,
        &mut journal,
        true,
        false,
    )
    .unwrap();

    let env_dir = PathBuf::from(&sbs.version.install_dir).join("env");
    let ps1 = fs::read_to_string(env_dir.join("vaelget-p8-neotales-ps-quote.ps1")).unwrap();
    assert!(
        ps1.contains(
            "it''s \u{2018}\u{2018}a\u{2019}\u{2019} \u{201A}\u{201A}b\u{201B}\u{201B}; evil"
        ),
        "{ps1}"
    );

    // Round-trip legacy .ps1 parsing (without companion .json).
    let legacy_dir = sandbox.join("user").join("env.d");
    fs::remove_file(legacy_dir.join("vaelget-p8-neotales-ps-quote.json")).unwrap();
    let resolved = resolve_scope_env_with_env(
        InstallScope::User,
        None,
        TargetOs::Windows,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        resolved.env.get("PS_TRICKY").map(String::as_str),
        Some(tricky)
    );

    // Unescaped lone smart quote inside legacy .ps1 literal is rejected.
    fs::write(
        legacy_dir.join("vaelget-p8-neotales-ps-quote.ps1"),
        "$env:PS_BAD = 'it\u{2019}s; evil'\r\n",
    )
    .unwrap();
    let bad_resolved = resolve_scope_env_with_env(
        InstallScope::User,
        None,
        TargetOs::Windows,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(!bad_resolved.env.contains_key("PS_BAD"));

    // Empty PrependPath / AppendPath values are ignored in apply_to_env.
    let empty_ops = ResolvedEnv {
        env_ops: vec![
            ResolvedEnvOp {
                key: "PRE".to_owned(),
                op: EnvVarOp::PrependPath,
                value: String::new(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "APP".to_owned(),
                op: EnvVarOp::AppendPath,
                value: "   ".to_owned(),
                source_package: None,
            },
        ],
        ..Default::default()
    };
    assert!(
        empty_ops
            .apply_to_env(&BTreeMap::new(), TargetOs::Linux)
            .is_empty()
    );
}

#[test]
fn activate_version_rejects_mismatched_install_dir_in_user_scope() {
    use vaelget_core::InstalledVersion;

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let bogus = tmp.path().join("elsewhere");
    fs::create_dir_all(bogus.join("bin")).unwrap();
    let bases = PlatformEnvBases::default();
    let pkg_id = PackageId::new("neotales/bad-slot").unwrap();
    let mut journal = MemoryJournal::default();
    journal
        .record_version(
            &InstalledVersion {
                id: "neotales/bad-slot".to_owned(),
                version: "1.0.0".to_owned(),
                scope: InstallScope::User,
                kind: "package".to_owned(),
                source: "test".to_owned(),
                manifest_sha256: "0".repeat(64),
                install_dir: bogus.to_string_lossy().into_owned(),
                bins: vec![],
                active: false,
                installed_at: "0".to_owned(),
            },
            &[],
        )
        .unwrap();

    assert!(
        activate_version(
            &pkg_id,
            "1.0.0",
            InstallScope::User,
            TargetOs::Linux,
            &bases,
            Some(&sandbox),
            &mut journal,
        )
        .is_err()
    );
}

#[test]
fn vaelhearth_cd_enter_leave_precedence_and_untrusted_dir_contract() {
    use vaelget_installer::{
        commit_compiled_side_by_side_with_project, prepare_package, resolve_project_env_with_env,
    };

    fn parse_vaelenv_yaml_env(path: &Path) -> BTreeMap<String, String> {
        let raw = fs::read_to_string(path).unwrap();
        let mut out = BTreeMap::new();
        let mut in_env = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') {
                in_env = trimmed == "env:";
                continue;
            }
            if in_env && let Some((k, v)) = trimmed.split_once(':') {
                out.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
        out
    }

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let user_shims_dir = sandbox.join("user").join("bin");
    fs::create_dir_all(&user_shims_dir).unwrap();
    fs::write(user_shims_dir.join("user-tool"), b"#!/bin/sh\necho user\n").unwrap();

    let project_a = tmp.path().join("project-a");
    let project_b = tmp.path().join("project-b");
    fs::create_dir_all(&project_a).unwrap();
    fs::create_dir_all(&project_b).unwrap();

    // 1. Host shell starts with baseline environment variables.
    let mut host_env = BTreeMap::new();
    host_env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin".to_owned());
    host_env.insert("JAVA_HOME".to_owned(), "/host/jdk".to_owned());
    host_env.insert("PKG_CONFIG_PATH".to_owned(), "/host/pc".to_owned());
    host_env.insert("EXISTING_DEFAULT".to_owned(), "keep-me".to_owned());
    host_env.insert("OVERRIDE_ME".to_owned(), "host".to_owned());
    let mut shell_env = host_env.clone();

    // 2. Project A installs a runtime package in Project scope.
    let pkg_dir = tmp.path().join("runtime-pkg");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(pkg_dir.join("bin/demo-rt"), b"#!/bin/sh\necho rt\n").unwrap();
    let manifest_path = pkg_dir.join("vpkg.toml");
    fs::write(
        &manifest_path,
        r#"schema_version = 1
[package]
id = "neotales/demo-rt"
name = "Demo Runtime"
version = "1.0.0"
kind = "package"

[demands]
env = true

[[install.bins]]
src = "bin/demo-rt"
name = "demo-rt"

[[install.add_to_path]]
root = "app"
path = "bin"

[[install.env]]
key = "JAVA_HOME"
root = "app"

[[install.env]]
key = "PKG_CONFIG_PATH"
root = "app"
path = "lib/pkgconfig"
op = "prepend_path"

[[install.env]]
key = "EXISTING_DEFAULT"
value = "fallback"
op = "default"

[[install.env]]
key = "OVERRIDE_ME"
value = "from-pkg"
op = "set"

[[install.env]]
key = "PROJECT_CACHE"
value = "{{project_dir}}/.cache"
"#,
    )
    .unwrap();

    let staging = tempdir().unwrap();
    let compiled = prepare_package(
        PackageSource::ManifestFile(&manifest_path),
        staging.path(),
        &PrepareOptions {
            scope: InstallScope::Project,
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();

    let bases = PlatformEnvBases::default();
    let mut journal_a = MemoryJournal::default();
    let sbs = commit_compiled_side_by_side_with_project(
        compiled,
        staging.path(),
        &bases,
        Some(&sandbox),
        Some(&project_a),
        &mut journal_a,
        true,
        false,
    )
    .unwrap();
    let ver_dir = PathBuf::from(&sbs.version.install_dir);
    let app_dir = ver_dir.join("app");
    let app_bin = app_dir.join("bin");
    let ver_bin = ver_dir.join("bin");

    // Project A's vaelenv.yaml overrides OVERRIDE_ME over both host and package.
    let vaelenv_a = project_a.join("vaelenv.yaml");
    fs::write(&vaelenv_a, "env:\n  OVERRIDE_ME: from-project\n").unwrap();

    // 3. Simulate Vaelhearth `cd` enter into Project A.
    let resolved_a = resolve_project_env_with_env(
        &journal_a,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project_a),
        &shell_env,
    )
    .unwrap();
    let mut enter_diff = resolved_a.apply_to_env(&shell_env, TargetOs::Linux);
    assert!(!enter_diff.contains_key("EXISTING_DEFAULT"));
    assert_eq!(
        enter_diff.get("OVERRIDE_ME").map(String::as_str),
        Some("from-pkg")
    );

    // Layer trusted Project A vaelenv.yaml [env] overrides on top of package diff.
    let has_trusted_state = |j: &MemoryJournal| -> bool {
        !j.list_versions(None, Some(InstallScope::Project))
            .unwrap()
            .is_empty()
            || !j
                .list_installed_packages(Some(InstallScope::Project))
                .unwrap()
                .is_empty()
    };
    assert!(has_trusted_state(&journal_a));
    for (k, v) in parse_vaelenv_yaml_env(&vaelenv_a) {
        enter_diff.insert(k, v);
    }

    let mut snapshot: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (k, v) in enter_diff {
        snapshot.insert(k.clone(), shell_env.get(&k).cloned());
        shell_env.insert(k, v);
    }

    assert_eq!(
        shell_env.get("JAVA_HOME").map(String::as_str),
        Some(app_dir.to_string_lossy().as_ref())
    );
    assert_eq!(
        shell_env.get("PKG_CONFIG_PATH").map(String::as_str),
        Some(
            format!(
                "{}:/host/pc",
                app_dir.join("lib").join("pkgconfig").display()
            )
            .as_str()
        )
    );
    assert_eq!(
        shell_env.get("EXISTING_DEFAULT").map(String::as_str),
        Some("keep-me")
    );
    assert_eq!(
        shell_env.get("OVERRIDE_ME").map(String::as_str),
        Some("from-project")
    );
    assert_eq!(
        shell_env.get("PROJECT_CACHE").map(String::as_str),
        Some(format!("{}/.cache", project_a.to_string_lossy()).as_str())
    );
    assert_eq!(
        shell_env.get("PATH").map(String::as_str),
        Some(
            format!(
                "{}:{}:/usr/local/bin:/usr/bin",
                app_bin.display(),
                ver_bin.display()
            )
            .as_str()
        )
    );

    // 4. Simulate Vaelhearth `cd` leave from Project A -> exact original host_env restored.
    for (k, prev) in snapshot {
        match prev {
            Some(old_val) => {
                shell_env.insert(k, old_val);
            }
            None => {
                shell_env.remove(&k);
            }
        }
    }
    assert_eq!(shell_env, host_env);

    // 5. Simulate entering an untrusted Project B (has vaelenv.yaml, empty journal).
    let vaelenv_b_body = "env:\n  OVERRIDE_ME: untrusted-evil\n  NEW_UNTRUSTED: pwned\n";
    fs::write(project_b.join("vaelenv.yaml"), vaelenv_b_body).unwrap();
    let journal_b = MemoryJournal::default();
    assert!(!has_trusted_state(&journal_b));

    let resolved_b = resolve_project_env_with_env(
        &journal_b,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project_b),
        &shell_env,
    )
    .unwrap();
    assert!(resolved_b.path_entries.is_empty());
    assert!(resolved_b.env_ops.is_empty());
    assert!(resolved_b.env.is_empty());
    assert!(
        resolved_b
            .apply_to_env(&shell_env, TargetOs::Linux)
            .is_empty()
    );
    assert_eq!(shell_env, host_env);

    // Project A, Project B, and user shims dir remain clean (no binaries/shims/state inside projects).
    let a_entries: Vec<String> = fs::read_dir(&project_a)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(a_entries, vec!["vaelenv.yaml"]);

    let b_entries: Vec<String> = fs::read_dir(&project_b)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(b_entries, vec!["vaelenv.yaml"]);
    assert_eq!(
        fs::read_to_string(project_b.join("vaelenv.yaml")).unwrap(),
        vaelenv_b_body
    );

    let user_shims: Vec<String> = fs::read_dir(&user_shims_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(user_shims, vec!["user-tool"]);
}

#[test]
fn archive_limits_support_modern_sdk_runtimes() {
    assert_eq!(
        vaelget_installer::archive::MAX_TOTAL_EXTRACTED_BYTES,
        2 * 1024 * 1024 * 1024
    );
    assert_eq!(vaelget_installer::archive::MAX_ARCHIVE_ENTRIES, 65_536);
}

#[test]
fn copy_dir_flattens_staging_root_into_app_root_and_uninstalls() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::create_dir_all(staging.join("lib")).unwrap();
    fs::write(staging.join("README.txt"), b"readme").unwrap();
    fs::write(staging.join("bin/demo"), b"#!/bin/sh\necho ok\n").unwrap();
    fs::write(staging.join("lib/data.txt"), b"payload").unwrap();

    let pkg_id = PackageId::new("neotales/flat-copy").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut journal = MemoryJournal::new();
    let plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![InstallAction::CopyDir {
            src: ".".into(),
            root: SafeRoot::App,
            dest: ".".into(),
            overwrite: false,
            allow_relative_symlinks: false,
        }],
    };
    execute_plan(
        &plan,
        &staging,
        &roots,
        &mut journal,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "2".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: ManifestDemands::default(),
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    let app_root = roots.get(SafeRoot::App);
    assert_eq!(fs::read(app_root.join("README.txt")).unwrap(), b"readme");
    assert_eq!(
        fs::read(app_root.join("bin/demo")).unwrap(),
        b"#!/bin/sh\necho ok\n"
    );
    assert_eq!(fs::read(app_root.join("lib/data.txt")).unwrap(), b"payload");
    assert!(
        verify_package(&pkg_id, InstallScope::User, &journal)
            .unwrap()
            .is_ok()
    );

    uninstall_package(&pkg_id, InstallScope::User, &mut journal).unwrap();
    assert!(!app_root.join("README.txt").exists());
    assert!(!app_root.join("bin/demo").exists());
}

#[cfg(unix)]
#[test]
fn install_bin_app_trampoline_works_in_user_side_by_side_and_project_scopes() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let tmp = tempdir().unwrap();
    let pkg_dir = tmp.path().join("pkg");
    fs::create_dir_all(pkg_dir.join("files/bin")).unwrap();
    fs::create_dir_all(pkg_dir.join("files/share")).unwrap();
    fs::write(
        pkg_dir.join("files/share/greeting.txt"),
        b"hello-from-sibling",
    )
    .unwrap();
    let script_path = pkg_dir.join("files/bin/demo-rt");
    fs::write(
        &script_path,
        "#!/bin/sh\ndir=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\ncat \"$dir/../share/greeting.txt\"\nprintf \":%s\" \"$1\"\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();

    let manifest_path = pkg_dir.join("vpkg.toml");
    fs::write(
        &manifest_path,
        r#"
schema_version = 1
[package]
id = "neotales/demo-rt"
version = "1.2.3"
kind = "package"

[[install.copy_dirs]]
src = "."
root = "app"
dest = "."

[[install.bins]]
src = "app:bin/demo-rt"
"#,
    )
    .unwrap();

    let pkg_id = PackageId::new("neotales/demo-rt").unwrap();
    let prep_user = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        ..Default::default()
    };

    // 1. User scope direct install
    let user_sandbox = tmp.path().join("user-sandbox");
    let user_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&user_sandbox),
    )
    .unwrap();
    let mut user_journal = MemoryJournal::new();
    install_package(
        PackageSource::ManifestFile(&manifest_path),
        &user_roots,
        &mut user_journal,
        &prep_user,
        false,
        true,
    )
    .unwrap();
    let user_bin = user_roots.get(SafeRoot::Bin).join("demo-rt");
    let out = Command::new(&user_bin).arg("u1").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "hello-from-sibling:u1"
    );
    assert!(
        verify_package(&pkg_id, InstallScope::User, &user_journal)
            .unwrap()
            .is_ok()
    );
    uninstall_package(&pkg_id, InstallScope::User, &mut user_journal).unwrap();
    assert!(!user_bin.exists());
    assert!(!user_roots.get(SafeRoot::App).join("bin/demo-rt").exists());

    // 2. Side-by-side User scope
    let sbs_sandbox = tmp.path().join("sbs-sandbox");
    let mut sbs_journal = MemoryJournal::new();
    let sbs_report = install_side_by_side(
        PackageSource::ManifestFile(&manifest_path),
        &PlatformEnvBases::default(),
        Some(&sbs_sandbox),
        &mut sbs_journal,
        &prep_user,
        true,
        false,
    )
    .unwrap();
    assert_eq!(sbs_report.version.bins, vec!["demo-rt".to_owned()]);
    let shared_shim = PlatformRoots::shims_dir_with_project(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        Some(&sbs_sandbox),
        None,
    )
    .unwrap()
    .join("demo-rt");
    let out = Command::new(&shared_shim).arg("sbs").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "hello-from-sibling:sbs"
    );
    uninstall_version(
        &pkg_id,
        "1.2.3",
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        Some(&sbs_sandbox),
        &mut sbs_journal,
    )
    .unwrap();
    assert!(!shared_shim.exists());

    // 3. Project scope side-by-side
    let proj_sandbox = tmp.path().join("proj-sandbox");
    let project_root = tmp.path().join("my-project");
    fs::create_dir_all(&project_root).unwrap();
    let staging = tempdir().unwrap();
    let prep_proj = PrepareOptions {
        scope: InstallScope::Project,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        ..Default::default()
    };
    let compiled_proj = vaelget_installer::prepare_package(
        PackageSource::ManifestFile(&manifest_path),
        staging.path(),
        &prep_proj,
    )
    .unwrap();
    let mut proj_journal = MemoryJournal::new();
    let proj_report = vaelget_installer::commit_compiled_side_by_side_with_project(
        compiled_proj,
        staging.path(),
        &PlatformEnvBases::default(),
        Some(&proj_sandbox),
        Some(&project_root),
        &mut proj_journal,
        true,
        false,
    )
    .unwrap();
    assert_eq!(proj_report.version.bins, vec!["demo-rt".to_owned()]);
    let env_paths = vaelget_installer::resolve_project_env_paths(
        &proj_journal,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        Some(&proj_sandbox),
        Some(&project_root),
    )
    .unwrap();
    let proj_bin = env_paths.bin_dirs[0].join("demo-rt");
    let out = Command::new(&proj_bin).arg("prj").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "hello-from-sibling:prj"
    );
    vaelget_installer::uninstall_version_with_project(
        &pkg_id,
        "1.2.3",
        InstallScope::Project,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        Some(&proj_sandbox),
        Some(&project_root),
        &mut proj_journal,
    )
    .unwrap();
    assert!(!proj_bin.exists());
}

#[test]
fn install_bin_app_windows_probes_exe_and_avoids_double_extension() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::write(staging.join("bin/java.exe"), b"MZ-dummy").unwrap();

    let pkg_id = PackageId::new("neotales/win-jdk").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Windows,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut journal = MemoryJournal::new();
    let plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "21.0.0".into(),
        target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![
            InstallAction::CopyDir {
                src: ".".into(),
                root: SafeRoot::App,
                dest: ".".into(),
                overwrite: false,
                allow_relative_symlinks: false,
            },
            InstallAction::InstallBin {
                src: "app:bin/java".into(),
                name: None,
            },
            InstallAction::InstallBin {
                src: "app:bin/java.exe".into(),
                name: Some("javac.exe".into()),
            },
        ],
    };
    execute_plan(
        &plan,
        &staging,
        &roots,
        &mut journal,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Windows,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "3".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: ManifestDemands::default(),
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    let bin_root = roots.get(SafeRoot::Bin);
    let java_cmd = fs::read_to_string(bin_root.join("java.cmd")).unwrap();
    assert!(java_cmd.contains("java.exe\" %*"));
    assert!(!bin_root.join("java.exe.cmd").exists());
    let javac_cmd = fs::read_to_string(bin_root.join("javac.cmd")).unwrap();
    assert!(javac_cmd.contains("java.exe\" %*"));
    assert!(!bin_root.join("javac.exe.cmd").exists());
}

fn build_tar_gz_with_symlinks(files: &[(&str, &[u8], u32)], symlinks: &[(&str, &str)]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        for (link_path, target) in symlinks {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            hdr.set_link_name_literal(target.as_bytes()).unwrap();
            hdr.set_cksum();
            tar.append_data(&mut hdr, link_path, &[][..]).unwrap();
        }
        for (path, data, mode) in files {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(*mode);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, *data).unwrap();
        }
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

#[test]
fn allow_relative_symlinks_false_still_rejects_symlinks_and_unsafe_targets_fail_closed() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    // 1. Default allow_relative_symlinks = false rejects symlinks in tar and zip
    #[cfg(feature = "archive-gzip")]
    {
        let valid_tgz = build_tar_gz_with_symlinks(
            &[(
                "pkg/lib/node_modules/npm/bin/npm-cli.js",
                b"#!/bin/sh\necho npm\n",
                0o755,
            )],
            &[("pkg/bin/npm", "../lib/node_modules/npm/bin/npm-cli.js")],
        );
        let archive_path = tmp.path().join("node.tar.gz");
        fs::write(&archive_path, &valid_tgz).unwrap();

        let denied_source = ExternalSource {
            os: TargetOs::Linux,
            arch: TargetArch::X86_64,
            abi: None,
            url: Some(format!("file://{}", archive_path.display())),
            github: None,
            sha256: sha256_hex(&valid_tgz),
            blake3: None,
            format: ArchiveFormat::TarGz,
            strip_components: 1,
            members: vec![],
            verify_bin: None,
            allow_relative_symlinks: false,
        };
        let err = fetch_and_extract_external(&denied_source, &staging, true).unwrap_err();
        assert!(
            !matches!(err, vaelget_core::CoreError::Unsupported(_)),
            "tar.gz symlink rejection must fail for a symlink-safety reason, not Unsupported"
        );
    }

    // Zip with symlink rejected when false
    #[cfg(feature = "archive-zip")]
    {
        let zip_path = tmp.path().join("node.zip");
        {
            use std::io::Write;
            let f = fs::File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.add_symlink("bin/npm", "../lib/npm-cli.js", opts)
                .unwrap();
            zw.start_file("lib/npm-cli.js", opts).unwrap();
            zw.write_all(b"ok").unwrap();
            zw.finish().unwrap();
        }
        let mut budget = vaelget_installer::archive::ExtractionBudget::default();
        let mut sink = vaelget_installer::archive::EphemeralDirSink {
            root: tmp.path().join("zip_out_denied"),
            overwrite: true,
        };
        let err = vaelget_installer::archive::extract_archive_file(
            &zip_path,
            ArchiveFormat::Zip,
            0,
            &[],
            &mut budget,
            &mut sink,
        )
        .unwrap_err();
        assert!(
            !matches!(err, vaelget_core::CoreError::Unsupported(_)),
            "zip symlink rejection must fail for a symlink-safety reason, not Unsupported"
        );
    }

    // 2. Even with allow_relative_symlinks = true, unsafe targets are always rejected
    #[cfg(feature = "archive-gzip")]
    {
        let bad_cases = [
            ("escape", ("pkg/bin/bad", "../../etc/passwd"), &[][..]),
            ("absolute", ("pkg/bin/bad", "/etc/passwd"), &[][..]),
            ("dangling", ("pkg/bin/bad", "../missing.js"), &[][..]),
            (
                "directory_target",
                ("pkg/bin/bad", "../lib"),
                &[("pkg/lib/real.txt", b"hi" as &[u8], 0o644)][..],
            ),
            (
                "chained_symlink",
                ("pkg/bin/chain", "./npm"),
                &[("pkg/lib/npm-cli.js", b"hi" as &[u8], 0o644)][..],
            ),
            ("backslash", ("pkg/bin/bad", "..\\lib\\foo"), &[][..]),
            ("drive_prefix", ("pkg/bin/bad", "C:foo"), &[][..]),
        ];
        for (label, (link_path, target), files) in bad_cases {
            let mut syms = vec![(link_path, target)];
            if label == "chained_symlink" {
                syms.push(("pkg/bin/npm", "../lib/npm-cli.js"));
            }
            let tgz = build_tar_gz_with_symlinks(files, &syms);
            let p = tmp.path().join(format!("{label}.tar.gz"));
            fs::write(&p, &tgz).unwrap();
            let src = ExternalSource {
                os: TargetOs::Linux,
                arch: TargetArch::X86_64,
                abi: None,
                url: Some(format!("file://{}", p.display())),
                github: None,
                sha256: sha256_hex(&tgz),
                blake3: None,
                format: ArchiveFormat::TarGz,
                strip_components: 1,
                members: vec![],
                verify_bin: None,
                allow_relative_symlinks: true,
            };
            let dst = tmp.path().join(format!("out-{label}"));
            let err = fetch_and_extract_external(&src, &dst, true).unwrap_err();
            assert!(
                !matches!(err, vaelget_core::CoreError::Unsupported(_)),
                "unsafe symlink case {label} must fail closed for a symlink-safety reason, not Unsupported"
            );
        }
    }

    // 3. CopyDir with allow_relative_symlinks = false rejects staging symlink
    #[cfg(unix)]
    {
        let sandbox = tmp.path().join("sandbox");
        let copy_src = tmp.path().join("copy_src");
        fs::create_dir_all(copy_src.join("bin")).unwrap();
        fs::create_dir_all(copy_src.join("lib")).unwrap();
        fs::write(copy_src.join("lib/tool.js"), b"hi").unwrap();
        std::os::unix::fs::symlink("../lib/tool.js", copy_src.join("bin/tool")).unwrap();

        let pkg_id = PackageId::new("neotales/copy-deny-sym").unwrap();
        let roots = PlatformRoots::resolve(
            InstallScope::User,
            TargetOs::Linux,
            &PlatformEnvBases::default(),
            &pkg_id,
            Some(&sandbox),
        )
        .unwrap();
        let mut journal = MemoryJournal::new();
        let plan = InstallPlan {
            package_id: pkg_id,
            version: "1.0.0".into(),
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            scope: InstallScope::User,
            demands: ManifestDemands::default(),
            actions: vec![InstallAction::CopyDir {
                src: ".".into(),
                root: SafeRoot::App,
                dest: ".".into(),
                overwrite: false,
                allow_relative_symlinks: false,
            }],
        };
        let err = execute_plan(
            &plan,
            &copy_src,
            &roots,
            &mut journal,
            &InstallOptions {
                scope: InstallScope::User,
                target_os: TargetOs::Linux,
                package_kind: "package".into(),
                source_label: "test".into(),
                manifest_sha256: "4".repeat(64),
                force_overwrite: false,
                sandboxed: true,
                demands: ManifestDemands::default(),
                features: FeatureFlags::default(),
                allow_identical_existing: false,
                shared_slot_dir: None,
                shared_slot_owner: None,
            },
        )
        .unwrap_err();
        assert!(
            !matches!(err, vaelget_core::CoreError::Unsupported(_)),
            "CopyDir symlink rejection must fail for a symlink-safety reason, not Unsupported"
        );
    }
}

#[cfg(unix)]
#[cfg(feature = "archive-gzip")]
#[test]
fn allow_relative_symlinks_true_extracts_copies_verifies_trampolines_and_uninstalls() {
    use std::process::Command;

    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");

    let tgz = build_tar_gz_with_symlinks(
        &[(
            "node-v22/lib/node_modules/npm/bin/npm-cli.js",
            b"#!/bin/sh\necho npm-cli-ok:$1\n",
            0o755,
        )],
        &[("node-v22/bin/npm", "../lib/node_modules/npm/bin/npm-cli.js")],
    );
    let archive_path = tmp.path().join("node.tar.gz");
    fs::write(&archive_path, &tgz).unwrap();

    let source = ExternalSource {
        os: TargetOs::Linux,
        arch: TargetArch::X86_64,
        abi: None,
        url: Some(format!("file://{}", archive_path.display())),
        github: None,
        sha256: sha256_hex(&tgz),
        blake3: None,
        format: ArchiveFormat::TarGz,
        strip_components: 1,
        members: vec![],
        verify_bin: Some("bin/npm".into()),
        allow_relative_symlinks: true,
    };
    fetch_and_extract_external(&source, &staging, true).unwrap();
    assert_eq!(
        fs::read_link(staging.join("bin/npm")).unwrap(),
        Path::new("../lib/node_modules/npm/bin/npm-cli.js")
    );

    let pkg_id = PackageId::new("neotales/node-sym").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut journal = MemoryJournal::new();
    let plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "22.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![
            InstallAction::CopyDir {
                src: ".".into(),
                root: SafeRoot::App,
                dest: ".".into(),
                overwrite: false,
                allow_relative_symlinks: true,
            },
            InstallAction::InstallBin {
                src: "app:bin/npm".into(),
                name: None,
            },
        ],
    };
    execute_plan(
        &plan,
        &staging,
        &roots,
        &mut journal,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "external".into(),
            source_label: "test".into(),
            manifest_sha256: "5".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: ManifestDemands::default(),
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    let installed_npm_link = roots.get(SafeRoot::App).join("bin/npm");
    assert_eq!(
        fs::read_link(&installed_npm_link).unwrap(),
        Path::new("../lib/node_modules/npm/bin/npm-cli.js")
    );

    let bin_shim = roots.get(SafeRoot::Bin).join("npm");
    let out = Command::new(&bin_shim).arg("install").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "npm-cli-ok:install"
    );

    let verify = verify_package(&pkg_id, InstallScope::User, &journal).unwrap();
    assert!(verify.is_ok(), "unexpected verify failure: {verify:?}");

    // Tampering symlink target is caught by verify_package
    fs::remove_file(&installed_npm_link).unwrap();
    std::os::unix::fs::symlink("../lib/other.js", &installed_npm_link).unwrap();
    let tampered = verify_package(&pkg_id, InstallScope::User, &journal).unwrap();
    assert!(!tampered.is_ok());
    assert_eq!(
        tampered.mismatched,
        vec![installed_npm_link.to_string_lossy().into_owned()]
    );
    fs::remove_file(&installed_npm_link).unwrap();
    std::os::unix::fs::symlink(
        "../lib/node_modules/npm/bin/npm-cli.js",
        &installed_npm_link,
    )
    .unwrap();

    // Clean uninstall removes trampoline, symlink, target file, and dirs
    uninstall_package(&pkg_id, InstallScope::User, &mut journal).unwrap();
    assert!(!bin_shim.exists());
    assert!(fs::symlink_metadata(&installed_npm_link).is_err());
    assert!(
        !roots
            .get(SafeRoot::App)
            .join("lib/node_modules/npm/bin/npm-cli.js")
            .exists()
    );
}

#[cfg(unix)]
#[test]
fn shared_slot_rollback_preserves_first_owner_files_and_symlinks() {
    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let staging = tmp.path().join("staging");
    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::create_dir_all(staging.join("lib")).unwrap();
    fs::write(staging.join("lib/tool.js"), b"console.log('ok');\n").unwrap();
    std::os::unix::fs::symlink("../lib/tool.js", staging.join("bin/tool")).unwrap();

    let pkg_id = PackageId::new("neotales/shared-sym").unwrap();
    let bases = PlatformEnvBases::default();
    let slot_dir = PlatformRoots::version_dir_with_project(
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        &pkg_id,
        "1.0.0",
        Some(&sandbox),
        None,
    )
    .unwrap();
    let user_roots = PlatformRoots::resolve_versioned_with_project(
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        &pkg_id,
        "1.0.0",
        Some(&sandbox),
        None,
    )
    .unwrap();

    // First owner installs regular file + relative symlink into the shared slot.
    let owner_a = vaelget_installer::slot_owner_key(InstallScope::User, None).unwrap();
    let mut journal_a = MemoryJournal::new();
    let plan_a = InstallPlan {
        package_id: pkg_id.clone(),
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![InstallAction::CopyDir {
            src: ".".into(),
            root: SafeRoot::App,
            dest: ".".into(),
            overwrite: false,
            allow_relative_symlinks: true,
        }],
    };
    execute_plan(
        &plan_a,
        &staging,
        &user_roots,
        &mut journal_a,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "a".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: ManifestDemands::default(),
            features: FeatureFlags::default(),
            allow_identical_existing: true,
            shared_slot_dir: Some(slot_dir.clone()),
            shared_slot_owner: Some(owner_a),
        },
    )
    .unwrap();

    // Second owner reuses the shared slot's files and symlinks, writes one private file,
    // and then fails on a missing trailing action. Rollback must remove only the second owner's
    // unshared write while preserving Owner A's live files and symlinks.
    let proj_dir = tmp.path().join("project-b");
    fs::create_dir_all(&proj_dir).unwrap();
    let owner_b =
        vaelget_installer::slot_owner_key(InstallScope::Project, Some(&proj_dir)).unwrap();
    let proj_roots = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        TargetOs::Linux,
        &bases,
        &pkg_id,
        "1.0.0",
        Some(&sandbox),
        Some(&proj_dir),
    )
    .unwrap();
    let mut journal_b = MemoryJournal::new();
    let plan_b = InstallPlan {
        package_id: pkg_id,
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::Project,
        demands: ManifestDemands::default(),
        actions: vec![
            InstallAction::CopyDir {
                src: ".".into(),
                root: SafeRoot::App,
                dest: ".".into(),
                overwrite: false,
                allow_relative_symlinks: true,
            },
            InstallAction::WriteFile {
                root: SafeRoot::Data,
                dest: "extra/owned-by-b.txt".into(),
                content: "ephemeral".into(),
                executable: false,
                overwrite: false,
            },
            InstallAction::CopyFile {
                src: "missing-file.txt".into(),
                root: SafeRoot::App,
                dest: "never.txt".into(),
                executable: false,
                overwrite: false,
            },
        ],
    };
    let err = execute_plan(
        &plan_b,
        &staging,
        &proj_roots,
        &mut journal_b,
        &InstallOptions {
            scope: InstallScope::Project,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "b".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: ManifestDemands::default(),
            features: FeatureFlags::default(),
            allow_identical_existing: true,
            shared_slot_dir: Some(slot_dir),
            shared_slot_owner: Some(owner_b),
        },
    );
    assert!(err.is_err());

    assert_eq!(
        fs::read(user_roots.get(SafeRoot::App).join("lib/tool.js")).unwrap(),
        b"console.log('ok');\n"
    );
    assert_eq!(
        fs::read_link(user_roots.get(SafeRoot::App).join("bin/tool")).unwrap(),
        Path::new("../lib/tool.js")
    );
    assert!(
        !proj_roots
            .get(SafeRoot::Data)
            .join("extra/owned-by-b.txt")
            .exists()
    );
}

#[test]
fn persistent_root_extract_archive_failure_rolls_back_files_and_restores_backups() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&staging).unwrap();

    // Archive extracts a new file, overwrites an existing file, and then fails during
    // symlink materialization (dangling symlink target).
    let tgz = build_tar_gz_with_symlinks(
        &[
            ("pkg/new-file.txt", b"new-content", 0o644),
            ("pkg/existing.txt", b"overwritten-content", 0o644),
        ],
        &[("pkg/bin/broken", "../missing-target")],
    );
    fs::write(staging.join("bundle.tar.gz"), &tgz).unwrap();

    let pkg_id = PackageId::new("neotales/extract-rb").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let app_root = roots.get(SafeRoot::App);
    fs::create_dir_all(app_root).unwrap();
    fs::write(app_root.join("existing.txt"), b"original-content").unwrap();

    let mut demands = ManifestDemands::default();
    demands.folders.push(FolderDemand {
        root: SafeRoot::App,
        path: ".".into(),
        allow_chmod: false,
        allow_acl: false,
        allow_extract: true,
    });
    let plan = InstallPlan {
        package_id: pkg_id,
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: demands.clone(),
        actions: vec![InstallAction::ExtractArchive {
            src: "bundle.tar.gz".into(),
            format: ArchiveFormat::TarGz,
            root: SafeRoot::App,
            dest: ".".into(),
            strip_components: 1,
            members: vec![],
            sha256: None,
            overwrite: true,
            allow_relative_symlinks: true,
        }],
    };

    let mut journal = MemoryJournal::new();
    let res = execute_plan(
        &plan,
        &staging,
        &roots,
        &mut journal,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "c".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands,
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    );
    assert!(res.is_err());
    assert!(!app_root.join("new-file.txt").exists());
    assert_eq!(
        fs::read(app_root.join("existing.txt")).unwrap(),
        b"original-content"
    );
}

#[test]
fn rollback_restores_original_file_after_multiple_overwrites() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&staging).unwrap();

    let pkg_id = PackageId::new("neotales/multi-ow").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let target = roots.get(SafeRoot::Data).join("config.txt");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, b"v0-original").unwrap();

    let plan = InstallPlan {
        package_id: pkg_id,
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![
            InstallAction::WriteFile {
                root: SafeRoot::Data,
                dest: "config.txt".into(),
                content: "v1-intermediate".into(),
                executable: false,
                overwrite: true,
            },
            InstallAction::WriteFile {
                root: SafeRoot::Data,
                dest: "config.txt".into(),
                content: "v2-final".into(),
                executable: false,
                overwrite: true,
            },
            InstallAction::CopyFile {
                src: "missing.txt".into(),
                root: SafeRoot::Data,
                dest: "never.txt".into(),
                executable: false,
                overwrite: false,
            },
        ],
    };

    let mut journal = MemoryJournal::new();
    assert!(
        execute_plan(
            &plan,
            &staging,
            &roots,
            &mut journal,
            &InstallOptions {
                scope: InstallScope::User,
                target_os: TargetOs::Linux,
                package_kind: "package".into(),
                source_label: "test".into(),
                manifest_sha256: "d".repeat(64),
                force_overwrite: false,
                sandboxed: true,
                demands: ManifestDemands::default(),
                features: FeatureFlags::default(),
                allow_identical_existing: false,
                shared_slot_dir: None,
                shared_slot_owner: None,
            },
        )
        .is_err()
    );
    assert_eq!(fs::read(&target).unwrap(), b"v0-original");
}

#[test]
fn windows_app_trampoline_prefers_cmd_over_extensionless_posix_script() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::write(staging.join("bin/npm"), b"#!/bin/sh\necho posix\n").unwrap();
    fs::write(staging.join("bin/npm.cmd"), b"@echo off\r\necho win\r\n").unwrap();

    let pkg_id = PackageId::new("neotales/node-win").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Windows,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut journal = MemoryJournal::new();
    let plan = InstallPlan {
        package_id: pkg_id,
        version: "22.0.0".into(),
        target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![
            InstallAction::CopyDir {
                src: ".".into(),
                root: SafeRoot::App,
                dest: ".".into(),
                overwrite: false,
                allow_relative_symlinks: false,
            },
            InstallAction::InstallBin {
                src: "app:bin/npm".into(),
                name: None,
            },
        ],
    };
    execute_plan(
        &plan,
        &staging,
        &roots,
        &mut journal,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Windows,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "e".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: ManifestDemands::default(),
            features: FeatureFlags::default(),
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        },
    )
    .unwrap();

    let cmd = fs::read_to_string(roots.get(SafeRoot::Bin).join("npm.cmd")).unwrap();
    assert!(
        cmd.contains("npm.cmd\" %*"),
        "expected npm.cmd target, got: {cmd}"
    );
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn copy_dir_rejects_non_utf8_symlink_filename() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::create_dir_all(staging.join("lib")).unwrap();
    fs::write(staging.join("lib/tool.js"), b"hi").unwrap();
    let non_utf8 = OsStr::from_bytes(b"bad-\xff-link");
    std::os::unix::fs::symlink("../lib/tool.js", staging.join("bin").join(non_utf8)).unwrap();

    let pkg_id = PackageId::new("neotales/non-utf8-sym").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut journal = MemoryJournal::new();
    let plan = InstallPlan {
        package_id: pkg_id,
        version: "1.0.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![InstallAction::CopyDir {
            src: ".".into(),
            root: SafeRoot::App,
            dest: ".".into(),
            overwrite: false,
            allow_relative_symlinks: true,
        }],
    };
    assert!(
        execute_plan(
            &plan,
            &staging,
            &roots,
            &mut journal,
            &InstallOptions {
                scope: InstallScope::User,
                target_os: TargetOs::Linux,
                package_kind: "package".into(),
                source_label: "test".into(),
                manifest_sha256: "f".repeat(64),
                force_overwrite: false,
                sandboxed: true,
                demands: ManifestDemands::default(),
                features: FeatureFlags::default(),
                allow_identical_existing: false,
                shared_slot_dir: None,
                shared_slot_owner: None,
            },
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn validate_and_resolve_symlink_target_rejects_non_utf8_filename() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    assert!(
        vaelget_installer::safety::validate_and_resolve_symlink_target(
            &PathBuf::from("bin").join(OsStr::from_bytes(b"bad-\xff-link")),
            "../lib/tool.js",
        )
        .is_err()
    );
}

#[cfg(feature = "archive-gzip")]
#[test]
fn extract_archive_allows_nested_dash_segment_but_rejects_top_level_flag() {
    fn attempt(
        tmp: &Path,
        label: &str,
        pkg_id: &str,
        tgz: &[u8],
    ) -> (
        PathBuf,
        MemoryJournal,
        vaelget_core::Outcome<vaelget_installer::InstallReport>,
    ) {
        let staging = tmp.join(format!("staging-{label}"));
        let sandbox = tmp.join(format!("sandbox-{label}"));
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("bundle.tar.gz"), tgz).unwrap();

        let pkg_id = PackageId::new(pkg_id).unwrap();
        let roots = PlatformRoots::resolve(
            InstallScope::User,
            TargetOs::Linux,
            &PlatformEnvBases::default(),
            &pkg_id,
            Some(&sandbox),
        )
        .unwrap();
        let app_root = roots.get(SafeRoot::App);

        let mut demands = ManifestDemands::default();
        demands.folders.push(FolderDemand {
            root: SafeRoot::App,
            path: ".".into(),
            allow_chmod: false,
            allow_acl: false,
            allow_extract: true,
        });
        let plan = InstallPlan {
            package_id: pkg_id,
            version: "1.0.0".into(),
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            scope: InstallScope::User,
            demands: demands.clone(),
            actions: vec![InstallAction::ExtractArchive {
                src: "bundle.tar.gz".into(),
                format: ArchiveFormat::TarGz,
                root: SafeRoot::App,
                dest: ".".into(),
                strip_components: 1,
                members: vec![],
                sha256: None,
                overwrite: true,
                allow_relative_symlinks: false,
            }],
        };

        let mut journal = MemoryJournal::new();
        let result = execute_plan(
            &plan,
            &staging,
            &roots,
            &mut journal,
            &InstallOptions {
                scope: InstallScope::User,
                target_os: TargetOs::Linux,
                package_kind: "package".into(),
                source_label: "test".into(),
                manifest_sha256: "a".repeat(64),
                force_overwrite: false,
                sandboxed: true,
                demands,
                features: FeatureFlags::default(),
                allow_identical_existing: false,
                shared_slot_dir: None,
                shared_slot_owner: None,
            },
        );
        (app_root.to_path_buf(), journal, result)
    }

    let tmp = tempdir().unwrap();

    // Go toolchain archives nest `-not-hidden` deep under `go/`; after
    // stripping the top `go` component it is a nested (idx > 0) segment.
    let go_tgz = build_tar_gz(&[
        (
            "go/src/embed/internal/embedtest/testdata/-not-hidden/fortune.txt",
            b"fortune\n",
            0o644,
        ),
        ("go/bin/go", b"#!/bin/sh\necho go\n", 0o755),
    ]);
    let (app_root, mut journal, result) =
        attempt(tmp.path(), "go", "neotales/go-toolchain", &go_tgz);
    result.unwrap();
    let fortune = app_root.join("src/embed/internal/embedtest/testdata/-not-hidden/fortune.txt");
    assert_eq!(fs::read(&fortune).unwrap(), b"fortune\n");
    let pkg_id = PackageId::new("neotales/go-toolchain").unwrap();
    assert!(
        verify_package(&pkg_id, InstallScope::User, &journal)
            .unwrap()
            .is_ok()
    );
    uninstall_package(&pkg_id, InstallScope::User, &mut journal).unwrap();
    assert!(!fortune.exists());

    // A top-level `-flag.txt` (after stripping `go`) stays rejected fail-closed.
    let bad_tgz = build_tar_gz(&[("go/-flag.txt", b"bad\n", 0o644)]);
    let (bad_root, bad_journal, bad_result) =
        attempt(tmp.path(), "flag", "neotales/flag-pkg", &bad_tgz);
    assert!(bad_result.is_err());
    assert!(!bad_root.join("-flag.txt").exists());
    assert!(
        bad_journal
            .get_installed(
                &PackageId::new("neotales/flag-pkg").unwrap(),
                InstallScope::User
            )
            .unwrap()
            .is_none()
    );
}
