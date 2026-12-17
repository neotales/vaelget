//! Machine profile convergence entry point.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use semver::{Version, VersionReq};
use serde_json::json;
use vaelget_config::{PlatformEnvBases, PlatformRoots, ResolvedFeed, VaelgetConfig};
use vaelget_core::{
    CoreError, InstallJournal, InstallScope, Outcome, PackageId, TargetOs, TargetTriple, sha256_hex,
};
use vaelget_installer::{
    CompiledPackage, DscCheckpoint, DscCheckpointStore, DscExecuteOptions, DscExecutionOutcome,
    DscPlan, DscPlannedStep, DscRebootBoundary, DscRunStatus, DscStepAction, DscStepExecutor,
    DscStepResult, DscStepStatus, PlatformRebootDriver, PrepareOptions, RebootDriver,
    commit_compiled_side_by_side_with_project, execute_compiled_install_with_metadata,
    execute_machine_profile, plan_machine_profile, uninstall_package_with_options,
    uninstall_version_with_project, upgrade_package_with_metadata, verify_dsc_reboot_barrier,
};
use vaelget_manifest::{
    DesiredPackageSource, DesiredPackageSpec, EnsureState, MachineParseOptions, MachineProfile,
    ManifestFormat, VaelManifest, diff_demands,
};
use vaelget_ospm::{ProcessRunner, ProviderContext, ProviderOp, SystemRunner};
use vaelget_registry::{RegistryClient, ResolvedArtifact};
use vaelget_script::{ScriptOptions, eval_machine_section_file, is_config_script_path};
use vaelget_state::{DscRunRecord, DscStepRecord, StateStore};

use crate::{
    Cli, Commands, active_config, approve_demand_changes, check_upgrade_dependents,
    delegate_to_vpm, effective_meta_preference, evaluate_and_confirm_demands, install_dependencies,
    installed_manifest, open_command_store, open_resolved_feed, plan_vpm_delegation, prepare_input,
    prepare_registry_artifact, resolve_active_feed, resolve_state_db_path, staging_dir,
    uninstall_options,
};

/// Display a saved convergence run without creating a state database.
pub(crate) fn show_status(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
    run_id: Option<&str>,
) -> Outcome<()> {
    let store = open_command_store(cli, scope, project)?;
    let (run, steps) = match run_id {
        Some(id) => store.get_dsc_run(id)?,
        None => store.latest_dsc_run(None)?,
    }
    .ok_or_else(|| CoreError::Installer("DSC run not found".into()))?;
    if cli.json {
        let mut value =
            serde_json::to_value(&run).map_err(|err| CoreError::Installer(err.to_string()))?;
        value["steps"] =
            serde_json::to_value(&steps).map_err(|err| CoreError::Installer(err.to_string()))?;
        println!("{value}");
    } else {
        println!("Run {}: {}", run.run_id, run.status.as_str());
        println!("STEP\tSCOPE\tACTION\tSTATUS");
        for step in steps {
            println!(
                "{}\t{}\t{}\t{}",
                step.step_id,
                step.scope,
                step.action,
                step.status.as_str()
            );
        }
    }
    Ok(())
}

fn timestamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string()
}

/// Adapts durable state records to the installer's checkpoint contract.
struct StateDscCheckpointStore<'a>(&'a mut StateStore);

fn stored_scope(value: &str) -> Outcome<InstallScope> {
    match value {
        "user" => Ok(InstallScope::User),
        "project" => Ok(InstallScope::Project),
        "global" => Ok(InstallScope::Global),
        _ => Err(CoreError::InvalidIdentity("invalid DSC checkpoint scope")),
    }
}

fn checkpoint_step(
    run_id: &str,
    step: &DscPlannedStep,
    status: DscStepStatus,
    detail: Option<&str>,
    reboot_triggered: bool,
    now: String,
) -> DscStepRecord {
    let status = match status {
        DscStepStatus::Completed => vaelget_state::DscStepStatus::Completed,
        DscStepStatus::Skipped => vaelget_state::DscStepStatus::Skipped,
        DscStepStatus::RebootPending => vaelget_state::DscStepStatus::RebootPending,
        DscStepStatus::Failed => vaelget_state::DscStepStatus::Failed,
        DscStepStatus::Pending => vaelget_state::DscStepStatus::Pending,
        DscStepStatus::Running => vaelget_state::DscStepStatus::Running,
    };
    DscStepRecord {
        run_id: run_id.into(),
        seq: step.seq as i64,
        step_id: step.id.to_string(),
        scope: step.scope.to_string(),
        ensure: format!("{:?}", step.ensure).to_lowercase(),
        status,
        action: format!("{:?}", step.action).to_lowercase(),
        detail: detail.map(str::to_owned),
        reboot_triggered,
        updated_at: now,
        target_version: step.target_version.clone(),
    }
}

impl DscCheckpointStore for StateDscCheckpointStore<'_> {
    fn create_run(&mut self, options: &DscExecuteOptions, plan: &DscPlan) -> Outcome<()> {
        let now = timestamp();
        let record = DscRunRecord {
            run_id: options.run_id.clone(),
            profile_id: plan.profile_id().to_string(),
            profile_sha256: plan.profile_sha256().to_owned(),
            profile_path: options.profile_path.clone(),
            profile_section: options.profile_section.clone(),
            status: vaelget_state::DscRunStatus::Running,
            reboot_policy: options.reboot_policy.to_string(),
            reboot_reason: None,
            started_at: now.clone(),
            updated_at: now.clone(),
            boot_id: None,
            resume_scope: None,
            target_triple: plan.target_triple().to_owned(),
        };
        let steps = plan
            .steps()
            .iter()
            .map(|step| {
                checkpoint_step(
                    &options.run_id,
                    step,
                    DscStepStatus::Pending,
                    None,
                    false,
                    now.clone(),
                )
            })
            .collect::<Vec<_>>();
        self.0.create_dsc_run(&record, &steps)
    }

    fn load_run(&self, run_id: &str) -> Outcome<Option<DscCheckpoint>> {
        let Some((run, records)) = self.0.get_dsc_run(run_id)? else {
            return Ok(None);
        };
        let steps = records
            .iter()
            .map(|r| {
                let id = PackageId::new(&r.step_id)?;
                let scope = stored_scope(&r.scope)?;
                let ensure = match r.ensure.as_str() {
                    "absent" => EnsureState::Absent,
                    "latest" => EnsureState::Latest,
                    "present" => EnsureState::Present,
                    _ => return Err(CoreError::InvalidIdentity("invalid DSC checkpoint ensure")),
                };
                let action = match r.action.as_str() {
                    "install" => DscStepAction::Install,
                    "upgrade" => DscStepAction::Upgrade,
                    "remove" => DscStepAction::Remove,
                    "skiposmismatch" => DscStepAction::SkipOsMismatch,
                    "alreadyconverged" => DscStepAction::AlreadyConverged,
                    _ => return Err(CoreError::InvalidIdentity("invalid DSC checkpoint action")),
                };
                Ok(DscPlannedStep {
                    seq: r.seq as usize,
                    id,
                    scope,
                    ensure,
                    action,
                    current_version: None,
                    target_version: r.target_version.clone(),
                    reboot_behavior: Default::default(),
                    reason: None,
                })
            })
            .collect::<Outcome<Vec<_>>>()?;
        let statuses = records
            .into_iter()
            .map(|r| {
                let status = match r.status {
                    vaelget_state::DscStepStatus::Completed => DscStepStatus::Completed,
                    vaelget_state::DscStepStatus::Skipped => DscStepStatus::Skipped,
                    vaelget_state::DscStepStatus::RebootPending => DscStepStatus::RebootPending,
                    vaelget_state::DscStepStatus::Failed => DscStepStatus::Failed,
                    vaelget_state::DscStepStatus::Pending => DscStepStatus::Pending,
                    vaelget_state::DscStepStatus::Running => DscStepStatus::Running,
                };
                Ok((PackageId::new(&r.step_id)?, status))
            })
            .collect::<Outcome<BTreeMap<_, _>>>()?;
        Ok(Some(DscCheckpoint {
            profile_id: PackageId::new(&run.profile_id)?,
            profile_sha256: run.profile_sha256,
            target_triple: run.target_triple,
            steps,
            status: match run.status {
                vaelget_state::DscRunStatus::Running => DscRunStatus::Running,
                vaelget_state::DscRunStatus::AwaitingReboot => DscRunStatus::AwaitingReboot,
                vaelget_state::DscRunStatus::Completed => DscRunStatus::Completed,
                vaelget_state::DscRunStatus::Failed => DscRunStatus::Failed,
            },
            statuses,
            boot_id: run.boot_id,
            resume_scope: run.resume_scope.as_deref().map(stored_scope).transpose()?,
        }))
    }

    fn update_step(
        &mut self,
        run_id: &str,
        step: &DscPlannedStep,
        status: DscStepStatus,
        detail: Option<&str>,
        reboot_triggered: bool,
    ) -> Outcome<()> {
        self.0.update_dsc_step(
            run_id,
            &checkpoint_step(run_id, step, status, detail, reboot_triggered, timestamp()),
        )
    }

    fn record_step_and_status(
        &mut self,
        run_id: &str,
        step: &DscPlannedStep,
        detail: Option<&str>,
        boundary: &DscRebootBoundary<'_>,
    ) -> Outcome<()> {
        self.0.record_dsc_step_and_run_status(
            run_id,
            &checkpoint_step(
                run_id,
                step,
                DscStepStatus::Completed,
                detail,
                true,
                timestamp(),
            ),
            vaelget_state::DscRunStatus::AwaitingReboot,
            Some(boundary.reason),
            boundary.boot_id,
            boundary
                .resume_scope
                .map(|scope| scope.to_string())
                .as_deref(),
        )
    }

    fn update_run_status(
        &mut self,
        run_id: &str,
        status: DscRunStatus,
        reason: Option<&str>,
    ) -> Outcome<()> {
        let status = match status {
            DscRunStatus::Running => vaelget_state::DscRunStatus::Running,
            DscRunStatus::AwaitingReboot => vaelget_state::DscRunStatus::AwaitingReboot,
            DscRunStatus::Completed => vaelget_state::DscRunStatus::Completed,
            DscRunStatus::Failed => vaelget_state::DscRunStatus::Failed,
        };
        self.0
            .update_dsc_run_status(run_id, status, reason, &timestamp())
    }
}

struct CliDscExecutor<'a> {
    cli: &'a Cli,
    profile: &'a MachineProfile,
    profile_dir: &'a Path,
    target: &'a TargetTriple,
    project: Option<&'a Path>,
    deny_scripts: bool,
    accept_script_modules: &'a [String],
    verify_sig: bool,
    pub_keys: Vec<String>,
}

impl CliDscExecutor<'_> {
    fn project_for_scope(&self, scope: InstallScope) -> Outcome<Option<PathBuf>> {
        if scope == InstallScope::Project && self.project.is_none() && self.cli.root.is_none() {
            return vaelget_config::discover_project_root(&std::env::current_dir()?, None)
                .map(Some);
        }
        Ok(self.project.map(Path::to_path_buf))
    }

    fn registry_feed(&self, name: Option<&str>, cfg: &VaelgetConfig) -> Outcome<ResolvedFeed> {
        if let Some(name) = name {
            let entry = self
                .profile
                .registries
                .iter()
                .find(|entry| entry.name == name)
                .ok_or_else(|| CoreError::Registry(format!("unknown profile source {name}")))?;
            let location = if entry.location.contains("://") {
                entry.location.clone()
            } else {
                self.profile_dir
                    .join(&entry.location)
                    .to_string_lossy()
                    .into_owned()
            };
            return Ok(ResolvedFeed {
                name: Some(entry.name.clone()),
                location,
                require_signed: cfg.trust.require_signed_feeds,
                public_keys: Vec::new(),
                is_builtin_default: false,
            });
        }
        if self.cli.registry.is_none()
            && let Some(entry) = self.profile.registries.first()
        {
            let location = if entry.location.contains("://") {
                entry.location.clone()
            } else {
                self.profile_dir
                    .join(&entry.location)
                    .to_string_lossy()
                    .into_owned()
            };
            return Ok(ResolvedFeed {
                name: Some(entry.name.clone()),
                location,
                require_signed: cfg.trust.require_signed_feeds,
                public_keys: Vec::new(),
                is_builtin_default: false,
            });
        }
        resolve_active_feed(self.cli, cfg, None)
    }

    fn prepare_change(
        &self,
        scope: InstallScope,
        spec: &DesiredPackageSpec,
        store: &StateStore,
        cfg: &VaelgetConfig,
        staging: tempfile::TempDir,
        input: &crate::PreparedInput,
    ) -> Outcome<PreparedChange> {
        let manifest = input.manifest()?;
        let id = &manifest.package.id;
        let mut approved = self.cli.yes;
        let side_by_side = spec.side_by_side && id == vpkg_id(spec);
        let installed = if side_by_side {
            None
        } else {
            store.get_installed(id, scope)?
        };
        if let Some(current) = &installed {
            check_upgrade_dependents(
                store,
                id,
                scope,
                &parse_version(&manifest.package.version)?,
                None,
            )?;
            match installed_manifest(store, id, &current.version, scope)? {
                Some(old) => {
                    let diff = diff_demands(
                        &old.demands_report(scope, self.target),
                        &manifest.demands_report(scope, self.target),
                    );
                    approved = approve_demand_changes(
                        self.cli,
                        &diff,
                        &manifest,
                        self.accept_script_modules,
                        &cfg.demands,
                    )?;
                }
                None if self.cli.yes => {
                    eprintln!(
                        "warning: no persisted baseline exists for {id}; demands cannot be compared"
                    );
                }
                None => {
                    return Err(CoreError::Installer(format!(
                        "no persisted baseline exists for {id}; pass --yes to proceed"
                    )));
                }
            }
        }
        let accepted_script_modules = evaluate_and_confirm_demands(
            &manifest,
            scope,
            self.target,
            self.cli.root.is_some(),
            false,
            approved,
            self.accept_script_modules,
            false,
            &cfg.demands,
            &cfg.features,
            self.cli.json,
            self.cli.color,
        )?;
        let compiled = input.prepare(
            staging.path(),
            &PrepareOptions {
                scope,
                target: self.target.clone(),
                allow_file_urls: self.cli.allow_file_urls,
                deny_scripts: self.deny_scripts,
                accepted_script_modules,
                features: cfg.features.clone(),
                allowed_external_hosts: cfg.network.allowed_external_hosts.clone(),
                ..Default::default()
            },
        )?;
        Ok(PreparedChange {
            staging,
            compiled,
            upgrade: installed.is_some(),
            side_by_side,
            explicit: id == vpkg_id(spec) || store.is_package_explicit(id, scope)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn change_vpkg(
        &self,
        step: &DscPlannedStep,
        spec: &DesiredPackageSpec,
        path: Option<&str>,
        registry: Option<&str>,
        project: Option<&Path>,
        store: &mut StateStore,
        cfg: &VaelgetConfig,
    ) -> Outcome<DscStepResult> {
        let scope = step.scope;
        let id = vpkg_id(spec);
        let version = step
            .target_version
            .as_deref()
            .ok_or_else(|| CoreError::Installer(format!("no planned version for {id}")))?;
        let meta_pref = effective_meta_preference(None)?;
        let verify = self.verify_sig || !self.pub_keys.is_empty() || cfg.trust.require_signatures;
        let mut installed = installed_versions(store, scope)?;
        let already_installed = if spec.side_by_side {
            installed.remove(id);
            store.get_version(id, version, scope)?.is_some()
        } else {
            installed.get(id).is_some_and(|current| current == version)
        };
        if already_installed {
            return Ok(DscStepResult {
                detail: Some(format!("{id} {version} is already installed")),
                ..Default::default()
            });
        }
        let mut changes = Vec::new();
        if let Some(path) = path {
            let staging = staging_dir(scope, project, self.cli.root.as_deref(), self.target.os)?;
            let input = prepare_input(
                &self.profile_dir.join(path).to_string_lossy(),
                self.target,
                None,
                self.cli.allow_file_urls,
                staging.path(),
                cfg,
                verify,
                &self.pub_keys,
                &self.cli.source_pubkeys,
                &meta_pref,
            )?;
            let manifest = input.manifest()?;
            check_identity(&manifest, id, version)?;
            check_dependencies(&manifest, self.target, &installed)?;
            changes.push(self.prepare_change(scope, spec, store, cfg, staging, &input)?);
        } else {
            let feed = self.registry_feed(registry, cfg)?;
            let client = open_resolved_feed(&feed, &self.cli.source_pubkeys, cfg)?;
            let graph = client.resolve_dependency_graph_with_preference(
                id,
                Some(&format!("={version}")),
                self.target,
                &installed,
                &meta_pref,
            )?;
            for node in graph.install_order {
                if node.already_installed_version.is_some() {
                    continue;
                }
                if let ResolvedArtifact::Ospm { ospm, .. } = &node.artifact {
                    if !node.is_root {
                        return Err(CoreError::Registry(format!(
                            "dependency {} resolves to OS package manager {}:{}; OSPM delegation is only supported for root metapackages",
                            node.id, ospm.provider, ospm.package
                        )));
                    }
                    return self.execute_ospm_with(
                        step,
                        ospm.provider.as_str(),
                        &ospm.package,
                        ospm.version.as_deref(),
                    );
                }
                let staging =
                    staging_dir(scope, project, self.cli.root.as_deref(), self.target.os)?;
                let input = prepare_registry_artifact(
                    node.artifact,
                    &node.id,
                    &feed.location,
                    self.cli.allow_file_urls,
                    staging.path(),
                    cfg,
                    verify,
                    &self.pub_keys,
                )?;
                let manifest = input.manifest()?;
                check_identity(&manifest, &node.id, &node.version)?;
                if node
                    .manifest
                    .as_ref()
                    .is_some_and(|indexed| indexed != &manifest)
                {
                    return Err(CoreError::Registry(format!(
                        "source manifest does not match artifact for {}",
                        node.id
                    )));
                }
                check_dependencies(&manifest, self.target, &installed)?;
                changes.push(self.prepare_change(scope, spec, store, cfg, staging, &input)?);
                installed.insert(node.id, node.version);
            }
        }

        // Prepare and validate the entire graph before committing any package.
        let mut result = DscStepResult::default();
        for change in changes {
            let manifest = &change.compiled.manifest;
            if manifest.install.reboot_required {
                result.reboot_required = true;
                if let Some(reason) = &manifest.install.reboot_reason {
                    result.reboot_reason = Some(reason.clone());
                }
            }
            if &manifest.package.id == id {
                result.detail = Some(format!(
                    "{} {id} {version}",
                    if change.upgrade {
                        "upgraded"
                    } else {
                        "installed"
                    }
                ));
                if manifest.install.reboot_reason.is_some() {
                    result
                        .reboot_reason
                        .clone_from(&manifest.install.reboot_reason);
                }
            }
            if change.side_by_side {
                commit_compiled_side_by_side_with_project(
                    change.compiled,
                    change.staging.path(),
                    &PlatformEnvBases::from_env(),
                    self.cli.root.as_deref(),
                    project,
                    store,
                    true,
                    self.cli.force,
                )?;
                continue;
            }
            let roots = PlatformRoots::resolve_with_project(
                scope,
                self.target.os,
                &PlatformEnvBases::from_env(),
                &manifest.package.id,
                self.cli.root.as_deref(),
                project,
            )?;
            let roots = if scope == InstallScope::Project {
                PlatformRoots::resolve_versioned_with_project(
                    scope,
                    self.target.os,
                    &PlatformEnvBases::from_env(),
                    &manifest.package.id,
                    &manifest.package.version,
                    self.cli.root.as_deref(),
                    project,
                )?
            } else {
                roots
            };
            let mut opts = change.compiled.install_options_with_features(
                self.cli.force,
                self.cli.root.is_some(),
                cfg.features.clone(),
            );
            if scope == InstallScope::Project {
                opts.allow_identical_existing = true;
                opts.shared_slot_dir = Some(PlatformRoots::version_dir_with_project(
                    scope,
                    self.target.os,
                    &PlatformEnvBases::from_env(),
                    &manifest.package.id,
                    &manifest.package.version,
                    self.cli.root.as_deref(),
                    project,
                )?);
                opts.shared_slot_owner =
                    Some(vaelget_installer::slot_owner_key(scope, project)?.to_owned());
            }
            let deps = install_dependencies(store, manifest, scope, self.target)?;
            if change.upgrade {
                upgrade_package_with_metadata(
                    &change.compiled,
                    change.staging.path(),
                    &roots,
                    store,
                    &opts,
                    &deps,
                    change.explicit,
                )?;
            } else {
                execute_compiled_install_with_metadata(
                    &change.compiled,
                    change.staging.path(),
                    &roots,
                    store,
                    &opts,
                    &deps,
                    change.explicit,
                )?;
            }
        }
        Ok(result)
    }

    fn remove_vpkg(
        &self,
        id: &PackageId,
        scope: InstallScope,
        project: Option<&Path>,
        store: &mut StateStore,
        cfg: &VaelgetConfig,
    ) -> Outcome<DscStepResult> {
        let dependents = store.get_dependents(id, scope)?;
        if !dependents.is_empty() && !self.cli.force {
            let names = dependents.iter().map(PackageId::as_str).collect::<Vec<_>>();
            return Err(CoreError::Installer(format!(
                "cannot uninstall {id}: required by [{}]; pass --force to override",
                names.join(", ")
            )));
        }
        let manifest = store
            .get_installed(id, scope)?
            .map(|current| installed_manifest(store, id, &current.version, scope))
            .transpose()?
            .flatten();
        let opts = uninstall_options(
            self.cli,
            scope,
            self.target,
            project,
            id,
            store,
            cfg,
            self.deny_scripts,
            self.accept_script_modules,
        )?;
        uninstall_package_with_options(id, scope, store, &opts)?;
        Ok(DscStepResult {
            detail: Some(format!("removed {id}")),
            reboot_required: manifest.as_ref().is_some_and(|m| m.install.reboot_required),
            reboot_reason: manifest.and_then(|m| m.install.reboot_reason),
        })
    }

    fn execute_ospm(
        &self,
        step: &DscPlannedStep,
        provider: &str,
        package: &str,
    ) -> Outcome<DscStepResult> {
        self.execute_ospm_with(step, provider, package, step.target_version.as_deref())
    }

    fn execute_ospm_with(
        &self,
        step: &DscPlannedStep,
        provider: &str,
        package: &str,
        exact_version: Option<&str>,
    ) -> Outcome<DscStepResult> {
        if self.cli.root.is_some() {
            return Err(CoreError::Installer(format!(
                "cannot execute OS package manager {provider} with --root: it would modify the host OS"
            )));
        }
        if self.target.os != TargetOs::current() {
            return Err(CoreError::Installer(format!(
                "refusing cross-OS delegation to OS package manager {provider}:{package} for target {} on host {}",
                self.target.os,
                TargetOs::current()
            )));
        }
        let project = self.project_for_scope(step.scope)?;
        let cfg = active_config(self.cli, step.scope, project.as_deref())?;
        if cfg.trust.require_signatures || self.verify_sig || !self.pub_keys.is_empty() {
            return Err(CoreError::Installer(format!(
                "OS package manager {provider} cannot meet DSC signature verification policy"
            )));
        }
        let op = match step.action {
            DscStepAction::Install => ProviderOp::Install,
            DscStepAction::Upgrade => ProviderOp::Update,
            DscStepAction::Remove => ProviderOp::Remove,
            _ => return Ok(DscStepResult::default()),
        };
        if !self.cli.yes
            && !confirm(
                self.cli.json,
                &format!(
                    "Allow {provider} to {op:?} {package} in {} scope?",
                    step.scope
                ),
            )?
        {
            return Err(CoreError::Installer(format!(
                "OS package manager {provider} requires explicit approval; pass --yes or confirm interactively"
            )));
        }
        let plan = plan_vpm_delegation(
            &step.id,
            provider,
            package,
            exact_version,
            op,
            step.scope,
            false,
            true,
        )?;
        let result = delegate_to_vpm(plan)?;
        if !matches!(result.code, 0 | 3010) {
            return Err(CoreError::Installer(format!(
                "vpm delegation exited with status {}: {}",
                result.code,
                crate::ui::sanitize_terminal_text(result.stderr.trim())
            )));
        }
        let reboot_required = result.code == 3010;
        Ok(DscStepResult {
            detail: Some(format!("{provider}: {op:?} {package}")),
            reboot_required,
            reboot_reason: reboot_required
                .then(|| "OS installer exited 3010 (reboot required)".to_owned()),
        })
    }
}

fn ospm_installed_version(
    provider: &str,
    package: &str,
    scope: InstallScope,
) -> Outcome<Option<String>> {
    let provider = vaelget_ospm::normalize_provider_name(provider);
    let mut invocation = vaelget_ospm::plan_invocation_with_ctx(
        provider,
        ProviderOp::List,
        None,
        &ProviderContext {
            scope: Some(scope),
            exact_version: None,
            source: None,
        },
    )?;
    match provider {
        "apt" => {
            // dpkg-query also lists residual configs and partial installs.
            invocation.args[1] = "-f=${Package}\\t${Version}\\t${db:Status-Status}\\n".into();
        }
        "pacman" | "aur" | "dnf" | "yum" | "flatpak" | "chocolatey" | "macports" | "brew"
        | "scoop" => {}
        _ => {
            return Err(CoreError::Installer(format!(
                "DSC cannot verify installed state for OS package manager {provider}"
            )));
        }
    }
    let output = SystemRunner::default()
        .capture(&invocation)
        .map_err(|err| CoreError::Installer(format!("{provider}: {err}")))?;
    if output.code != 0 {
        return Err(CoreError::Installer(format!(
            "{provider} could not list installed packages (exit {}): {}",
            output.code,
            crate::ui::sanitize_terminal_text(output.stderr.trim())
        )));
    }
    if provider == "brew" {
        let entries: serde_json::Value = serde_json::from_str(&output.stdout)
            .map_err(|err| CoreError::Installer(format!("invalid brew installed list: {err}")))?;
        for (section, name_key, full_name_key) in [
            ("formulae", "name", "full_name"),
            ("casks", "token", "full_token"),
        ] {
            let items = entries[section].as_array().ok_or_else(|| {
                CoreError::Installer(format!("brew installed list is missing {section}"))
            })?;
            for item in items
                .iter()
                .filter(|item| item[name_key] == package || item[full_name_key] == package)
            {
                let version = if section == "formulae" {
                    item["installed"]
                        .as_array()
                        .and_then(|versions| versions.last())
                        .and_then(|version| version["version"].as_str())
                } else {
                    item["installed"].as_str()
                };
                if let Some(version) = version {
                    return Ok(Some(version.to_owned()));
                }
                if !item["installed"].is_null() {
                    return Err(CoreError::Installer(
                        "invalid brew installed version".into(),
                    ));
                }
            }
        }
        return Ok(None);
    }
    if provider == "apt" {
        for line in output.stdout.lines() {
            let mut columns = line.split('\t');
            if columns.next() != Some(package) {
                continue;
            }
            let version = columns.next().unwrap_or_default();
            match columns.next() {
                Some("installed") if !version.is_empty() => return Ok(Some(version.to_owned())),
                Some("config-files" | "not-installed") => {}
                _ => {
                    return Err(CoreError::Installer(format!(
                        "apt reports an incomplete installation of {package:?}"
                    )));
                }
            }
        }
        return Ok(None);
    }
    Ok(output.stdout.lines().find_map(|line| {
        let (name, version) = match provider {
            "chocolatey" => line.split_once('|')?,
            "flatpak" => line.split_once('\t')?,
            _ => {
                let mut columns = line.split_whitespace();
                (columns.next()?, columns.next()?)
            }
        };
        let matches = match provider {
            "dnf" | "yum" => name
                .rsplit_once('.')
                .is_some_and(|(name, _)| name == package),
            "chocolatey" | "scoop" => name.eq_ignore_ascii_case(package),
            _ => name == package,
        };
        matches.then(|| match provider {
            "macports" => version.trim_start_matches('@').to_owned(),
            _ => version.to_owned(),
        })
    }))
}

struct PreparedChange {
    staging: tempfile::TempDir,
    compiled: CompiledPackage,
    upgrade: bool,
    side_by_side: bool,
    explicit: bool,
}

impl DscStepExecutor for CliDscExecutor<'_> {
    fn inspect_step(
        &self,
        spec: &DesiredPackageSpec,
        scope: InstallScope,
        target: &TargetTriple,
    ) -> Outcome<(DscStepAction, Option<String>, Option<String>)> {
        let DesiredPackageSource::Vpkg { path, registry, .. } = &spec.source else {
            let DesiredPackageSource::Ospm { provider, package } = &spec.source else {
                unreachable!();
            };
            if spec.side_by_side {
                return Err(CoreError::Manifest(format!(
                    "{}: side_by_side is only supported for vpkg steps",
                    spec.id
                )));
            }
            vaelget_ospm::validate_provider_scope(provider.as_str(), scope)?;
            let provider = vaelget_ospm::normalize_provider_name(provider.as_str());
            let target_version = spec
                .version
                .clone()
                .filter(|_| spec.ensure != EnsureState::Absent);
            if let Some(version) = &target_version
                && (!matches!(provider, "apt" | "dnf" | "yum" | "chocolatey")
                    || version.is_empty()
                    || !version.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'.' | b'+' | b'-' | b':' | b'_' | b'~')
                    }))
            {
                return Err(CoreError::Installer(format!(
                    "{provider} cannot enforce DSC version {version:?}"
                )));
            }
            if self.cli.root.is_some() {
                let action = if spec.ensure == EnsureState::Absent {
                    DscStepAction::Remove
                } else {
                    DscStepAction::Install
                };
                return Ok((action, None, target_version));
            }
            if !vaelget_ospm::provider_applies(provider, TargetOs::current()) {
                return Err(CoreError::Installer(format!(
                    "{provider} is not available for this host OS"
                )));
            }
            let current = ospm_installed_version(provider, package, scope)?;
            let action = match (spec.ensure, current.as_deref(), target_version.as_deref()) {
                (EnsureState::Absent, None, _) => DscStepAction::AlreadyConverged,
                (EnsureState::Absent, Some(_), _) => DscStepAction::Remove,
                (_, Some(current), Some(desired)) if current == desired => {
                    DscStepAction::AlreadyConverged
                }
                (EnsureState::Present, Some(_), None) => DscStepAction::AlreadyConverged,
                (EnsureState::Latest, Some(_), None) => DscStepAction::Upgrade,
                _ => DscStepAction::Install,
            };
            return Ok((action, current, target_version));
        };
        let project = self.project_for_scope(scope)?;
        let store = open_command_store(self.cli, scope, project.as_deref())?;
        let id = vpkg_id(spec);
        let req = spec.version.as_deref().map(parse_requirement).transpose()?;
        let matches = |version: &Version| req.as_ref().is_none_or(|req| req.matches(version));
        let current = if spec.side_by_side {
            if spec.ensure == EnsureState::Absent {
                let version = side_by_side_removal_version(spec)?;
                let current = store
                    .get_version(id, &version, scope)?
                    .map(|pkg| pkg.version);
                let action = if current.is_some() {
                    DscStepAction::Remove
                } else {
                    DscStepAction::AlreadyConverged
                };
                return Ok((action, current, Some(version)));
            }
            store
                .list_versions(Some(id), Some(scope))?
                .into_iter()
                .map(|pkg| Ok((parse_version(&pkg.version)?, pkg.version)))
                .collect::<Outcome<Vec<_>>>()?
                .into_iter()
                .filter(|(version, _)| matches(version))
                .max_by(|(a, _), (b, _)| a.cmp(b))
                .map(|(_, version)| version)
        } else {
            store.get_installed(id, scope)?.map(|pkg| pkg.version)
        };
        if spec.ensure == EnsureState::Absent {
            let action = if current.is_some() {
                DscStepAction::Remove
            } else {
                DscStepAction::AlreadyConverged
            };
            return Ok((action, current, None));
        }
        let current_version = current.as_deref().map(parse_version).transpose()?;
        let satisfied = current_version.as_ref().is_some_and(matches);
        let desired = if let Some(path) = path {
            // A local input can be inspected without staging or downloading anything.
            let meta_pref = effective_meta_preference(None)?;
            let input = prepare_input(
                &self.profile_dir.join(path).to_string_lossy(),
                target,
                None,
                self.cli.allow_file_urls,
                self.profile_dir,
                &VaelgetConfig::default(),
                false,
                &[],
                &self.cli.source_pubkeys,
                &meta_pref,
            )?;
            let manifest = input.manifest()?;
            let version = &manifest.package.version;
            check_identity(&manifest, id, version)?;
            let parsed = parse_version(version)?;
            if !matches(&parsed) {
                return Err(CoreError::Manifest(format!(
                    "local package {id} {version} does not match the profile version requirement"
                )));
            }
            let needs_change = if spec.side_by_side {
                store.get_version(id, version, scope)?.is_none()
                    && (spec.ensure != EnsureState::Latest
                        || current_version
                            .as_ref()
                            .is_none_or(|current| current < &parsed))
            } else {
                !satisfied
                    || current_version
                        .as_ref()
                        .is_some_and(|current| current < &parsed)
            };
            if spec.side_by_side
                && !needs_change
                && store.get_version(id, version, scope)?.is_some()
            {
                return Ok((DscStepAction::AlreadyConverged, Some(version.clone()), None));
            }
            needs_change.then(|| version.clone())
        } else if satisfied && spec.ensure == EnsureState::Present {
            None
        } else {
            let cfg = active_config(self.cli, scope, self.project)?;
            let feed = self.registry_feed(registry.as_deref(), &cfg)?;
            let client = open_resolved_feed(&feed, &self.cli.source_pubkeys, &cfg)?;
            if let Some(current) = current.as_deref().filter(|_| satisfied) {
                latest_matching_version(
                    &client,
                    id,
                    current,
                    req.as_ref(),
                    self.profile.defaults.allow_major_upgrades,
                )?
            } else {
                let mut installed = installed_versions(&store, scope)?;
                if spec.side_by_side {
                    installed.remove(id);
                }
                let meta_pref = effective_meta_preference(None)?;
                let graph = client.resolve_dependency_graph_with_preference(
                    id,
                    spec.version.as_deref(),
                    target,
                    &installed,
                    &meta_pref,
                )?;
                Some(
                    graph
                        .install_order
                        .into_iter()
                        .find(|node| node.is_root)
                        .ok_or_else(|| {
                            CoreError::Registry(format!("dependency resolution omitted {id}"))
                        })?
                        .version,
                )
            }
        };
        let action = match (&current, &desired) {
            (_, None) => DscStepAction::AlreadyConverged,
            (None, Some(_)) => DscStepAction::Install,
            (Some(_), Some(_)) => DscStepAction::Upgrade,
        };
        Ok((action, current, desired))
    }

    fn verify_completed_step(
        &self,
        original: &DscPlannedStep,
        current: &DscPlannedStep,
        spec: &DesiredPackageSpec,
    ) -> bool {
        if current.action == DscStepAction::SkipOsMismatch {
            return original.action == current.action;
        }
        if matches!(spec.source, DesiredPackageSource::Ospm { .. })
            && spec.ensure == EnsureState::Latest
            && spec.version.is_none()
        {
            // The provider checks for updates during the update operation.
            return current.current_version.is_some();
        }
        current.action == DscStepAction::AlreadyConverged
            && (spec.ensure == EnsureState::Absent
                || original
                    .target_version
                    .as_ref()
                    .is_none_or(|version| current.current_version.as_ref() == Some(version)))
    }

    fn execute_step(
        &mut self,
        step: &DscPlannedStep,
        spec: &DesiredPackageSpec,
    ) -> Outcome<DscStepResult> {
        if matches!(
            step.action,
            DscStepAction::AlreadyConverged | DscStepAction::SkipOsMismatch
        ) {
            return Ok(DscStepResult::default());
        }
        match &spec.source {
            DesiredPackageSource::Ospm { provider, package } => {
                self.execute_ospm(step, provider.as_str(), package)
            }
            DesiredPackageSource::Vpkg { path, registry, .. } => {
                let project = self.project_for_scope(step.scope)?;
                let project = project.as_deref();
                let mut store = writable_store(self.cli, step.scope, project)?;
                let mut cfg = active_config(self.cli, step.scope, project)?;
                cfg.demands
                    .auto_accept
                    .extend(spec.accept_demands.iter().cloned());
                if step.action == DscStepAction::Remove {
                    if spec.side_by_side {
                        let version = side_by_side_removal_version(spec)?;
                        uninstall_version_with_project(
                            vpkg_id(spec),
                            &version,
                            step.scope,
                            self.target.os,
                            &PlatformEnvBases::from_env(),
                            self.cli.root.as_deref(),
                            project,
                            &mut store,
                        )?;
                        return Ok(DscStepResult {
                            detail: Some(format!("removed {} {version}", vpkg_id(spec))),
                            ..Default::default()
                        });
                    }
                    self.remove_vpkg(vpkg_id(spec), step.scope, project, &mut store, &cfg)
                } else {
                    self.change_vpkg(
                        step,
                        spec,
                        path.as_deref(),
                        registry.as_deref(),
                        project,
                        &mut store,
                        &cfg,
                    )
                }
            }
        }
    }
}

fn side_by_side_removal_version(spec: &DesiredPackageSpec) -> Outcome<String> {
    spec.version
        .as_deref()
        .and_then(|value| Version::parse(value.trim().trim_start_matches('=').trim()).ok())
        .map(|version| version.to_string())
        .ok_or_else(|| {
            CoreError::Manifest(format!(
                "{}: side_by_side with ensure = absent requires an exact version",
                spec.id
            ))
        })
}

fn vpkg_id(spec: &DesiredPackageSpec) -> &PackageId {
    match &spec.source {
        DesiredPackageSource::Vpkg { package, .. } => package.as_ref().unwrap_or(&spec.id),
        DesiredPackageSource::Ospm { .. } => unreachable!("not a native package"),
    }
}

fn parse_version(version: &str) -> Outcome<Version> {
    Version::parse(version)
        .map_err(|err| CoreError::Manifest(format!("invalid version {version:?}: {err}")))
}

fn parse_requirement(requirement: &str) -> Outcome<VersionReq> {
    VersionReq::parse(requirement).map_err(|err| {
        CoreError::Manifest(format!(
            "invalid version requirement {requirement:?}: {err}"
        ))
    })
}

fn installed_versions(
    store: &StateStore,
    scope: InstallScope,
) -> Outcome<BTreeMap<PackageId, String>> {
    store
        .list_installed(Some(scope))?
        .into_iter()
        .map(|pkg| Ok((PackageId::new(&pkg.id)?, pkg.version)))
        .collect()
}

fn latest_matching_version(
    client: &RegistryClient,
    id: &PackageId,
    current: &str,
    requirement: Option<&VersionReq>,
    allow_major: bool,
) -> Outcome<Option<String>> {
    let Some(latest) = client.latest_compatible_version(id, current, allow_major)? else {
        return Ok(None);
    };
    let newest = parse_version(&latest.version)?;
    if requirement.is_none_or(|req| req.matches(&newest)) {
        return Ok(Some(latest.version));
    }
    // The newest compatible release may be excluded by the profile's version range.
    let current = parse_version(current)?;
    Ok(client
        .show(id)?
        .versions
        .into_iter()
        .filter(|entry| !entry.yanked)
        .filter_map(|entry| {
            Version::parse(&entry.version)
                .ok()
                .map(|v| (v, entry.version))
        })
        .filter(|(v, _)| {
            v > &current
                && (allow_major
                    || (v.major == current.major && (v.major != 0 || v.minor == current.minor)))
                && requirement.is_none_or(|req| req.matches(v))
        })
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .map(|(_, version)| version))
}

fn check_identity(manifest: &VaelManifest, id: &PackageId, version: &str) -> Outcome<()> {
    if &manifest.package.id != id || manifest.package.version != version {
        return Err(CoreError::Manifest(format!(
            "expected {id} {version}, found {} {}",
            manifest.package.id, manifest.package.version
        )));
    }
    Ok(())
}

fn check_dependencies(
    manifest: &VaelManifest,
    target: &TargetTriple,
    installed: &BTreeMap<PackageId, String>,
) -> Outcome<()> {
    for dep in manifest
        .active_dependencies(target)
        .into_iter()
        .filter(|dep| !dep.optional)
    {
        let requirement = parse_requirement(dep.version_req.as_deref().unwrap_or("*"))?;
        let version = installed
            .get(&dep.id)
            .map(|v| parse_version(v))
            .transpose()?;
        if !version.as_ref().is_some_and(|v| requirement.matches(v)) {
            return Err(CoreError::Installer(format!(
                "{} requires {} {requirement} in the same scope",
                manifest.package.id, dep.id
            )));
        }
    }
    Ok(())
}

fn writable_store(cli: &Cli, scope: InstallScope, project: Option<&Path>) -> Outcome<StateStore> {
    let path = resolve_state_db_path(
        scope,
        &PlatformEnvBases::from_env(),
        cli.root.as_deref(),
        project,
    )?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    StateStore::open(path)
}

fn lock_checkpoints(cli: &Cli, scope: InstallScope, project: Option<&Path>) -> Outcome<File> {
    let lock_path = resolve_state_db_path(
        scope,
        &PlatformEnvBases::from_env(),
        cli.root.as_deref(),
        project,
    )?
    .with_extension("dsc.lock");
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    lock.try_lock().map_err(|err| {
        CoreError::Installer(format!(
            "cannot lock DSC checkpoints at {}: {err}",
            lock_path.display()
        ))
    })?;
    Ok(lock)
}

fn confirm(json_mode: bool, question: &str) -> Outcome<bool> {
    if json_mode || !io::stdin().is_terminal() {
        return Ok(false);
    }
    let mut stderr = io::stderr().lock();
    write!(stderr, "{question} [y/N] ")?;
    stderr.flush()?;
    drop(stderr);
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

struct CliRebootDriver {
    platform: PlatformRebootDriver,
    checkpoint_scope: InstallScope,
    json: bool,
}

impl RebootDriver for CliRebootDriver {
    fn sandboxed(&self) -> bool {
        self.platform.sandboxed()
    }

    fn boot_id(&self) -> Option<String> {
        self.platform.boot_id()
    }

    fn prompt_reboot(&self, reason: &str) -> Outcome<bool> {
        confirm(self.json, &format!("{reason}. Reboot now?"))
    }

    fn validate_resume_scope(&self, scope: InstallScope) -> Outcome<()> {
        if !self.sandboxed() && (scope == InstallScope::Global || scope != self.checkpoint_scope) {
            return Err(CoreError::Installer(
                "resume-on-boot cannot preserve the checkpoint's scope or host elevation and environment"
                    .into(),
            ));
        }
        self.platform.validate_resume_scope(scope)
    }

    fn os_reboot_pending(&self) -> bool {
        self.platform.os_reboot_pending()
    }

    fn schedule_resume_on_boot(
        &self,
        run_id: &str,
        command: &[String],
        scope: InstallScope,
    ) -> Outcome<Option<String>> {
        self.platform
            .schedule_resume_on_boot(run_id, command, scope)
    }

    fn clear_resume_on_boot(&self, run_id: &str, scope: InstallScope) -> Outcome<()> {
        self.platform.clear_resume_on_boot(run_id, scope)
    }

    fn trigger_reboot(&self, reason: &str) -> Outcome<()> {
        self.platform.trigger_reboot(reason)
    }
}

pub(crate) fn handle_apply(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
    target: &TargetTriple,
) -> Outcome<ExitCode> {
    let Commands::Apply {
        profile,
        diff,
        reboot_policy,
        resume,
        resume_on_boot,
        ignore_reboot_barrier,
        vars,
        deny_scripts,
        accept_script_modules,
        verify_sig,
        pub_key,
        section,
        ..
    } = &cli.command
    else {
        unreachable!("expected apply command");
    };
    let explicit_scope = cli.scope.is_some();
    let mut effective_scope = scope;
    let mut effective_project: Option<PathBuf> = project.map(Path::to_path_buf);
    let mut resolved_path: Option<PathBuf> = profile.clone();
    if resolved_path.is_none() && resume.is_none() {
        let start = match cli.project.as_deref() {
            Some(path) => std::path::absolute(path)?,
            None => std::env::current_dir()?,
        };
        let found = vaelget_config::discover_vaelenv_file(&start).ok_or_else(|| {
            CoreError::Installer(
                "provide a machine profile path (no vaelenv.vts/.ts/.toml/.yaml/.yml found)".into(),
            )
        })?;
        resolved_path = Some(found);
    }
    if let Some(ref candidate) = resolved_path {
        let abs = std::path::absolute(candidate)?;
        if vaelget_config::is_vaelenv_filename(&abs) && !explicit_scope {
            effective_scope = InstallScope::Project;
            effective_project = Some(
                abs.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."))
                    .to_path_buf(),
            );
        }
    }
    // A resume without a profile path cannot infer project scope from the
    // profile argument, so discover the nearest vaelenv file and probe its
    // project store for the checkpoint before locking or loading anything.
    if resume.is_some() && resolved_path.is_none() && !explicit_scope {
        let start = match cli.project.as_deref() {
            Some(path) => std::path::absolute(path)?,
            None => std::env::current_dir()?,
        };
        if let Some(found) = vaelget_config::discover_vaelenv_file(&start) {
            let candidate_project = found
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf();
            let candidate_store =
                open_command_store(cli, InstallScope::Project, Some(&candidate_project))?;
            if load_resume_run(
                &candidate_store,
                resume.as_ref().and_then(|id| id.as_deref()),
            )
            .is_ok()
            {
                effective_scope = InstallScope::Project;
                effective_project = Some(candidate_project);
            }
        }
    }
    // Hold the lock across planning, package effects, and checkpoint updates so
    // an unattended continuation cannot race a manual resume of the same run.
    let _checkpoint_lock = if *diff || cli.dry_run {
        None
    } else {
        Some(lock_checkpoints(
            cli,
            effective_scope,
            effective_project.as_deref(),
        )?)
    };
    let saved = resume
        .as_ref()
        .map(|id| {
            let store = open_command_store(cli, effective_scope, effective_project.as_deref())?;
            load_resume_run(&store, id.as_deref())
        })
        .transpose()?;
    if let Some(run) = &saved
        && run.target_triple != target.to_string()
    {
        return Err(CoreError::Installer(format!(
            "DSC checkpoint target triple is {}; current target is {target}",
            run.target_triple
        )));
    }
    if !(*diff || cli.dry_run) && cli.root.is_none() && target.os != TargetOs::current() {
        return Err(CoreError::Installer(
            "refusing cross-OS apply without --root <sandbox>".into(),
        ));
    }
    let driver = CliRebootDriver {
        platform: PlatformRebootDriver {
            sandboxed: cli.root.is_some(),
            sandbox_dir: cli.root.as_ref().map(|root| root.join("dsc-resume")),
        },
        checkpoint_scope: effective_scope,
        json: cli.json,
    };
    if !(*diff || cli.dry_run)
        && let Some(run) = &saved
        && run.status == vaelget_state::DscRunStatus::AwaitingReboot
    {
        verify_dsc_reboot_barrier(run.boot_id.as_deref(), *ignore_reboot_barrier, &driver)?;
    }
    let path = match resolved_path {
        Some(path) => std::path::absolute(path)?,
        None => {
            let saved_path = saved
                .as_ref()
                .and_then(|run| run.profile_path.as_deref())
                .map(PathBuf::from)
                .ok_or_else(|| CoreError::Installer("provide a machine profile path".into()))?;
            std::path::absolute(saved_path)?
        }
    };
    let is_vaelenv = vaelget_config::is_vaelenv_filename(&path);
    // Recover the checkpointed section on manual resume unless an explicit
    // matching --section override is supplied.
    let mut effective_section: Option<String> = if let Some(run) = &saved {
        match section.as_deref() {
            Some(explicit) => {
                if run.profile_section.as_deref() != Some(explicit) {
                    return Err(CoreError::Installer(
                        "DSC checkpoint section does not match --section".into(),
                    ));
                }
                section.clone()
            }
            None => run.profile_section.clone(),
        }
    } else {
        section.clone()
    };
    if effective_section.is_none() && is_vaelenv {
        effective_section = Some("packages".to_owned());
    }
    let profile = load_profile(&path, vars, effective_scope, effective_section.as_deref())?;
    if let Some(run) = &saved {
        let serialized =
            serde_json::to_vec(&profile).map_err(|err| CoreError::Installer(err.to_string()))?;
        if sha256_hex(&serialized) != run.profile_sha256 {
            return Err(CoreError::Installer(
                "DSC checkpoint does not match profile SHA-256".into(),
            ));
        }
    }
    let mut executor = CliDscExecutor {
        cli,
        profile: &profile,
        profile_dir: path.parent().unwrap_or(Path::new(".")),
        target,
        project: effective_project.as_deref(),
        deny_scripts: *deny_scripts,
        accept_script_modules,
        verify_sig: *verify_sig,
        pub_keys: pub_key
            .iter()
            .map(|key| key.to_string_lossy().into_owned())
            .collect(),
    };
    let plan = plan_machine_profile(&profile, target, &executor)?;
    if *diff || cli.dry_run {
        print_plan(&plan, cli.json);
        return Ok(ExitCode::SUCCESS);
    }
    let run_id = saved
        .as_ref()
        .map(|run| run.run_id.clone())
        .unwrap_or_else(|| {
            let epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            format!(
                "{}-{epoch}-{}",
                profile.machine.id.file_slug(),
                std::process::id()
            )
        });
    let reboot_policy = reboot_policy
        .as_deref()
        .or_else(|| saved.as_ref().map(|run| run.reboot_policy.as_str()))
        .map(str::parse)
        .transpose()?
        .unwrap_or(profile.defaults.reboot_policy);
    let profile_path = path
        .to_str()
        .ok_or_else(|| CoreError::Installer("profile path is not valid UTF-8".into()))?;
    let resume_project = if effective_scope == InstallScope::Project {
        effective_project.clone()
    } else if plan.steps().iter().any(|step| {
        step.scope == InstallScope::Project && step.action != DscStepAction::SkipOsMismatch
    }) {
        executor.project_for_scope(InstallScope::Project)?
    } else {
        effective_project.clone()
    };
    let resume_command = resume_command(
        cli,
        effective_scope,
        resume_project.as_deref(),
        &run_id,
        &path,
        effective_section.as_deref(),
    )?;
    let options = DscExecuteOptions {
        resume_command,
        run_id,
        profile_path: Some(profile_path.to_owned()),
        profile_section: effective_section.clone(),
        reboot_policy,
        resume: saved.is_some(),
        ignore_reboot_barrier: *ignore_reboot_barrier,
        schedule_resume_on_boot: *resume_on_boot,
    };
    let mut store = writable_store(cli, effective_scope, effective_project.as_deref())?;
    let outcome = execute_machine_profile(
        &profile,
        &plan,
        &options,
        &mut StateDscCheckpointStore(&mut store),
        &mut executor,
        &driver,
    )?;
    Ok(print_outcome(outcome, cli.json, &options.resume_command))
}

fn load_resume_run(store: &StateStore, run_id: Option<&str>) -> Outcome<DscRunRecord> {
    if let Some(id) = run_id {
        return store
            .get_dsc_run(id)?
            .map(|(run, _)| run)
            .ok_or_else(|| CoreError::Installer(format!("DSC run {id} not found")));
    }
    let awaiting = |run: &DscRunRecord| run.status == vaelget_state::DscRunStatus::AwaitingReboot;
    if let Some((run, _)) = store.latest_dsc_run(None)?
        && awaiting(&run)
    {
        return Ok(run);
    }
    store
        .list_dsc_runs()?
        .into_iter()
        .find(awaiting)
        .ok_or_else(|| CoreError::Installer("no DSC run is awaiting reboot".into()))
}

fn load_profile(
    path: &Path,
    vars: &[String],
    scope: InstallScope,
    section: Option<&str>,
) -> Outcome<MachineProfile> {
    let mut parse_options = MachineParseOptions::default().with_default_scope(scope);
    if let Some(sec) = section {
        parse_options = parse_options.with_section(sec.to_owned());
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        parse_options = parse_options.with_fallback_id(stem.to_owned());
    }
    if is_config_script_path(path) {
        return eval_machine_section_file(
            path,
            crate::parse_var_pairs(vars)?,
            &parse_options,
            &ScriptOptions::default(),
        );
    }
    MachineProfile::parse_section(
        &std::fs::read_to_string(path)?,
        ManifestFormat::from_path(path)?,
        &parse_options,
    )
}

fn resume_command(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
    run_id: &str,
    profile_path: &Path,
    effective_section: Option<&str>,
) -> Outcome<Vec<String>> {
    let mut command = vec![
        std::env::current_exe()?.to_string_lossy().into_owned(),
        "apply".into(),
        profile_path.to_string_lossy().into_owned(),
        "--resume".into(),
        run_id.into(),
    ];
    let project_in_scope = scope == InstallScope::Project && project.is_some();
    if let (InstallScope::Project, Some(dir)) = (scope, project) {
        command.extend([
            "--scope".into(),
            "project".into(),
            "--project".into(),
            std::path::absolute(dir)?.to_string_lossy().into_owned(),
        ]);
    } else {
        command.extend(["--scope".into(), scope.to_string()]);
    }
    let Commands::Apply {
        vars,
        deny_scripts,
        accept_script_modules,
        verify_sig,
        pub_key,
        reboot_policy,
        resume_on_boot,
        section,
        ..
    } = &cli.command
    else {
        unreachable!("expected apply command");
    };
    if let Some(sec) = effective_section.or(section.as_deref()) {
        command.extend(["--section".into(), sec.to_owned()]);
    }
    // Preserve CLI feed trust keys so a resumed run still verifies feeds.
    for feed_pubkey in &cli.source_pubkeys {
        let normalized =
            if feed_pubkey.starts_with("vaelget-ed25519:") || feed_pubkey.starts_with("ed25519:") {
                feed_pubkey.clone()
            } else if std::path::Path::new(feed_pubkey).exists() {
                std::path::absolute(feed_pubkey)?
                    .to_string_lossy()
                    .into_owned()
            } else {
                feed_pubkey.clone()
            };
        command.extend(["--feed-pubkey".into(), normalized]);
    }
    for (flag, path) in [
        ("--root", cli.root.as_deref()),
        ("--project", if project_in_scope { None } else { project }),
        ("--config", cli.config.as_deref()),
        ("--pub-key", pub_key.as_deref()),
    ] {
        if let Some(path) = path {
            command.extend([
                flag.to_owned(),
                std::path::absolute(path)?.to_string_lossy().into_owned(),
            ]);
        }
    }
    for (flag, value) in [
        ("--os", cli.os.as_deref()),
        ("--arch", cli.arch.as_deref()),
        ("--abi", cli.abi.as_deref()),
        ("--reboot-policy", reboot_policy.as_deref()),
    ] {
        if let Some(value) = value {
            command.extend([flag.to_owned(), value.to_owned()]);
        }
    }
    if let Some(registry) = &cli.registry {
        let location = if registry.contains("://") {
            registry.clone()
        } else {
            std::path::absolute(registry)?
                .to_string_lossy()
                .into_owned()
        };
        command.extend(["--registry".to_owned(), location]);
    }
    for (flag, enabled) in [
        ("--allow-file-urls", cli.allow_file_urls),
        ("--force", cli.force),
        ("--yes", cli.yes),
        ("--deny-scripts", *deny_scripts),
        ("--verify-sig", *verify_sig),
        ("--resume-on-boot", *resume_on_boot),
        ("--json", cli.json),
    ] {
        if enabled {
            command.push(flag.to_owned());
        }
    }
    command.extend(vars.iter().map(|value| format!("--var={value}")));
    command.extend(
        accept_script_modules
            .iter()
            .map(|value| format!("--accept-script-module={value}")),
    );
    Ok(command)
}

fn print_plan(plan: &DscPlan, json_mode: bool) {
    fn action_name(action: DscStepAction) -> &'static str {
        match action {
            DscStepAction::Install => "install",
            DscStepAction::Upgrade => "upgrade",
            DscStepAction::Remove => "remove",
            DscStepAction::AlreadyConverged => "already_converged",
            DscStepAction::SkipOsMismatch => "skip_os_mismatch",
        }
    }
    if json_mode {
        let steps: Vec<_> = plan
            .steps()
            .iter()
            .map(|step| {
                json!({
                    "seq": step.seq, "id": step.id, "scope": step.scope, "ensure": step.ensure,
                    "action": action_name(step.action), "current_version": step.current_version,
                    "target_version": step.target_version, "reboot_behavior": step.reboot_behavior,
                    "reason": step.reason,
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "profile_id": plan.profile_id(), "profile_sha256": plan.profile_sha256(),
                "target_triple": plan.target_triple(), "steps": steps,
            })
        );
    } else {
        println!("Plan for {}", plan.profile_id());
        println!("STEP\tSCOPE\tACTION\tCURRENT\tTARGET");
        for step in plan.steps() {
            println!(
                "{}\t{}\t{}\t{}\t{}",
                step.id,
                step.scope,
                action_name(step.action),
                step.current_version.as_deref().unwrap_or("-"),
                step.target_version.as_deref().unwrap_or("-")
            );
        }
    }
}

fn format_resume_command(command: &[String]) -> String {
    #[cfg(windows)]
    {
        // PowerShell invocation of a quoted executable and literal arguments.
        format!(
            "& {}",
            command
                .iter()
                .map(|arg| format!("'{}'", arg.replace('\'', "''")))
                .collect::<Vec<_>>()
                .join(" ")
        )
    }
    #[cfg(not(windows))]
    {
        command
            .iter()
            .map(|arg| {
                if !arg.is_empty()
                    && arg
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"/_.-=:".contains(&byte))
                {
                    arg.clone()
                } else {
                    format!("'{}'", arg.replace('\'', "'\\''"))
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn print_outcome(outcome: DscExecutionOutcome, json_mode: bool, command: &[String]) -> ExitCode {
    match outcome {
        DscExecutionOutcome::Converged {
            run_id,
            applied,
            skipped,
            reboot_recommended,
            reboot_reasons,
        } => {
            if json_mode {
                println!(
                    "{}",
                    json!({
                        "status": "converged", "run_id": run_id, "applied": applied, "skipped": skipped,
                        "reboot_recommended": reboot_recommended, "reboot_reasons": reboot_reasons,
                    })
                );
            } else {
                println!("Run {run_id} converged: {applied} applied, {skipped} skipped");
                for reason in reboot_reasons {
                    println!("Reboot recommended: {reason}");
                }
            }
            ExitCode::SUCCESS
        }
        DscExecutionOutcome::RebootRequired {
            run_id,
            completed_step_id,
            remaining_steps,
            reason,
            resume_scheduled,
            reboot_triggered,
        } => {
            let resume_command = format_resume_command(command);
            if json_mode {
                println!(
                    "{}",
                    json!({
                        "status": "reboot_required", "run_id": run_id, "completed_step_id": completed_step_id,
                        "remaining_steps": remaining_steps, "reason": reason, "resume_scheduled": resume_scheduled,
                        "reboot_triggered": reboot_triggered, "resume_command": resume_command,
                    })
                );
            } else {
                println!("Run {run_id} requires a reboot after {completed_step_id}: {reason}");
                println!("{remaining_steps} steps remaining. Resume with: {resume_command}");
                if let Some(registration) = resume_scheduled {
                    println!("Resume scheduled: {registration}");
                }
            }
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_rejects_invalid_scope_and_ensure() {
        let mut store = StateStore::open(":memory:").unwrap();
        for (id, scope, ensure) in [
            ("bad-scope", "machine", "present"),
            ("bad-ensure", "global", "unknown"),
        ] {
            let run = DscRunRecord {
                run_id: id.into(),
                profile_id: "profile".into(),
                profile_sha256: "digest".into(),
                profile_path: None,
                status: vaelget_state::DscRunStatus::Running,
                reboot_policy: "defer".into(),
                reboot_reason: None,
                started_at: "1".into(),
                updated_at: "1".into(),
                boot_id: None,
                resume_scope: None,
                target_triple: "linux-x86_64-gnu".into(),
                profile_section: None,
            };
            let step = DscStepRecord {
                run_id: id.into(),
                seq: 0,
                step_id: "pkg".into(),
                scope: scope.into(),
                ensure: ensure.into(),
                status: vaelget_state::DscStepStatus::Pending,
                action: "install".into(),
                detail: None,
                reboot_triggered: false,
                updated_at: "1".into(),
                target_version: None,
            };
            store.create_dsc_run(&run, &[step]).unwrap();
            assert!(matches!(
                StateDscCheckpointStore(&mut store).load_run(id),
                Err(CoreError::InvalidIdentity(_))
            ));
        }
    }
}
