//! Machine profile convergence entry point.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use semver::{Version, VersionReq};
use serde_json::json;
use vaelget_config::{PlatformEnvBases, PlatformRoots, VaelgetConfig};
use vaelget_core::{
    CoreError, InstallJournal, InstallScope, Outcome, PackageId, TargetOs, TargetTriple, sha256_hex,
};
use vaelget_installer::{
    CompiledPackage, DscCheckpointStore, DscExecuteOptions, DscExecutionOutcome, DscPlan,
    DscPlannedStep, DscRunStatus, DscStepAction, DscStepExecutor, DscStepResult, DscStepStatus,
    PlatformRebootDriver, PrepareOptions, execute_compiled_install_with_metadata,
    execute_machine_profile, plan_machine_profile, uninstall_package_with_options,
    upgrade_package_with_metadata,
};
use vaelget_manifest::{
    DesiredPackageSource, DesiredPackageSpec, EnsureState, MachineProfile, ManifestFormat,
    VaelManifest, diff_demands,
};
use vaelget_ospm::{ProcessRunner, ProviderContext, ProviderOp, SystemRunner};
use vaelget_registry::RegistryClient;
use vaelget_script::{
    ConfigOutputKind, ScriptOptions, eval_config_output_file, is_config_script_path,
};
use vaelget_state::{DscRunRecord, DscStepRecord, StateStore};

use crate::{
    Cli, Commands, active_config, approve_demand_changes, check_upgrade_dependents,
    evaluate_and_confirm_demands, install_dependencies, installed_manifest, open_command_store,
    prepare_input, prepare_registry_artifact, resolve_state_db_path, staging_dir,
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

impl DscCheckpointStore for StateDscCheckpointStore<'_> {
    fn create_run(&mut self, options: &DscExecuteOptions, plan: &DscPlan) -> Outcome<()> {
        let now = timestamp();
        let record = DscRunRecord {
            run_id: options.run_id.clone(),
            profile_id: plan.profile_id.to_string(),
            profile_sha256: plan.profile_sha256.clone(),
            profile_path: options.profile_path.clone(),
            status: vaelget_state::DscRunStatus::Running,
            reboot_policy: options.reboot_policy.to_string(),
            reboot_reason: None,
            started_at: now.clone(),
            updated_at: now.clone(),
        };
        let steps = plan
            .steps
            .iter()
            .map(|step| DscStepRecord {
                run_id: options.run_id.clone(),
                seq: step.seq as i64,
                step_id: step.id.to_string(),
                scope: step.scope.to_string(),
                ensure: format!("{:?}", step.ensure).to_lowercase(),
                status: vaelget_state::DscStepStatus::Pending,
                action: format!("{:?}", step.action).to_lowercase(),
                detail: None,
                reboot_triggered: false,
                updated_at: now.clone(),
            })
            .collect::<Vec<_>>();
        self.0.create_dsc_run(&record, &steps)
    }

    fn load_run(
        &self,
        run_id: &str,
    ) -> Outcome<Option<(DscPlan, BTreeMap<PackageId, DscStepStatus>)>> {
        let Some((run, records)) = self.0.get_dsc_run(run_id)? else {
            return Ok(None);
        };
        let steps = records
            .iter()
            .map(|r| {
                let id = PackageId::new(&r.step_id)?;
                let scope = match r.scope.as_str() {
                    "project" => InstallScope::Project,
                    "user" => InstallScope::User,
                    _ => InstallScope::Global,
                };
                let ensure = match r.ensure.as_str() {
                    "absent" => EnsureState::Absent,
                    "latest" => EnsureState::Latest,
                    _ => EnsureState::Present,
                };
                let action = match r.action.as_str() {
                    "install" => DscStepAction::Install,
                    "upgrade" => DscStepAction::Upgrade,
                    "remove" => DscStepAction::Remove,
                    "skiposmismatch" => DscStepAction::SkipOsMismatch,
                    _ => DscStepAction::AlreadyConverged,
                };
                Ok(DscPlannedStep {
                    seq: r.seq as usize,
                    id,
                    scope,
                    ensure,
                    action,
                    current_version: None,
                    target_version: None,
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
                };
                Ok((PackageId::new(&r.step_id)?, status))
            })
            .collect::<Outcome<BTreeMap<_, _>>>()?;
        Ok(Some((
            DscPlan {
                profile_id: PackageId::new(&run.profile_id)?,
                profile_sha256: run.profile_sha256,
                steps,
            },
            statuses,
        )))
    }

    fn update_step(
        &mut self,
        run_id: &str,
        step: &DscPlannedStep,
        status: DscStepStatus,
        detail: Option<&str>,
        reboot_triggered: bool,
    ) -> Outcome<()> {
        let status = match status {
            DscStepStatus::Completed => vaelget_state::DscStepStatus::Completed,
            DscStepStatus::Skipped => vaelget_state::DscStepStatus::Skipped,
            DscStepStatus::RebootPending => vaelget_state::DscStepStatus::RebootPending,
            DscStepStatus::Failed => vaelget_state::DscStepStatus::Failed,
            DscStepStatus::Pending => vaelget_state::DscStepStatus::Pending,
        };
        self.0.update_dsc_step(
            run_id,
            &DscStepRecord {
                run_id: run_id.into(),
                seq: step.seq as i64,
                step_id: step.id.to_string(),
                scope: step.scope.to_string(),
                ensure: format!("{:?}", step.ensure).to_lowercase(),
                status,
                action: format!("{:?}", step.action).to_lowercase(),
                detail: detail.map(str::to_owned),
                reboot_triggered,
                updated_at: timestamp(),
            },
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

    fn registry_location(&self, name: Option<&str>) -> Outcome<String> {
        let entry = match name {
            Some(name) => Some(
                self.profile
                    .registries
                    .iter()
                    .find(|entry| entry.name == name)
                    .ok_or_else(|| {
                        CoreError::Registry(format!("unknown profile registry {name}"))
                    })?,
            ),
            None => {
                if let Some(location) = &self.cli.registry {
                    return Ok(location.clone());
                }
                self.profile.registries.first()
            }
        };
        let location = &entry
            .ok_or_else(|| CoreError::Registry("provide --registry or a profile registry".into()))?
            .location;
        if location.contains("://") {
            Ok(location.clone())
        } else {
            Ok(self
                .profile_dir
                .join(location)
                .to_string_lossy()
                .into_owned())
        }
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
        let installed = store.get_installed(id, scope)?;
        if let Some(current) = &installed {
            check_upgrade_dependents(store, id, scope, &parse_version(&manifest.package.version)?)?;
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
        let verify = self.verify_sig || !self.pub_keys.is_empty() || cfg.trust.require_signatures;
        let mut installed = installed_versions(store, scope)?;
        if installed.get(id).is_some_and(|current| current == version) {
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
            )?;
            let manifest = input.manifest()?;
            check_identity(&manifest, id, version)?;
            check_dependencies(&manifest, self.target, &installed)?;
            changes.push(self.prepare_change(scope, spec, store, cfg, staging, &input)?);
        } else {
            let location = self.registry_location(registry)?;
            let graph = RegistryClient::open(&location)?.resolve_dependency_graph(
                id,
                Some(&format!("={version}")),
                self.target,
                &installed,
            )?;
            for node in graph.install_order {
                if node.already_installed_version.is_some() {
                    continue;
                }
                let staging =
                    staging_dir(scope, project, self.cli.root.as_deref(), self.target.os)?;
                let input = prepare_registry_artifact(
                    node.artifact,
                    &node.id,
                    &location,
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
                        "registry manifest does not match artifact for {}",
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
            let roots = PlatformRoots::resolve_with_project(
                scope,
                self.target.os,
                &PlatformEnvBases::from_env(),
                &manifest.package.id,
                self.cli.root.as_deref(),
                project,
            )?;
            let opts = change.compiled.install_options_with_features(
                self.cli.force,
                self.cli.root.is_some(),
                cfg.features.clone(),
            );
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
        if self.cli.root.is_some() {
            return Err(CoreError::Installer(format!(
                "cannot execute OS package manager {provider} with --root: it would modify the host OS"
            )));
        }
        let op = match step.action {
            DscStepAction::Install => ProviderOp::Install,
            DscStepAction::Upgrade => ProviderOp::Update,
            DscStepAction::Remove => ProviderOp::Remove,
            _ => return Ok(DscStepResult::default()),
        };
        let invocation = vaelget_ospm::plan_invocation_with_ctx(
            provider,
            op,
            Some(package),
            &ProviderContext {
                scope: Some(step.scope),
                exact_version: step.target_version.clone(),
            },
        )?;
        let output = SystemRunner::default()
            .capture(&invocation)
            .map_err(|err| CoreError::Installer(format!("{provider}: {err}")))?;
        if !matches!(output.code, 0 | 3010) {
            return Err(CoreError::Installer(format!(
                "{provider} exited with status {}: {}",
                output.code,
                output.stderr.trim()
            )));
        }
        let reboot_required = output.code == 3010;
        Ok(DscStepResult {
            detail: Some(format!("{provider}: {op:?} {package}")),
            reboot_required,
            reboot_reason: reboot_required
                .then(|| "OS installer exited 3010 (reboot required)".to_owned()),
        })
    }
}

struct PreparedChange {
    staging: tempfile::TempDir,
    compiled: CompiledPackage,
    upgrade: bool,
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
            let DesiredPackageSource::Ospm { provider, .. } = &spec.source else {
                unreachable!();
            };
            vaelget_ospm::validate_provider_scope(provider.as_str(), scope)?;
            let action = match spec.ensure {
                EnsureState::Present => DscStepAction::Install,
                EnsureState::Latest => DscStepAction::Upgrade,
                EnsureState::Absent => DscStepAction::Remove,
            };
            return Ok((action, None, spec.version.clone()));
        };
        let project = self.project_for_scope(scope)?;
        let store = open_command_store(self.cli, scope, project.as_deref())?;
        let id = vpkg_id(spec);
        let current = store.get_installed(id, scope)?.map(|pkg| pkg.version);
        if spec.ensure == EnsureState::Absent {
            let action = if current.is_some() {
                DscStepAction::Remove
            } else {
                DscStepAction::AlreadyConverged
            };
            return Ok((action, current, None));
        }
        let req = spec.version.as_deref().map(parse_requirement).transpose()?;
        let current_version = current.as_deref().map(parse_version).transpose()?;
        let matches = |version: &Version| req.as_ref().is_none_or(|req| req.matches(version));
        let satisfied = current_version.as_ref().is_some_and(matches);
        let desired = if let Some(path) = path {
            // A local input can be inspected without staging or downloading anything.
            let input = prepare_input(
                &self.profile_dir.join(path).to_string_lossy(),
                target,
                None,
                self.cli.allow_file_urls,
                self.profile_dir,
                &VaelgetConfig::default(),
                false,
                &[],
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
            (!satisfied
                || current_version
                    .as_ref()
                    .is_some_and(|current| current < &parsed))
            .then(|| version.clone())
        } else if satisfied && spec.ensure == EnsureState::Present {
            None
        } else {
            let client = RegistryClient::open(&self.registry_location(registry.as_deref())?)?;
            if let Some(current) = current.as_deref().filter(|_| satisfied) {
                latest_matching_version(
                    &client,
                    id,
                    current,
                    req.as_ref(),
                    self.profile.defaults.allow_major_upgrades,
                )?
            } else {
                let graph = client.resolve_dependency_graph(
                    id,
                    spec.version.as_deref(),
                    target,
                    &installed_versions(&store, scope)?,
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
        vars,
        deny_scripts,
        accept_script_modules,
        verify_sig,
        pub_key,
        ..
    } = &cli.command
    else {
        unreachable!("expected apply command");
    };
    let saved = resume
        .as_ref()
        .map(|id| {
            let store = open_command_store(cli, scope, project)?;
            load_resume_run(&store, id.as_deref())
        })
        .transpose()?;
    let path = profile
        .clone()
        .or_else(|| saved.as_ref()?.profile_path.as_deref().map(PathBuf::from))
        .ok_or_else(|| CoreError::Installer("provide a machine profile path".into()))?;
    let path = std::path::absolute(path)?;
    let profile = load_profile(&path, vars)?;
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
        project,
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
    if cli.root.is_none() && target.os != TargetOs::current() {
        return Err(CoreError::Installer(
            "refusing cross-OS apply without --root <sandbox>".into(),
        ));
    }
    let run_id = saved
        .as_ref()
        .map(|run| run.run_id.clone())
        .unwrap_or_else(|| {
            let epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            format!("{}-{epoch}-{}", profile.machine.id, std::process::id())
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
    let driver = PlatformRebootDriver {
        sandboxed: cli.root.is_some(),
        sandbox_dir: cli.root.as_ref().map(|root| root.join("dsc-resume")),
    };
    let resume_command = if *resume_on_boot {
        let project = if plan
            .steps
            .iter()
            .any(|step| step.scope == InstallScope::Project)
        {
            executor.project_for_scope(InstallScope::Project)?
        } else {
            project.map(Path::to_path_buf)
        };
        boot_command(cli, scope, project.as_deref(), &run_id, &path)?
    } else {
        Vec::new()
    };
    let options = DscExecuteOptions {
        resume_command,
        run_id,
        profile_path: Some(profile_path.to_owned()),
        reboot_policy,
        resume: saved.is_some(),
        schedule_resume_on_boot: *resume_on_boot,
    };
    let mut store = writable_store(cli, scope, project)?;
    let outcome = execute_machine_profile(
        &profile,
        &plan,
        &options,
        &mut StateDscCheckpointStore(&mut store),
        &mut executor,
        &driver,
    )?;
    Ok(print_outcome(outcome, cli.json))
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

fn load_profile(path: &Path, vars: &[String]) -> Outcome<MachineProfile> {
    if is_config_script_path(path) {
        let output = eval_config_output_file(
            path,
            crate::parse_var_pairs(vars)?,
            &ScriptOptions::default(),
        )?;
        if let ConfigOutputKind::MachineProfile(profile) = output.kind {
            return Ok(*profile);
        }
        return Err(CoreError::Manifest(
            "configuration did not produce a machine profile".into(),
        ));
    }
    MachineProfile::parse(
        &std::fs::read_to_string(path)?,
        ManifestFormat::from_path(path)?,
    )
}

fn boot_command(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
    run_id: &str,
    profile_path: &Path,
) -> Outcome<Vec<String>> {
    let mut command = vec![
        std::env::current_exe()?.to_string_lossy().into_owned(),
        "apply".into(),
        profile_path.to_string_lossy().into_owned(),
        "--resume".into(),
        run_id.into(),
        "--resume-on-boot".into(),
        "--scope".into(),
        scope.to_string(),
    ];
    let Commands::Apply {
        vars,
        deny_scripts,
        accept_script_modules,
        verify_sig,
        pub_key,
        reboot_policy,
        ..
    } = &cli.command
    else {
        unreachable!("expected apply command");
    };
    for (flag, path) in [
        ("--root", cli.root.as_deref()),
        ("--project", project),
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
            .steps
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
                "profile_id": plan.profile_id, "profile_sha256": plan.profile_sha256, "steps": steps,
            })
        );
    } else {
        println!("Plan for {}", plan.profile_id);
        println!("STEP\tSCOPE\tACTION\tCURRENT\tTARGET");
        for step in &plan.steps {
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

fn print_outcome(outcome: DscExecutionOutcome, json_mode: bool) -> ExitCode {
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
            let resume_command = format!("vget apply --resume {run_id}");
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
