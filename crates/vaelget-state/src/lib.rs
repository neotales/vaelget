//! Strict SQLite state store for sources, exact pins, bundle plans, and
//! installed package artifact journals.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, InstallScope, Outcome, PackageId, PackageIdentity, ProviderId, sha256_hex,
};
pub use vaelget_core::{
    InstallBundleCommit, InstallJournal, InstalledArtifact, InstalledDependency, InstalledPackage,
    InstalledVersion, StoredManifest, StoredUninstallScript, now_epoch_string,
};

const CORE_TABLE_DDL: &[(&str, &str)] = &[
    (
        "schema_migrations",
        "CREATE TABLE schema_migrations(version INTEGER NOT NULL PRIMARY KEY CHECK(version>=1))",
    ),
    (
        "sources",
        "CREATE TABLE sources(driver TEXT NOT NULL,scope TEXT NOT NULL,name TEXT NOT NULL,location TEXT NOT NULL,PRIMARY KEY(driver,scope,name))",
    ),
    (
        "pins",
        "CREATE TABLE pins(driver TEXT NOT NULL,name TEXT NOT NULL,version TEXT NOT NULL,PRIMARY KEY(driver,name))",
    ),
    (
        "bundle_plans",
        "CREATE TABLE bundle_plans(digest TEXT NOT NULL PRIMARY KEY,intents BLOB NOT NULL)",
    ),
    (
        "installed_packages",
        "CREATE TABLE installed_packages(id TEXT NOT NULL,scope TEXT NOT NULL,version TEXT NOT NULL,kind TEXT NOT NULL,source TEXT NOT NULL,manifest_sha256 TEXT NOT NULL,installed_at TEXT NOT NULL,PRIMARY KEY(id,scope))",
    ),
    (
        "installed_artifacts",
        "CREATE TABLE installed_artifacts(id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,package_id TEXT NOT NULL,scope TEXT NOT NULL,seq INTEGER NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,sha256 TEXT,metadata_json TEXT NOT NULL)",
    ),
];

const V3_VERSIONED_TABLE_DDL: &[(&str, &str)] = &[
    (
        "installed_versions",
        "CREATE TABLE installed_versions(id TEXT NOT NULL,version TEXT NOT NULL,scope TEXT NOT NULL,kind TEXT NOT NULL,source TEXT NOT NULL,manifest_sha256 TEXT NOT NULL,install_dir TEXT NOT NULL,bins_json TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 0,installed_at TEXT NOT NULL,PRIMARY KEY(id,version,scope))",
    ),
    (
        "versioned_artifacts",
        "CREATE TABLE versioned_artifacts(id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,package_id TEXT NOT NULL,version TEXT NOT NULL,scope TEXT NOT NULL,seq INTEGER NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,sha256 TEXT,metadata_json TEXT NOT NULL)",
    ),
];

const V4_TABLE_DDL: &[(&str, &str)] = &[
    (
        "package_manifests",
        "CREATE TABLE package_manifests(package_id TEXT NOT NULL,scope TEXT NOT NULL,manifest_toml TEXT NOT NULL,manifest_sha256 TEXT NOT NULL,PRIMARY KEY(package_id,scope))",
    ),
    (
        "package_dependencies",
        "CREATE TABLE package_dependencies(package_id TEXT NOT NULL,scope TEXT NOT NULL,dep_id TEXT NOT NULL,version_req TEXT,optional INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(package_id,scope,dep_id))",
    ),
    (
        "package_install_flags",
        "CREATE TABLE package_install_flags(package_id TEXT NOT NULL,scope TEXT NOT NULL,explicit INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(package_id,scope))",
    ),
    (
        "package_uninstall_scripts",
        "CREATE TABLE package_uninstall_scripts(package_id TEXT NOT NULL,scope TEXT NOT NULL,script_rel_path TEXT NOT NULL,script_sha256 TEXT NOT NULL,script_bytes BLOB NOT NULL,helper_files_json TEXT NOT NULL,manifest_toml TEXT NOT NULL,PRIMARY KEY(package_id,scope))",
    ),
];
const V4_INDEX_DDL: &str =
    "CREATE INDEX idx_package_dependencies_dep ON package_dependencies(dep_id,scope)";

const V5_TABLE_DDL: &[(&str, &str)] = &[
    (
        "dsc_runs",
        "CREATE TABLE dsc_runs(run_id TEXT NOT NULL PRIMARY KEY,profile_id TEXT NOT NULL,profile_sha256 TEXT NOT NULL,profile_path TEXT,status TEXT NOT NULL,reboot_policy TEXT NOT NULL,reboot_reason TEXT,started_at TEXT NOT NULL,updated_at TEXT NOT NULL,boot_id TEXT,resume_scope TEXT,target_triple TEXT NOT NULL,profile_section TEXT)",
    ),
    (
        "dsc_run_steps",
        "CREATE TABLE dsc_run_steps(run_id TEXT NOT NULL,seq INTEGER NOT NULL,step_id TEXT NOT NULL,scope TEXT NOT NULL,ensure TEXT NOT NULL,status TEXT NOT NULL,action TEXT NOT NULL,detail TEXT,reboot_triggered INTEGER NOT NULL DEFAULT 0,updated_at TEXT NOT NULL,target_version TEXT,PRIMARY KEY(run_id,step_id))",
    ),
];
const V5_INDEX_DDL: &str = "CREATE INDEX idx_dsc_run_steps_run ON dsc_run_steps(run_id,seq)";

const V6_TABLE_DDL: &[(&str, &str)] = &[(
    "package_pins",
    "CREATE TABLE package_pins(package_id TEXT NOT NULL,scope TEXT NOT NULL,pinned_at TEXT NOT NULL,PRIMARY KEY(package_id,scope))",
)];

/// Original v5 `dsc_runs` DDL before `profile_section` was added; existing
/// v5 databases with this exact DDL are migrated by adding the column.
const V5_DSC_RUNS_DDL_BEFORE_PROFILE_SECTION: &str = "CREATE TABLE dsc_runs(run_id TEXT NOT NULL PRIMARY KEY,profile_id TEXT NOT NULL,profile_sha256 TEXT NOT NULL,profile_path TEXT,status TEXT NOT NULL,reboot_policy TEXT NOT NULL,reboot_reason TEXT,started_at TEXT NOT NULL,updated_at TEXT NOT NULL,boot_id TEXT,resume_scope TEXT,target_triple TEXT NOT NULL)";

const V1_SCHEMA_MIGRATIONS_DDL: &str =
    "CREATE TABLE schema_migrations(version INTEGER NOT NULL PRIMARY KEY CHECK(version=1))";

const V2_ARTIFACTS_INDEX_DDL: &str =
    "CREATE INDEX idx_installed_artifacts_pkg ON installed_artifacts(package_id,scope)";

const V3_VERSIONED_ARTIFACTS_INDEX_DDL: &str =
    "CREATE INDEX idx_versioned_artifacts_pkg ON versioned_artifacts(package_id,version,scope)";

/// SQLite-backed store for sources, exact pins, bundle plans, and installed
/// package journals.
pub struct StateStore {
    connection: rusqlite::Connection,
}

/// A normalized source key and its metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Source {
    /// Driver / provider ID.
    pub driver: String,
    /// Install scope (`"project"`, `"user"`, or `"global"`).
    pub scope: String,
    /// Unique source name.
    pub name: String,
    /// Source URL or location.
    pub location: String,
}

/// A desired package intent captured in a persisted bundle plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundlePlan {
    /// SHA-256 hex digest of the canonical encoded plan bytes.
    pub digest: String,
    /// Normalized package identities.
    pub intents: Vec<PackageIdentity>,
}

/// A stored exact version pin.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Pin {
    /// Driver / provider ID.
    pub driver: String,
    /// Provider-native package name.
    pub name: String,
    /// Pinned exact version.
    pub version: String,
}

macro_rules! dsc_status {
    ($(#[$doc:meta])* $name:ident { $($(#[$variant_doc:meta])* $variant:ident => $value:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($(#[$variant_doc])* $variant),+
        }
        impl $name {
            /// Returns the canonical database representation.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }
        }
        impl std::str::FromStr for $name {
            type Err = std::io::Error;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $($value => Ok(Self::$variant),)+
                    _ => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("invalid {}: {value}", stringify!($name)))),
                }
            }
        }
    };
}

dsc_status! {
    /// Status of a persisted machine configuration run.
    DscRunStatus {
        /// Execution is in progress.
        Running => "running",
        /// Execution is checkpointed pending a reboot.
        AwaitingReboot => "awaiting_reboot",
        /// All steps have finished.
        Completed => "completed",
        /// Execution failed.
        Failed => "failed",
    }
}
dsc_status! {
    /// Status of a persisted machine configuration step.
    DscStepStatus {
        /// The step has not started.
        Pending => "pending",
        /// The step may have started applying external changes.
        Running => "running",
        /// The step completed.
        Completed => "completed",
        /// The step was skipped.
        Skipped => "skipped",
        /// The step awaits a reboot.
        RebootPending => "reboot_pending",
        /// The step failed.
        Failed => "failed",
    }
}

/// Persisted checkpoint for a machine configuration run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscRunRecord {
    /// Unique run identifier.
    pub run_id: String,
    /// Machine profile identifier.
    pub profile_id: String,
    /// Digest of the profile used for this run.
    pub profile_sha256: String,
    /// Optional source path of the profile.
    pub profile_path: Option<String>,
    /// Current run status.
    pub status: DscRunStatus,
    /// Configured reboot policy.
    pub reboot_policy: String,
    /// Reason for the current reboot checkpoint, if any.
    pub reboot_reason: Option<String>,
    /// Run start timestamp.
    pub started_at: String,
    /// Last update timestamp.
    pub updated_at: String,
    /// Host boot identity at the last reboot boundary, if available.
    pub boot_id: Option<String>,
    /// Scope of the boot registration to clean up when the run completes.
    pub resume_scope: Option<String>,
    /// Target platform selected when the run was planned.
    pub target_triple: String,
    /// Section of the profile used for this run, recovered on manual resume.
    #[serde(default)]
    pub profile_section: Option<String>,
}

/// Persisted checkpoint for one step of a machine configuration run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscStepRecord {
    /// Owning run identifier.
    pub run_id: String,
    /// Execution order.
    pub seq: i64,
    /// Unique step identifier within the run.
    pub step_id: String,
    /// Installation scope.
    pub scope: String,
    /// Desired state.
    pub ensure: String,
    /// Current step status.
    pub status: DscStepStatus,
    /// Planned or executed action.
    pub action: String,
    /// Optional execution detail.
    pub detail: Option<String>,
    /// Whether this step triggered a reboot checkpoint.
    pub reboot_triggered: bool,
    /// Last update timestamp.
    pub updated_at: String,
    /// Resolved package version from the original plan.
    pub target_version: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanEncoding {
    format: u32,
    intents: Vec<PlanIntent>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanIntent {
    driver: String,
    name: String,
    version: Option<String>,
}

impl StateStore {
    /// Opens the database at `path` and atomically applies/validates schema v6.
    pub fn open(path: impl AsRef<Path>) -> Outcome<Self> {
        let mut connection = rusqlite::Connection::open(path)
            .map_err(|error| store_error(error, "could not open state database"))?;
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|error| {
                store_error(error, "could not configure database contention timeout")
            })?;
        migrate(&mut connection)?;
        Ok(Self { connection })
    }

    /// Opens an existing SQLite state database in read-only mode without creating files or
    /// running write migrations. Intended for embedders (such as Vaelhearth `cd` hooks) that
    /// inspect installed project versions without modifying state.
    pub fn open_read_only(path: impl AsRef<Path>) -> Outcome<Self> {
        let connection = rusqlite::Connection::open_with_flags(
            path.as_ref(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| store_error(error, "could not open state database read-only"))?;
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|error| {
                store_error(error, "could not configure database contention timeout")
            })?;
        if inspect_schema(&connection)?.is_none() {
            return Err(schema_invalid("uninitialized state database"));
        }
        Ok(Self { connection })
    }

    /// Atomically creates a run and all its initial steps.
    pub fn create_dsc_run(&mut self, run: &DscRunRecord, steps: &[DscStepRecord]) -> Outcome<()> {
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin DSC run"))?;
        tx.execute(
            "INSERT INTO dsc_runs(run_id,profile_id,profile_sha256,profile_path,status,reboot_policy,reboot_reason,started_at,updated_at,boot_id,resume_scope,target_triple,profile_section) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            rusqlite::params![
                run.run_id,
                run.profile_id,
                run.profile_sha256,
                run.profile_path,
                run.status.as_str(),
                run.reboot_policy,
                run.reboot_reason,
                run.started_at,
                run.updated_at,
                run.boot_id,
                run.resume_scope,
                run.target_triple,
                run.profile_section
            ],
        )
        .map_err(|e| store_error(e, "could not create DSC run"))?;
        for step in steps {
            if step.run_id != run.run_id {
                return Err(CoreError::InvalidIdentity("DSC step owner mismatch"));
            }
            tx.execute(
                "INSERT INTO dsc_run_steps VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                rusqlite::params![
                    step.run_id,
                    step.seq,
                    step.step_id,
                    step.scope,
                    step.ensure,
                    step.status.as_str(),
                    step.action,
                    step.detail,
                    step.reboot_triggered,
                    step.updated_at,
                    step.target_version
                ],
            )
            .map_err(|e| store_error(e, "could not create DSC step"))?;
        }
        tx.commit()
            .map_err(|e| store_error(e, "could not commit DSC run"))
    }

    /// Updates an existing step; mismatched owners and missing steps are errors.
    pub fn update_dsc_step(&mut self, run_id: &str, step: &DscStepRecord) -> Outcome<()> {
        Self::write_dsc_step(&self.connection, run_id, step)
    }

    fn write_dsc_step(
        connection: &rusqlite::Connection,
        run_id: &str,
        step: &DscStepRecord,
    ) -> Outcome<()> {
        if step.run_id != run_id {
            return Err(CoreError::InvalidIdentity("DSC step owner mismatch"));
        }
        let changed = connection.execute("UPDATE dsc_run_steps SET status=?3,detail=?4,reboot_triggered=?5,updated_at=?6 WHERE run_id=?1 AND step_id=?2", rusqlite::params![run_id, step.step_id, step.status.as_str(), step.detail, step.reboot_triggered, step.updated_at])
            .map_err(|e| store_error(e, "could not update DSC step"))?;
        if changed == 0 {
            return Err(CoreError::InvalidIdentity("DSC step not found"));
        }
        Ok(())
    }

    /// Commits a step and its run transition together, including boot registration metadata.
    pub fn record_dsc_step_and_run_status(
        &mut self,
        run_id: &str,
        step: &DscStepRecord,
        status: DscRunStatus,
        reboot_reason: Option<&str>,
        boot_id: Option<&str>,
        resume_scope: Option<&str>,
    ) -> Outcome<()> {
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin DSC checkpoint"))?;
        Self::write_dsc_step(&tx, run_id, step)?;
        let changed = tx.execute(
            "UPDATE dsc_runs SET status=?2,reboot_reason=?3,boot_id=?4,resume_scope=?5,updated_at=?6 WHERE run_id=?1",
            rusqlite::params![run_id, status.as_str(), reboot_reason, boot_id, resume_scope, step.updated_at],
        ).map_err(|e| store_error(e, "could not update DSC checkpoint"))?;
        if changed == 0 {
            return Err(CoreError::InvalidIdentity("DSC run not found"));
        }
        tx.commit()
            .map_err(|e| store_error(e, "could not commit DSC checkpoint"))
    }

    /// Updates the status and reboot reason; completion also discards reboot metadata.
    pub fn update_dsc_run_status(
        &mut self,
        run_id: &str,
        status: DscRunStatus,
        reboot_reason: Option<&str>,
        updated_at: &str,
    ) -> Outcome<()> {
        let changed = self
            .connection
            .execute(
                "UPDATE dsc_runs SET status=?2,reboot_reason=?3,updated_at=?4,boot_id=CASE WHEN ?2='completed' THEN NULL ELSE boot_id END,resume_scope=CASE WHEN ?2='completed' THEN NULL ELSE resume_scope END WHERE run_id=?1",
                rusqlite::params![run_id, status.as_str(), reboot_reason, updated_at],
            )
            .map_err(|e| store_error(e, "could not update DSC run"))?;
        if changed == 0 {
            return Err(CoreError::InvalidIdentity("DSC run not found"));
        }
        Ok(())
    }

    /// Loads a run and its ordered steps from the same database snapshot.
    pub fn get_dsc_run(&self, run_id: &str) -> Outcome<Option<(DscRunRecord, Vec<DscStepRecord>)>> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|e| store_error(e, "could not begin DSC checkpoint read"))?;
        let run = tx
            .query_row(
                "SELECT * FROM dsc_runs WHERE run_id=?1",
                [run_id],
                read_dsc_run,
            )
            .optional()
            .map_err(|e| store_error(e, "could not read DSC run"))?;
        let Some(run) = run else {
            return Ok(None);
        };
        let mut stmt = tx
            .prepare("SELECT * FROM dsc_run_steps WHERE run_id=?1 ORDER BY seq,step_id")
            .map_err(|e| store_error(e, "could not prepare DSC steps"))?;
        let steps = stmt
            .query_map([run_id], read_dsc_step)
            .map_err(|e| store_error(e, "could not query DSC steps"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| store_error(e, "could not read DSC steps"))?;
        drop(stmt);
        tx.commit()
            .map_err(|e| store_error(e, "could not finish DSC checkpoint read"))?;
        Ok(Some((run, steps)))
    }

    /// Returns the most recently updated run, breaking timestamp ties by insertion order.
    pub fn latest_dsc_run(
        &self,
        profile_id: Option<&str>,
    ) -> Outcome<Option<(DscRunRecord, Vec<DscStepRecord>)>> {
        let id: Option<String> = self.connection.query_row("SELECT run_id FROM dsc_runs WHERE (?1 IS NULL OR profile_id=?1) ORDER BY updated_at DESC,rowid DESC LIMIT 1", [profile_id], |row| row.get(0))
            .optional().map_err(|e| store_error(e, "could not query latest DSC run"))?;
        match id {
            Some(id) => self.get_dsc_run(&id),
            None => Ok(None),
        }
    }

    /// Lists runs by most recent update, breaking ties by insertion order.
    pub fn list_dsc_runs(&self) -> Outcome<Vec<DscRunRecord>> {
        let mut stmt = self
            .connection
            .prepare("SELECT * FROM dsc_runs ORDER BY updated_at DESC,rowid DESC")
            .map_err(|e| store_error(e, "could not prepare DSC runs"))?;
        stmt.query_map([], read_dsc_run)
            .map_err(|e| store_error(e, "could not query DSC runs"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| store_error(e, "could not read DSC runs"))
    }

    /// Adds or updates validated sources inside one transaction.
    pub fn import_sources(&mut self, sources: &[Source]) -> Outcome<()> {
        for source in sources {
            validate_source(source)?;
        }
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| store_error(error, "could not begin source import"))?;
        for source in sources {
            transaction
                .execute(
                    "INSERT INTO sources VALUES(?1,?2,?3,?4) ON CONFLICT(driver,scope,name) DO UPDATE SET location=excluded.location",
                    [&source.driver, &source.scope, &source.name, &source.location],
                )
                .map_err(|error| store_error(error, "could not import sources"))?;
        }
        transaction
            .commit()
            .map_err(|error| store_error(error, "could not commit source import"))
    }

    /// Lists all validated sources in stable key order.
    pub fn sources(&self) -> Outcome<Vec<Source>> {
        let mut statement = self
            .connection
            .prepare("SELECT driver,scope,name,location FROM sources ORDER BY driver,scope,name")
            .map_err(|error| store_error(error, "could not read sources"))?;
        let rows = statement
            .query_map([], |row| Ok(read_source(row)))
            .map_err(|error| store_error(error, "could not read sources"))?;
        rows.map(|row| {
            let source = row
                .map_err(|error| store_error(error, "could not read sources"))?
                .map_err(record_error)?;
            validate_source(&source).map_err(record_error)?;
            Ok(source)
        })
        .collect()
    }

    /// Removes a source by its composite key; repeating removal is safe.
    pub fn remove_source(&self, driver: &str, scope: &str, name: &str) -> Outcome<()> {
        self.connection
            .execute(
                "DELETE FROM sources WHERE driver=?1 AND scope=?2 AND name=?3",
                [driver, scope, name],
            )
            .map_err(|error| store_error(error, "could not remove source"))?;
        Ok(())
    }

    /// Atomically records an exact package version pin; identical repeats are idempotent.
    pub fn pin(&self, identity: &PackageIdentity, observed_version: &str) -> Outcome<()> {
        if observed_version.trim().is_empty() {
            return Err(CoreError::InvalidIdentity("pin version is empty"));
        }
        if identity
            .exact_version()
            .is_some_and(|v| v != observed_version)
        {
            return Err(CoreError::provider_failure(
                "PIN_CONFLICT",
                "requested version differs from observed version",
            ));
        }
        let transaction = self
            .connection
            .unchecked_transaction()
            .map_err(|error| store_error(error, "could not begin pin transaction"))?;
        transaction
            .execute(
                "INSERT INTO pins VALUES(?1,?2,?3) ON CONFLICT(driver,name) DO NOTHING",
                [
                    identity.provider().as_str(),
                    identity.name(),
                    observed_version,
                ],
            )
            .map_err(|error| store_error(error, "could not save pin"))?;
        let existing = transaction
            .query_row(
                "SELECT driver,name,version FROM pins WHERE driver=?1 AND name=?2",
                [identity.provider().as_str(), identity.name()],
                |row| Ok(read_pin(row)),
            )
            .map_err(|error| store_error(error, "could not read pin"))?
            .map_err(record_error)?;
        validate_pin(&existing).map_err(record_error)?;
        if existing.version != observed_version {
            return Err(CoreError::provider_failure(
                "PIN_CONFLICT",
                "a different version is already pinned",
            ));
        }
        transaction
            .commit()
            .map_err(|error| store_error(error, "could not commit pin"))?;
        Ok(())
    }

    /// Removes a package pin; repeating removal is safe.
    pub fn unpin(&self, driver: &str, name: &str) -> Outcome<()> {
        self.connection
            .execute(
                "DELETE FROM pins WHERE driver=?1 AND name=?2",
                [driver, name],
            )
            .map_err(|error| store_error(error, "could not remove pin"))?;
        Ok(())
    }

    /// Lists all validated pins in stable driver/name order.
    pub fn pins(&self) -> Outcome<Vec<Pin>> {
        let mut statement = self
            .connection
            .prepare("SELECT driver,name,version FROM pins ORDER BY driver,name")
            .map_err(|error| store_error(error, "could not read pins"))?;
        let rows = statement
            .query_map([], |row| Ok(read_pin(row)))
            .map_err(|error| store_error(error, "could not read pins"))?;
        rows.map(|row| {
            let pin = row
                .map_err(|error| store_error(error, "could not read pins"))?
                .map_err(record_error)?;
            validate_pin(&pin).map_err(record_error)?;
            Ok(pin)
        })
        .collect()
    }

    /// Looks up one pin by driver and package name.
    pub fn pin_for(&self, driver: &str, name: &str) -> Outcome<Option<Pin>> {
        self.connection
            .query_row(
                "SELECT driver,name,version FROM pins WHERE driver=?1 AND name=?2",
                [driver, name],
                |row| Ok(read_pin(row)),
            )
            .optional()
            .map_err(|error| store_error(error, "could not read pin"))?
            .map(|row| {
                let pin = row.map_err(record_error)?;
                validate_pin(&pin).map_err(record_error)?;
                Ok(pin)
            })
            .transpose()
    }

    /// Persists a deterministic SHA-256-indexed desired-state bundle plan.
    pub fn save_bundle_plan(&self, intents: &[PackageIdentity]) -> Outcome<BundlePlan> {
        let mut normalized = intents.to_vec();
        normalized.sort_by(|a, b| {
            (a.provider().as_str(), a.name(), a.exact_version()).cmp(&(
                b.provider().as_str(),
                b.name(),
                b.exact_version(),
            ))
        });
        for pair in normalized.windows(2) {
            if pair[0].provider() == pair[1].provider()
                && pair[0].name() == pair[1].name()
                && pair[0].exact_version() != pair[1].exact_version()
            {
                return Err(CoreError::provider_failure(
                    "PLAN_CONFLICT",
                    "conflicting versions in bundle plan",
                ));
            }
        }
        normalized.dedup();
        let encoded = serde_json::to_vec(&PlanEncoding {
            format: 1,
            intents: normalized
                .iter()
                .map(|item| PlanIntent {
                    driver: item.provider().as_str().to_owned(),
                    name: item.name().to_owned(),
                    version: item.exact_version().map(str::to_owned),
                })
                .collect(),
        })
        .map_err(|e| CoreError::provider_failure_with_source("PLAN_ENCODE", "encode plan", e))?;

        let digest = sha256_hex(&encoded);
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|e| store_error(e, "could not begin plan transaction"))?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT intents FROM bundle_plans WHERE digest=?1",
                [&digest],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| store_error(e, "could not query bundle plan"))?;
        if let Some(prev) = existing {
            if prev != encoded {
                return Err(CoreError::provider_failure(
                    "PLAN_CORRUPT",
                    "bundle plan digest collision",
                ));
            }
        } else {
            tx.execute(
                "INSERT INTO bundle_plans VALUES(?1,?2)",
                rusqlite::params![digest, encoded],
            )
            .map_err(|e| store_error(e, "could not persist bundle plan"))?;
        }
        tx.commit()
            .map_err(|e| store_error(e, "could not commit bundle plan"))?;

        Ok(BundlePlan {
            digest,
            intents: normalized,
        })
    }

    /// Loads and digest-verifies a stored bundle plan.
    pub fn load_bundle_plan(&self, digest: &str) -> Outcome<Option<BundlePlan>> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT intents FROM bundle_plans WHERE digest=?1",
                [digest],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| store_error(e, "could not read bundle plan"))?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        if sha256_hex(&bytes) != digest {
            return Err(CoreError::provider_failure(
                "PLAN_CORRUPT",
                "stored bundle plan digest mismatch",
            ));
        }
        let decoded: PlanEncoding = serde_json::from_slice(&bytes).map_err(|e| {
            CoreError::provider_failure_with_source("PLAN_CORRUPT", "decode plan", e)
        })?;
        if decoded.format != 1 {
            return Err(CoreError::provider_failure(
                "PLAN_CORRUPT",
                "unsupported bundle plan encoding format",
            ));
        }
        let mut intents = Vec::with_capacity(decoded.intents.len());
        for intent in decoded.intents {
            intents.push(PackageIdentity::new(
                ProviderId::new(intent.driver)?,
                intent.name,
                intent.version,
            )?);
        }
        Ok(Some(BundlePlan {
            digest: digest.to_owned(),
            intents,
        }))
    }

    /// Atomically records an installed Vaelget package and its ordered artifact journal.
    pub fn record_install(
        &mut self,
        package: &InstalledPackage,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()> {
        PackageId::new(&package.id)?;
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not start install record transaction"))?;

        tx.execute(
            "DELETE FROM installed_artifacts WHERE package_id=?1 AND scope=?2",
            [package.id.as_str(), package.scope.as_str()],
        )
        .map_err(|e| store_error(e, "could not clear prior artifact journal"))?;

        tx.execute(
            "INSERT INTO installed_packages(id,scope,version,kind,source,manifest_sha256,installed_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id,scope) DO UPDATE SET
               version=excluded.version,
               kind=excluded.kind,
               source=excluded.source,
               manifest_sha256=excluded.manifest_sha256,
               installed_at=excluded.installed_at",
            rusqlite::params![
                package.id,
                package.scope.as_str(),
                package.version,
                package.kind,
                package.source,
                package.manifest_sha256,
                package.installed_at
            ],
        )
        .map_err(|e| store_error(e, "could not record installed package"))?;

        for artifact in artifacts {
            tx.execute(
                "INSERT INTO installed_artifacts(package_id,scope,seq,kind,path,sha256,metadata_json)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![
                    package.id,
                    package.scope.as_str(),
                    artifact.seq,
                    artifact.kind,
                    artifact.path,
                    artifact.sha256,
                    artifact.metadata_json
                ],
            )
            .map_err(|e| store_error(e, "could not record installed artifact"))?;
        }

        tx.commit()
            .map_err(|e| store_error(e, "could not commit install record"))
    }

    /// Returns an installed package record by `(id, scope)` if present.
    pub fn get_installed(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledPackage>> {
        self.connection
            .query_row(
                "SELECT id,scope,version,kind,source,manifest_sha256,installed_at
                 FROM installed_packages WHERE id=?1 AND scope=?2",
                [id.as_str(), scope.as_str()],
                read_installed_package,
            )
            .optional()
            .map_err(|e| store_error(e, "could not query installed package"))
    }

    /// Lists all installed Vaelget packages ordered by `(id, scope)`.
    pub fn list_installed(&self, scope: Option<InstallScope>) -> Outcome<Vec<InstalledPackage>> {
        let mut out = Vec::new();
        match scope {
            Some(sc) => {
                let mut stmt = self
                    .connection
                    .prepare(
                        "SELECT id,scope,version,kind,source,manifest_sha256,installed_at
                         FROM installed_packages WHERE scope=?1 ORDER BY id,scope",
                    )
                    .map_err(|e| store_error(e, "could not list installed packages"))?;
                let rows = stmt
                    .query_map([sc.as_str()], read_installed_package)
                    .map_err(|e| store_error(e, "could not query installed packages"))?;
                for row in rows {
                    out.push(row.map_err(|e| store_error(e, "could not decode installed row"))?);
                }
            }
            None => {
                let mut stmt = self
                    .connection
                    .prepare(
                        "SELECT id,scope,version,kind,source,manifest_sha256,installed_at
                         FROM installed_packages ORDER BY id,scope",
                    )
                    .map_err(|e| store_error(e, "could not list installed packages"))?;
                let rows = stmt
                    .query_map([], read_installed_package)
                    .map_err(|e| store_error(e, "could not query installed packages"))?;
                for row in rows {
                    out.push(row.map_err(|e| store_error(e, "could not decode installed row"))?);
                }
            }
        }
        Ok(out)
    }

    /// Returns recorded artifacts for `(id, scope)` ordered by `seq ASC`.
    pub fn get_artifacts(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledArtifact>> {
        let mut stmt = self
            .connection
            .prepare(
                "SELECT seq,kind,path,sha256,metadata_json
                 FROM installed_artifacts
                 WHERE package_id=?1 AND scope=?2
                 ORDER BY seq ASC, id ASC",
            )
            .map_err(|e| store_error(e, "could not query artifacts"))?;
        let rows = stmt
            .query_map([id.as_str(), scope.as_str()], |row| {
                Ok(InstalledArtifact {
                    seq: row.get(0)?,
                    kind: row.get(1)?,
                    path: row.get(2)?,
                    sha256: row.get(3)?,
                    metadata_json: row.get(4)?,
                })
            })
            .map_err(|e| store_error(e, "could not read artifact rows"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| store_error(e, "could not decode artifact row"))?);
        }
        Ok(out)
    }

    /// Atomically deletes the package and artifact records for `(id, scope)`.
    pub fn remove_installed(&mut self, id: &PackageId, scope: InstallScope) -> Outcome<()> {
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin remove transaction"))?;
        for table in [
            "package_dependencies",
            "package_install_flags",
            "package_uninstall_scripts",
            "package_manifests",
            "package_pins",
        ] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE package_id=?1 AND scope=?2"),
                [id.as_str(), scope.as_str()],
            )
            .map_err(|e| store_error(e, "could not delete package metadata"))?;
        }
        tx.execute(
            "DELETE FROM installed_artifacts WHERE package_id=?1 AND scope=?2",
            [id.as_str(), scope.as_str()],
        )
        .map_err(|e| store_error(e, "could not delete artifact records"))?;
        tx.execute(
            "DELETE FROM installed_packages WHERE id=?1 AND scope=?2",
            [id.as_str(), scope.as_str()],
        )
        .map_err(|e| store_error(e, "could not delete package record"))?;
        tx.commit()
            .map_err(|e| store_error(e, "could not commit remove transaction"))
    }

    /// Marks a package as update-pinned or unpinned for `(id, scope)`.
    pub fn set_package_pinned(
        &mut self,
        id: &PackageId,
        scope: InstallScope,
        pinned: bool,
    ) -> Outcome<()> {
        if pinned {
            self.connection
                .execute(
                    "INSERT INTO package_pins(package_id,scope,pinned_at) VALUES(?1,?2,?3) ON CONFLICT(package_id,scope) DO UPDATE SET pinned_at=excluded.pinned_at",
                    rusqlite::params![id.as_str(), scope.as_str(), now_epoch_string()],
                )
                .map_err(|e| store_error(e, "could not save package pin"))?;
        } else {
            self.connection
                .execute(
                    "DELETE FROM package_pins WHERE package_id=?1 AND scope=?2",
                    [id.as_str(), scope.as_str()],
                )
                .map_err(|e| store_error(e, "could not remove package pin"))?;
        }
        Ok(())
    }

    /// Returns whether a package is update-pinned for `(id, scope)`.
    pub fn is_package_pinned(&self, id: &PackageId, scope: InstallScope) -> Outcome<bool> {
        if !table_exists(&self.connection, "package_pins")? {
            return Ok(false);
        }
        let pinned: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM package_pins WHERE package_id=?1 AND scope=?2",
                [id.as_str(), scope.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| store_error(e, "could not read package pin"))?;
        Ok(pinned.is_some())
    }

    /// Lists update-pinned packages, optionally filtered by scope.
    pub fn list_pinned_packages(
        &self,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<(PackageId, InstallScope)>> {
        if !table_exists(&self.connection, "package_pins")? {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut push_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<()> {
            let id: String = row.get(0)?;
            let scope_str: String = row.get(1)?;
            let scope = scope_str.parse::<InstallScope>().map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            out.push((id, scope));
            Ok(())
        };
        match scope {
            Some(sc) => {
                let mut stmt = self
                    .connection
                    .prepare(
                        "SELECT package_id,scope FROM package_pins WHERE scope=?1 ORDER BY package_id,scope",
                    )
                    .map_err(|e| store_error(e, "could not list package pins"))?;
                let rows = stmt
                    .query_map([sc.as_str()], &mut push_row)
                    .map_err(|e| store_error(e, "could not query package pins"))?;
                for row in rows {
                    row.map_err(|e| store_error(e, "could not decode package pin"))?;
                }
            }
            None => {
                let mut stmt = self
                    .connection
                    .prepare("SELECT package_id,scope FROM package_pins ORDER BY package_id,scope")
                    .map_err(|e| store_error(e, "could not list package pins"))?;
                let rows = stmt
                    .query_map([], &mut push_row)
                    .map_err(|e| store_error(e, "could not query package pins"))?;
                for row in rows {
                    row.map_err(|e| store_error(e, "could not decode package pin"))?;
                }
            }
        }
        out.into_iter()
            .map(|(id, sc)| Ok((PackageId::new(id)?, sc)))
            .collect()
    }

    /// Finds unneeded automatic packages, with dependents before dependencies.
    ///
    /// Cyclic orphan dependencies have no safe linear removal order and are rejected.
    pub fn find_orphaned_packages(&self, scope: InstallScope) -> Outcome<Vec<PackageId>> {
        let mut graph = BTreeMap::new();
        let mut reachable = BTreeSet::new();
        for package in self.list_installed(Some(scope))? {
            let id = PackageId::new(&package.id)?;
            if self.is_package_explicit(&id, scope)? || self.is_package_pinned(&id, scope)? {
                reachable.insert(id.clone());
            }
            let deps = self
                .get_dependencies(&id, scope)?
                .into_iter()
                .map(|d| PackageId::new(d.dep_id))
                .collect::<Outcome<BTreeSet<_>>>()?;
            graph.insert(id, deps);
        }
        let mut pending: Vec<_> = reachable.iter().cloned().collect();
        while let Some(id) = pending.pop() {
            if let Some(deps) = graph.get(&id) {
                for dep in deps {
                    if graph.contains_key(dep) && reachable.insert(dep.clone()) {
                        pending.push(dep.clone());
                    }
                }
            }
        }
        let mut orphans: BTreeSet<_> = graph
            .keys()
            .filter(|id| !reachable.contains(*id))
            .cloned()
            .collect();
        let mut result = Vec::new();
        while !orphans.is_empty() {
            let next = orphans
                .iter()
                .find(|id| !orphans.iter().any(|other| graph[other].contains(*id)))
                .cloned();
            let Some(id) = next else {
                return Err(CoreError::Installer(
                    "cyclic orphan dependencies have no safe removal order".to_owned(),
                ));
            };
            orphans.remove(&id);
            result.push(id);
        }
        Ok(result)
    }

    /// Atomically records or replaces a side-by-side `(id, version, scope)` installation.
    pub fn record_version(
        &mut self,
        version: &InstalledVersion,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()> {
        PackageId::new(&version.id)?;
        let bins_json = serde_json::to_string(&version.bins)
            .map_err(|e| store_error(e, "could not encode version bins list"))?;
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin version record transaction"))?;

        tx.execute(
            "DELETE FROM versioned_artifacts WHERE package_id=?1 AND version=?2 AND scope=?3",
            [
                version.id.as_str(),
                version.version.as_str(),
                version.scope.as_str(),
            ],
        )
        .map_err(|e| store_error(e, "could not clear prior version artifact journal"))?;

        tx.execute(
            "INSERT INTO installed_versions(id,version,scope,kind,source,manifest_sha256,install_dir,bins_json,active,installed_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(id,version,scope) DO UPDATE SET
               kind=excluded.kind,
               source=excluded.source,
               manifest_sha256=excluded.manifest_sha256,
               install_dir=excluded.install_dir,
               bins_json=excluded.bins_json,
               active=excluded.active,
               installed_at=excluded.installed_at",
            rusqlite::params![
                version.id,
                version.version,
                version.scope.as_str(),
                version.kind,
                version.source,
                version.manifest_sha256,
                version.install_dir,
                bins_json,
                i64::from(version.active),
                version.installed_at
            ],
        )
        .map_err(|e| store_error(e, "could not record installed version"))?;

        for artifact in artifacts {
            tx.execute(
                "INSERT INTO versioned_artifacts(package_id,version,scope,seq,kind,path,sha256,metadata_json)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                rusqlite::params![
                    version.id,
                    version.version,
                    version.scope.as_str(),
                    artifact.seq,
                    artifact.kind,
                    artifact.path,
                    artifact.sha256,
                    artifact.metadata_json
                ],
            )
            .map_err(|e| store_error(e, "could not record versioned artifact"))?;
        }

        tx.commit()
            .map_err(|e| store_error(e, "could not commit version record"))
    }

    /// Returns a specific side-by-side `(id, version, scope)` record if present.
    pub fn get_version(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledVersion>> {
        if !table_exists(&self.connection, "installed_versions")? {
            return Ok(None);
        }
        self.connection
            .query_row(
                "SELECT id,version,scope,kind,source,manifest_sha256,install_dir,bins_json,active,installed_at
                 FROM installed_versions WHERE id=?1 AND version=?2 AND scope=?3",
                [id.as_str(), version, scope.as_str()],
                read_installed_version,
            )
            .optional()
            .map_err(|e| store_error(e, "could not query installed version"))
    }

    /// Lists side-by-side versions filtered optionally by `id` and/or `scope`.
    pub fn list_versions(
        &self,
        id: Option<&PackageId>,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<InstalledVersion>> {
        if !table_exists(&self.connection, "installed_versions")? {
            return Ok(Vec::new());
        }
        let mut sql = String::from(
            "SELECT id,version,scope,kind,source,manifest_sha256,install_dir,bins_json,active,installed_at
             FROM installed_versions",
        );
        let mut clauses = Vec::new();
        let mut params: Vec<String> = Vec::new();
        if let Some(pkg) = id {
            clauses.push(format!("id=?{}", params.len() + 1));
            params.push(pkg.as_str().to_owned());
        }
        if let Some(sc) = scope {
            clauses.push(format!("scope=?{}", params.len() + 1));
            params.push(sc.as_str().to_owned());
        }
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY id ASC, scope ASC, version ASC");

        let mut stmt = self
            .connection
            .prepare(&sql)
            .map_err(|e| store_error(e, "could not prepare installed versions query"))?;
        let param_refs: Vec<&dyn rusqlite::ToSql> =
            params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
        let rows = stmt
            .query_map(param_refs.as_slice(), read_installed_version)
            .map_err(|e| store_error(e, "could not query installed versions"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| store_error(e, "could not decode version row"))?);
        }
        Ok(out)
    }

    /// Returns recorded artifacts for side-by-side `(id, version, scope)` ordered by `seq ASC`.
    pub fn get_version_artifacts(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledArtifact>> {
        if !table_exists(&self.connection, "versioned_artifacts")? {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .connection
            .prepare(
                "SELECT seq,kind,path,sha256,metadata_json
                 FROM versioned_artifacts
                 WHERE package_id=?1 AND version=?2 AND scope=?3
                 ORDER BY seq ASC, id ASC",
            )
            .map_err(|e| store_error(e, "could not query versioned artifacts"))?;
        let rows = stmt
            .query_map([id.as_str(), version, scope.as_str()], |row| {
                Ok(InstalledArtifact {
                    seq: row.get(0)?,
                    kind: row.get(1)?,
                    path: row.get(2)?,
                    sha256: row.get(3)?,
                    metadata_json: row.get(4)?,
                })
            })
            .map_err(|e| store_error(e, "could not read versioned artifact rows"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| store_error(e, "could not decode versioned artifact row"))?);
        }
        Ok(out)
    }

    /// Marks `(id, version, scope)` active and deactivates sibling versions for `(id, scope)`.
    pub fn set_active_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<()> {
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin active version update"))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM installed_versions WHERE id=?1 AND version=?2 AND scope=?3",
                [id.as_str(), version, scope.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| store_error(e, "could not check target version"))?;
        if exists.is_none() {
            return Err(CoreError::Installer(format!(
                "version {} {} ({}) is not installed",
                id, version, scope
            )));
        }
        tx.execute(
            "UPDATE installed_versions SET active = CASE WHEN version=?2 THEN 1 ELSE 0 END WHERE id=?1 AND scope=?3",
            [id.as_str(), version, scope.as_str()],
        )
        .map_err(|e| store_error(e, "could not update active version"))?;
        tx.commit()
            .map_err(|e| store_error(e, "could not commit active version update"))
    }

    /// Atomically removes side-by-side records for `(id, version, scope)`.
    pub fn remove_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<()> {
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin remove version transaction"))?;
        tx.execute(
            "DELETE FROM versioned_artifacts WHERE package_id=?1 AND version=?2 AND scope=?3",
            [id.as_str(), version, scope.as_str()],
        )
        .map_err(|e| store_error(e, "could not delete versioned artifacts"))?;
        tx.execute(
            "DELETE FROM installed_versions WHERE id=?1 AND version=?2 AND scope=?3",
            [id.as_str(), version, scope.as_str()],
        )
        .map_err(|e| store_error(e, "could not delete version record"))?;
        tx.commit()
            .map_err(|e| store_error(e, "could not commit remove version transaction"))
    }
}

impl InstallJournal for StateStore {
    fn get_installed_manifest(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<StoredManifest>> {
        self.connection.query_row(
            "SELECT manifest_toml,manifest_sha256 FROM package_manifests WHERE package_id=?1 AND scope=?2",
            [id.as_str(), scope.as_str()],
            |row| Ok(StoredManifest { package_id: id.to_string(), scope, manifest_toml: row.get(0)?, manifest_sha256: row.get(1)? }),
        ).optional().map_err(|e| store_error(e, "could not read installed manifest"))
    }

    fn record_install_bundle(&mut self, bundle: &InstallBundleCommit) -> Outcome<()> {
        let package = &bundle.package;
        let id = PackageId::new(&package.id)?;
        let scope = package.scope;
        if bundle
            .uninstall_script
            .as_ref()
            .is_some_and(|s| s.package_id != package.id || s.scope != scope)
        {
            return Err(CoreError::InvalidIdentity(
                "uninstall script owner mismatch",
            ));
        }
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin install bundle"))?;
        tx.execute("INSERT INTO installed_packages VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(id,scope) DO UPDATE SET version=excluded.version,kind=excluded.kind,source=excluded.source,manifest_sha256=excluded.manifest_sha256,installed_at=excluded.installed_at",
            rusqlite::params![package.id, scope.as_str(), package.version, package.kind, package.source, package.manifest_sha256, package.installed_at])
            .map_err(|e| store_error(e, "could not record bundle package"))?;
        for table in [
            "installed_artifacts",
            "package_manifests",
            "package_dependencies",
            "package_install_flags",
            "package_uninstall_scripts",
        ] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE package_id=?1 AND scope=?2"),
                [id.as_str(), scope.as_str()],
            )
            .map_err(|e| store_error(e, "could not clear bundle metadata"))?;
        }
        for artifact in &bundle.artifacts {
            tx.execute("INSERT INTO installed_artifacts(package_id,scope,seq,kind,path,sha256,metadata_json) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![package.id, scope.as_str(), artifact.seq, artifact.kind, artifact.path, artifact.sha256, artifact.metadata_json])
                .map_err(|e| store_error(e, "could not record bundle artifact"))?;
        }
        if let Some(manifest) = &bundle.manifest_toml {
            tx.execute(
                "INSERT INTO package_manifests VALUES(?1,?2,?3,?4)",
                rusqlite::params![
                    package.id,
                    scope.as_str(),
                    manifest,
                    sha256_hex(manifest.as_bytes())
                ],
            )
            .map_err(|e| store_error(e, "could not record bundle manifest"))?;
        }
        for dep in &bundle.dependencies {
            if dep.package_id != package.id || dep.scope != scope {
                return Err(CoreError::InvalidIdentity("dependency owner mismatch"));
            }
            PackageId::new(&dep.dep_id)?;
            tx.execute(
                "INSERT INTO package_dependencies VALUES(?1,?2,?3,?4,?5)",
                rusqlite::params![
                    package.id,
                    scope.as_str(),
                    dep.dep_id,
                    dep.version_req,
                    dep.optional
                ],
            )
            .map_err(|e| store_error(e, "could not record bundle dependency"))?;
        }
        tx.execute(
            "INSERT INTO package_install_flags VALUES(?1,?2,?3)",
            rusqlite::params![package.id, scope.as_str(), bundle.explicit],
        )
        .map_err(|e| store_error(e, "could not record bundle flag"))?;
        if let Some(script) = &bundle.uninstall_script {
            tx.execute(
                "INSERT INTO package_uninstall_scripts VALUES(?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![
                    package.id,
                    scope.as_str(),
                    script.script_rel_path,
                    script.script_sha256,
                    script.script_bytes,
                    script.helper_files_json,
                    script.manifest_toml
                ],
            )
            .map_err(|e| store_error(e, "could not record bundle uninstall script"))?;
        }
        tx.commit()
            .map_err(|e| store_error(e, "could not commit install bundle"))
    }
    fn list_installed_packages(
        &self,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<InstalledPackage>> {
        self.list_installed(scope)
    }
    fn record_dependencies(
        &mut self,
        id: &PackageId,
        scope: InstallScope,
        deps: &[InstalledDependency],
    ) -> Outcome<()> {
        let tx = self
            .connection
            .transaction()
            .map_err(|e| store_error(e, "could not begin dependency update"))?;
        tx.execute(
            "DELETE FROM package_dependencies WHERE package_id=?1 AND scope=?2",
            [id.as_str(), scope.as_str()],
        )
        .map_err(|e| store_error(e, "could not clear dependencies"))?;
        for dep in deps {
            if dep.package_id != id.as_str() || dep.scope != scope {
                return Err(CoreError::InvalidIdentity("dependency owner mismatch"));
            }
            PackageId::new(&dep.dep_id)?;
            tx.execute(
                "INSERT INTO package_dependencies VALUES(?1,?2,?3,?4,?5)",
                rusqlite::params![
                    id.as_str(),
                    scope.as_str(),
                    dep.dep_id,
                    dep.version_req,
                    dep.optional
                ],
            )
            .map_err(|e| store_error(e, "could not record dependency"))?;
        }
        tx.commit()
            .map_err(|e| store_error(e, "could not commit dependencies"))
    }
    fn get_dependencies(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledDependency>> {
        let mut stmt = self.connection.prepare("SELECT dep_id,version_req,optional FROM package_dependencies WHERE package_id=?1 AND scope=?2 ORDER BY dep_id").map_err(|e| store_error(e, "could not query dependencies"))?;
        let rows = stmt
            .query_map([id.as_str(), scope.as_str()], |row| {
                Ok(InstalledDependency {
                    package_id: id.as_str().to_owned(),
                    scope,
                    dep_id: row.get(0)?,
                    version_req: row.get(1)?,
                    optional: row.get(2)?,
                })
            })
            .map_err(|e| store_error(e, "could not query dependencies"))?;
        rows.map(|r| r.map_err(|e| store_error(e, "could not read dependency")))
            .collect()
    }
    fn get_dependents(&self, id: &PackageId, scope: InstallScope) -> Outcome<Vec<PackageId>> {
        let mut stmt = self.connection.prepare("SELECT package_id FROM package_dependencies WHERE dep_id=?1 AND scope=?2 ORDER BY package_id").map_err(|e| store_error(e, "could not query dependents"))?;
        let rows = stmt
            .query_map([id.as_str(), scope.as_str()], |row| row.get::<_, String>(0))
            .map_err(|e| store_error(e, "could not query dependents"))?;
        rows.map(|r| {
            PackageId::new(r.map_err(|e| store_error(e, "could not read dependent"))?)
                .map_err(record_error)
        })
        .collect()
    }
    fn set_package_explicit(
        &mut self,
        id: &PackageId,
        scope: InstallScope,
        explicit: bool,
    ) -> Outcome<()> {
        self.connection.execute("INSERT INTO package_install_flags VALUES(?1,?2,?3) ON CONFLICT(package_id,scope) DO UPDATE SET explicit=excluded.explicit", rusqlite::params![id.as_str(), scope.as_str(), explicit]).map_err(|e| store_error(e, "could not save install flag"))?;
        Ok(())
    }
    fn is_package_explicit(&self, id: &PackageId, scope: InstallScope) -> Outcome<bool> {
        Ok(self
            .connection
            .query_row(
                "SELECT explicit FROM package_install_flags WHERE package_id=?1 AND scope=?2",
                [id.as_str(), scope.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| store_error(e, "could not read install flag"))?
            .unwrap_or(true))
    }
    fn set_package_pinned(
        &mut self,
        id: &PackageId,
        scope: InstallScope,
        pinned: bool,
    ) -> Outcome<()> {
        StateStore::set_package_pinned(self, id, scope, pinned)
    }
    fn is_package_pinned(&self, id: &PackageId, scope: InstallScope) -> Outcome<bool> {
        StateStore::is_package_pinned(self, id, scope)
    }
    fn list_pinned_packages(
        &self,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<(PackageId, InstallScope)>> {
        StateStore::list_pinned_packages(self, scope)
    }
    fn record_uninstall_script(&mut self, record: &StoredUninstallScript) -> Outcome<()> {
        PackageId::new(&record.package_id)?;
        self.connection.execute("INSERT INTO package_uninstall_scripts VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(package_id,scope) DO UPDATE SET script_rel_path=excluded.script_rel_path,script_sha256=excluded.script_sha256,script_bytes=excluded.script_bytes,helper_files_json=excluded.helper_files_json,manifest_toml=excluded.manifest_toml", rusqlite::params![record.package_id, record.scope.as_str(), record.script_rel_path, record.script_sha256, record.script_bytes, record.helper_files_json, record.manifest_toml]).map_err(|e| store_error(e, "could not save uninstall script"))?;
        Ok(())
    }
    fn get_uninstall_script(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<StoredUninstallScript>> {
        self.connection.query_row("SELECT script_rel_path,script_sha256,script_bytes,helper_files_json,manifest_toml FROM package_uninstall_scripts WHERE package_id=?1 AND scope=?2", [id.as_str(), scope.as_str()], |row| Ok(StoredUninstallScript { package_id: id.as_str().to_owned(), scope, script_rel_path: row.get(0)?, script_sha256: row.get(1)?, script_bytes: row.get(2)?, helper_files_json: row.get(3)?, manifest_toml: row.get(4)? })).optional().map_err(|e| store_error(e, "could not read uninstall script"))
    }
    fn remove_uninstall_script(&mut self, id: &PackageId, scope: InstallScope) -> Outcome<()> {
        self.connection
            .execute(
                "DELETE FROM package_uninstall_scripts WHERE package_id=?1 AND scope=?2",
                [id.as_str(), scope.as_str()],
            )
            .map_err(|e| store_error(e, "could not delete uninstall script"))?;
        Ok(())
    }
    fn get_installed(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledPackage>> {
        StateStore::get_installed(self, id, scope)
    }

    fn get_artifacts(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledArtifact>> {
        StateStore::get_artifacts(self, id, scope)
    }

    fn record_install(
        &mut self,
        package: &InstalledPackage,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()> {
        StateStore::record_install(self, package, artifacts)
    }

    fn remove_installed(&mut self, id: &PackageId, scope: InstallScope) -> Outcome<()> {
        StateStore::remove_installed(self, id, scope)
    }

    fn record_version(
        &mut self,
        version: &InstalledVersion,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()> {
        StateStore::record_version(self, version, artifacts)
    }

    fn get_version(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledVersion>> {
        StateStore::get_version(self, id, version, scope)
    }

    fn list_versions(
        &self,
        id: Option<&PackageId>,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<InstalledVersion>> {
        StateStore::list_versions(self, id, scope)
    }

    fn get_version_artifacts(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledArtifact>> {
        StateStore::get_version_artifacts(self, id, version, scope)
    }

    fn set_active_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<()> {
        StateStore::set_active_version(self, id, version, scope)
    }

    fn remove_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<()> {
        StateStore::remove_version(self, id, version, scope)
    }
}

fn read_dsc_status<T: std::str::FromStr<Err = std::io::Error>>(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<T> {
    let value: String = row.get(index)?;
    value.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn read_dsc_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<DscRunRecord> {
    Ok(DscRunRecord {
        run_id: row.get(0)?,
        profile_id: row.get(1)?,
        profile_sha256: row.get(2)?,
        profile_path: row.get(3)?,
        status: read_dsc_status(row, 4)?,
        reboot_policy: row.get(5)?,
        reboot_reason: row.get(6)?,
        started_at: row.get(7)?,
        updated_at: row.get(8)?,
        boot_id: row.get(9)?,
        resume_scope: row.get(10)?,
        target_triple: row.get(11)?,
        profile_section: row.get(12)?,
    })
}

fn read_dsc_step(row: &rusqlite::Row<'_>) -> rusqlite::Result<DscStepRecord> {
    Ok(DscStepRecord {
        run_id: row.get(0)?,
        seq: row.get(1)?,
        step_id: row.get(2)?,
        scope: row.get(3)?,
        ensure: row.get(4)?,
        status: read_dsc_status(row, 5)?,
        action: row.get(6)?,
        detail: row.get(7)?,
        reboot_triggered: row.get(8)?,
        updated_at: row.get(9)?,
        target_version: row.get(10)?,
    })
}

fn read_installed_version(row: &rusqlite::Row<'_>) -> rusqlite::Result<InstalledVersion> {
    let scope_str: String = row.get(2)?;
    let scope = match scope_str.as_str() {
        "project" => InstallScope::Project,
        "user" => InstallScope::User,
        "global" => InstallScope::Global,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid install scope in database: {other}"),
                )),
            ));
        }
    };
    let bins_json: String = row.get(7)?;
    let bins: Vec<String> = serde_json::from_str(&bins_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let active_int: i64 = row.get(8)?;
    Ok(InstalledVersion {
        id: row.get(0)?,
        version: row.get(1)?,
        scope,
        kind: row.get(3)?,
        source: row.get(4)?,
        manifest_sha256: row.get(5)?,
        install_dir: row.get(6)?,
        bins,
        active: active_int != 0,
        installed_at: row.get(9)?,
    })
}

fn read_installed_package(row: &rusqlite::Row<'_>) -> rusqlite::Result<InstalledPackage> {
    let scope_str: String = row.get(1)?;
    let scope = match scope_str.as_str() {
        "project" => InstallScope::Project,
        "user" => InstallScope::User,
        "global" => InstallScope::Global,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid install scope in database: {other}"),
                )),
            ));
        }
    };
    Ok(InstalledPackage {
        id: row.get(0)?,
        scope,
        version: row.get(2)?,
        kind: row.get(3)?,
        source: row.get(4)?,
        manifest_sha256: row.get(5)?,
        installed_at: row.get(6)?,
    })
}

fn read_source(row: &rusqlite::Row<'_>) -> rusqlite::Result<Source> {
    Ok(Source {
        driver: row.get(0)?,
        scope: row.get(1)?,
        name: row.get(2)?,
        location: row.get(3)?,
    })
}

fn read_pin(row: &rusqlite::Row<'_>) -> rusqlite::Result<Pin> {
    Ok(Pin {
        driver: row.get(0)?,
        name: row.get(1)?,
        version: row.get(2)?,
    })
}

fn validate_source(source: &Source) -> Outcome<()> {
    ProviderId::new(&source.driver)?;
    if source.scope.parse::<InstallScope>().is_err()
        || source.name.trim().is_empty()
        || source.location.trim().is_empty()
        || source.location.chars().any(char::is_control)
    {
        return Err(CoreError::InvalidIdentity("invalid source entry"));
    }
    Ok(())
}

fn validate_pin(pin: &Pin) -> Outcome<()> {
    ProviderId::new(&pin.driver)?;
    if pin.name.trim().is_empty() || pin.version.trim().is_empty() {
        return Err(CoreError::InvalidIdentity("invalid pin entry"));
    }
    Ok(())
}

fn table_exists(connection: &rusqlite::Connection, table_name: &str) -> Outcome<bool> {
    let exists: i64 = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [table_name],
            |row| row.get(0),
        )
        .map_err(|e| store_error(e, "could not inspect state tables"))?;
    Ok(exists != 0)
}

fn inspect_schema(connection: &rusqlite::Connection) -> Outcome<Option<i64>> {
    let mut stmt = connection
        .prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
        .map_err(|e| store_error(e, "could not inspect database schema"))?;
    let existing: Vec<(String, String, Option<String>)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(|e| store_error(e, "could not read database schema"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| store_error(e, "could not decode database schema"))?;
    drop(stmt);

    if existing.is_empty() {
        return Ok(None);
    }

    let mut tables = BTreeMap::new();
    let mut indexes = BTreeMap::new();
    for (kind, name, sql) in existing {
        match kind.as_str() {
            "table" => {
                let Some(sql) = sql else {
                    return Err(schema_invalid("missing SQL definition for table"));
                };
                tables.insert(name, sql);
            }
            "index" => {
                if let Some(sql) = sql {
                    indexes.insert(name, sql);
                }
            }
            _ => return Err(schema_invalid("unexpected object type in state db")),
        }
    }

    if !tables.contains_key("schema_migrations") {
        return Err(schema_invalid("preexisting unversioned database"));
    }
    let version: Option<i64> = connection
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| store_error(e, "could not query schema_migrations"))?
        .flatten();
    match version {
        Some(1) => {
            validate_table_set(&tables, CORE_TABLE_DDL, true)?;
            if !indexes.is_empty() {
                return Err(schema_invalid("unexpected indexes in v1 state db"));
            }
            Ok(Some(1))
        }
        Some(2) => {
            validate_table_set(&tables, CORE_TABLE_DDL, false)?;
            if indexes.len() != 1
                || indexes
                    .get("idx_installed_artifacts_pkg")
                    .map(String::as_str)
                    != Some(V2_ARTIFACTS_INDEX_DDL)
            {
                return Err(schema_invalid("index mismatch in v2 state db"));
            }
            Ok(Some(2))
        }
        Some(v @ 3..=6) => {
            let mut all_tables =
                Vec::with_capacity(CORE_TABLE_DDL.len() + V3_VERSIONED_TABLE_DDL.len());
            all_tables.extend_from_slice(CORE_TABLE_DDL);
            all_tables.extend_from_slice(V3_VERSIONED_TABLE_DDL);
            if v >= 4 {
                all_tables.extend_from_slice(V4_TABLE_DDL);
            }
            if v >= 5 {
                all_tables.extend_from_slice(V5_TABLE_DDL);
            }
            if v == 6 {
                all_tables.extend_from_slice(V6_TABLE_DDL);
            }
            validate_table_set(&tables, &all_tables, false)?;
            if indexes.len()
                != if v >= 5 {
                    4
                } else if v >= 4 {
                    3
                } else {
                    2
                }
                || indexes
                    .get("idx_installed_artifacts_pkg")
                    .map(String::as_str)
                    != Some(V2_ARTIFACTS_INDEX_DDL)
                || indexes
                    .get("idx_versioned_artifacts_pkg")
                    .map(String::as_str)
                    != Some(V3_VERSIONED_ARTIFACTS_INDEX_DDL)
                || (v >= 4
                    && indexes
                        .get("idx_package_dependencies_dep")
                        .map(String::as_str)
                        != Some(V4_INDEX_DDL))
                || (v >= 5
                    && indexes.get("idx_dsc_run_steps_run").map(String::as_str)
                        != Some(V5_INDEX_DDL))
            {
                return Err(schema_invalid("index mismatch in v3 state db"));
            }
            Ok(Some(v))
        }
        Some(v) if v > 6 => Err(CoreError::StateStore {
            code: "STATE_SCHEMA_FUTURE",
            message: "state database uses a newer unsupported schema version",
            source: Box::new(std::io::Error::other("future schema version")),
        }),
        _ => Err(schema_invalid("invalid schema_migrations version")),
    }
}

fn migrate(connection: &mut rusqlite::Connection) -> Outcome<()> {
    let tx = connection
        .transaction()
        .map_err(|e| store_error(e, "could not begin state migration"))?;
    let Some(version) = inspect_schema(&tx)? else {
        for (_, ddl) in CORE_TABLE_DDL
            .iter()
            .chain(V3_VERSIONED_TABLE_DDL.iter())
            .chain(V4_TABLE_DDL.iter())
            .chain(V5_TABLE_DDL.iter())
            .chain(V6_TABLE_DDL.iter())
        {
            tx.execute(ddl, [])
                .map_err(|e| store_error(e, "could not create state table"))?;
        }
        tx.execute(V2_ARTIFACTS_INDEX_DDL, [])
            .map_err(|e| store_error(e, "could not create state index"))?;
        tx.execute(V3_VERSIONED_ARTIFACTS_INDEX_DDL, [])
            .map_err(|e| store_error(e, "could not create versioned state index"))?;
        tx.execute(V4_INDEX_DDL, [])
            .map_err(|e| store_error(e, "could not create dependency index"))?;
        tx.execute(V5_INDEX_DDL, [])
            .map_err(|e| store_error(e, "could not create DSC index"))?;
        tx.execute("INSERT INTO schema_migrations(version) VALUES(6)", [])
            .map_err(|e| store_error(e, "could not record schema migration"))?;
        return tx
            .commit()
            .map_err(|e| store_error(e, "could not commit state migration"));
    };

    match version {
        1 => {
            // Upgrade schema_migrations table constraint from CHECK(version=1) to CHECK(version>=1)
            // using the exact canonical DDL string so sqlite_master matches fresh v3 databases.
            tx.execute("DROP TABLE schema_migrations", [])
                .map_err(|e| store_error(e, "could not drop v1 migration table"))?;
            tx.execute(CORE_TABLE_DDL[0].1, [])
                .map_err(|e| store_error(e, "could not recreate migration table"))?;
            tx.execute(V2_ARTIFACTS_INDEX_DDL, [])
                .map_err(|e| store_error(e, "could not create v2 artifact index"))?;
            for (_, ddl) in V3_VERSIONED_TABLE_DDL {
                tx.execute(ddl, [])
                    .map_err(|e| store_error(e, "could not create v3 versioned table"))?;
            }
            tx.execute(V3_VERSIONED_ARTIFACTS_INDEX_DDL, [])
                .map_err(|e| store_error(e, "could not create v3 artifact index"))?;
            tx.execute("INSERT INTO schema_migrations(version) VALUES(1)", [])
                .map_err(|e| store_error(e, "could not preserve v1 migration record"))?;
            tx.execute("INSERT INTO schema_migrations(version) VALUES(2)", [])
                .map_err(|e| store_error(e, "could not record v2 migration"))?;
            tx.execute("INSERT INTO schema_migrations(version) VALUES(3)", [])
                .map_err(|e| store_error(e, "could not record v3 migration"))?;
        }
        2 => {
            for (_, ddl) in V3_VERSIONED_TABLE_DDL {
                tx.execute(ddl, [])
                    .map_err(|e| store_error(e, "could not create v3 versioned table"))?;
            }
            tx.execute(V3_VERSIONED_ARTIFACTS_INDEX_DDL, [])
                .map_err(|e| store_error(e, "could not create v3 artifact index"))?;
            tx.execute("INSERT INTO schema_migrations(version) VALUES(3)", [])
                .map_err(|e| store_error(e, "could not record v3 migration"))?;
        }
        3..=6 => {}
        _ => return Err(schema_invalid("invalid schema_migrations version")),
    }

    if version < 4 {
        for (_, ddl) in V4_TABLE_DDL {
            tx.execute(ddl, [])
                .map_err(|e| store_error(e, "could not create v4 table"))?;
        }
        tx.execute(V4_INDEX_DDL, [])
            .map_err(|e| store_error(e, "could not create dependency index"))?;
        tx.execute("INSERT INTO schema_migrations(version) VALUES(4)", [])
            .map_err(|e| store_error(e, "could not record v4 migration"))?;
    }
    if version < 5 {
        for (_, ddl) in V5_TABLE_DDL {
            tx.execute(ddl, [])
                .map_err(|e| store_error(e, "could not create v5 table"))?;
        }
        tx.execute(V5_INDEX_DDL, [])
            .map_err(|e| store_error(e, "could not create DSC index"))?;
        tx.execute("INSERT INTO schema_migrations(version) VALUES(5)", [])
            .map_err(|e| store_error(e, "could not record v5 migration"))?;
    }
    if version <= 5 {
        // Idempotently add profile_section to pre-existing v5 databases.
        let mut stmt = tx
            .prepare("PRAGMA table_info(dsc_runs)")
            .map_err(|e| store_error(e, "could not inspect dsc_runs columns"))?;
        let columns: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| store_error(e, "could not read dsc_runs columns"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| store_error(e, "could not decode dsc_runs columns"))?;
        drop(stmt);
        if !columns.iter().any(|c| c == "profile_section") {
            tx.execute("ALTER TABLE dsc_runs ADD COLUMN profile_section TEXT", [])
                .map_err(|e| store_error(e, "could not add profile_section column"))?;
        }
    }
    if version < 6 {
        for (_, ddl) in V6_TABLE_DDL {
            tx.execute(ddl, [])
                .map_err(|e| store_error(e, "could not create v6 table"))?;
        }
        tx.execute("INSERT INTO schema_migrations(version) VALUES(6)", [])
            .map_err(|e| store_error(e, "could not record v6 migration"))?;
    }
    tx.commit()
        .map_err(|e| store_error(e, "could not commit schema validation"))
}

fn validate_table_set(
    tables: &BTreeMap<String, String>,
    expected_ddl: &[(&str, &str)],
    is_v1: bool,
) -> Outcome<()> {
    if tables.len() != expected_ddl.len() {
        return Err(schema_invalid("unexpected table count in state db"));
    }
    for (name, expected_sql) in expected_ddl {
        let actual = tables.get(*name).map(String::as_str);
        if *name == "schema_migrations" && is_v1 {
            if actual != Some(V1_SCHEMA_MIGRATIONS_DDL) {
                return Err(schema_invalid("v1 schema_migrations DDL mismatch"));
            }
        } else if *name == "dsc_runs"
            && (actual == Some(V5_DSC_RUNS_DDL_BEFORE_PROFILE_SECTION)
                || actual.is_some_and(|sql| {
                    sql.starts_with("CREATE TABLE dsc_runs(")
                        && sql.contains("profile_section TEXT")
                }))
        {
            // Pre-profile_section v5 database (or its ALTER TABLE result);
            // migrated/verified by column presence below.
            continue;
        } else if actual != Some(*expected_sql) {
            return Err(schema_invalid("table DDL mismatch in state db"));
        }
    }
    Ok(())
}

fn store_error(
    error: impl std::error::Error + Send + Sync + 'static,
    msg: &'static str,
) -> CoreError {
    CoreError::StateStore {
        code: "STATE_STORE_ERROR",
        message: msg,
        source: Box::new(error),
    }
}

fn record_error(error: impl std::error::Error + Send + Sync + 'static) -> CoreError {
    CoreError::StateStore {
        code: "STATE_RECORD_CORRUPT",
        message: "corrupt record in state database",
        source: Box::new(error),
    }
}

fn schema_invalid(msg: &'static str) -> CoreError {
    CoreError::StateStore {
        code: "STATE_SCHEMA_INVALID",
        message: msg,
        source: Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
    }
}
