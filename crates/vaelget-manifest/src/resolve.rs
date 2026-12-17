//! Deterministic target-triple resolution for metapackages, external sources,
//! and platform-scoped dependencies.

use std::collections::BTreeSet;

use vaelget_core::{CoreError, Outcome, ProviderId, TargetTriple};

use crate::schema::{DependencySpec, ExternalSource, MetaTarget, PackageKind, VaelManifest};

/// Target selection preference for `kind = "meta"` manifests when both non-OSPM
/// (`package`/`url`) and OSPM (`ospm`) targets exist for a platform.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum MetaTargetPreference {
    /// Default: prefer non-OSPM targets (`package`/`url`); fall back to `ospm` only
    /// when no non-OSPM target matches.
    #[default]
    NativeFirst,
    /// Allow only non-OSPM (`package`/`url`) targets; never select `ospm`.
    NativeOnly,
    /// Prefer `ospm` targets; fall back to non-OSPM if no `ospm` target matches.
    OspmFirst,
    /// Require an `ospm` target matching this canonical provider name (e.g. `winget`, `brew`, `apt`).
    Provider(String),
}

/// Normalizes a provider name or common shorthand alias to its canonical form.
fn normalize_meta_provider_name(provider: &str) -> &str {
    match provider {
        "choco" => "chocolatey",
        "freebsd-ports" => "ports",
        "dotnet-tool" => "dotnet",
        "uv-tool" => "uv",
        "ruby" => "gem",
        "spinel" => "rv",
        "swift" => "mint",
        "php" => "composer",
        "elixir" | "mix-escript" => "mix",
        "haskell" => "cabal",
        "lua" => "luarocks",
        other => other,
    }
}

/// Parses a `--provider` / `VAELGET_PROVIDER` preference string.
///
/// Accepts `auto`, `default`, `vpkg`, `native`, `ospm`, provider aliases such
/// as `choco` and `freebsd-ports`, or any canonical [`ProviderId`]. Empty input
/// selects [`MetaTargetPreference::NativeFirst`].
pub fn parse_provider_preference(raw: &str) -> Outcome<MetaTargetPreference> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | "auto" | "default" => Ok(MetaTargetPreference::NativeFirst),
        "vpkg" | "native" => Ok(MetaTargetPreference::NativeOnly),
        "ospm" => Ok(MetaTargetPreference::OspmFirst),
        other => {
            let canonical = normalize_meta_provider_name(other);
            ProviderId::new(canonical)?;
            Ok(MetaTargetPreference::Provider(canonical.to_owned()))
        }
    }
}

/// Outcome of [`select_best`], distinguishing a missing match from a tie.
enum SelectOutcome<'a, T> {
    /// The single best-matching item.
    Matched(&'a T),
    /// No item matched `host`.
    NoMatch,
    /// Multiple items tied at the highest specificity score, retaining the tied items.
    AmbiguousTied(Vec<&'a T>),
}

impl VaelManifest {
    /// Resolves the best-matching [`MetaTarget`] for `host` using specificity scoring.
    ///
    /// Defaults to [`MetaTargetPreference::NativeFirst`].
    pub fn resolve_meta_target(&self, host: &TargetTriple) -> Outcome<&MetaTarget> {
        self.resolve_meta_target_with_preference(host, &MetaTargetPreference::NativeFirst)
    }

    /// Resolves the best-matching [`MetaTarget`] for `host` using `preference`.
    ///
    /// Fails if `kind != Meta`; when no target matches, returns
    /// [`CoreError::Manifest`] listing the available targets; when multiple
    /// targets tie at the highest specificity score, returns
    /// [`CoreError::Manifest`] reporting the tie.
    pub fn resolve_meta_target_with_preference(
        &self,
        host: &TargetTriple,
        preference: &MetaTargetPreference,
    ) -> Outcome<&MetaTarget> {
        if self.package.kind != PackageKind::Meta {
            return Err(CoreError::Manifest(
                "resolve_meta_target requires package.kind = \"meta\"".to_owned(),
            ));
        }
        match preference {
            MetaTargetPreference::NativeFirst => {
                match self.select_meta(host, |target| target.ospm.is_none()) {
                    SelectOutcome::Matched(target) => Ok(target),
                    SelectOutcome::AmbiguousTied(_) => Err(ambiguous_meta_error(host)),
                    SelectOutcome::NoMatch => {
                        match self.select_meta(host, |target| target.ospm.is_some()) {
                            SelectOutcome::Matched(target) => Ok(target),
                            SelectOutcome::AmbiguousTied(_) => {
                                let providers = self.tied_ospm_providers(host);
                                Err(CoreError::Manifest(format!(
                                    "ambiguous metapackage OSPM target for target {host}: multiple ospm targets match with equal specificity (providers: {}); pass `--provider <name>` or set `VAELGET_PROVIDER`",
                                    providers.join(", ")
                                )))
                            }
                            SelectOutcome::NoMatch => Err(self.no_meta_target_error(host)),
                        }
                    }
                }
            }
            MetaTargetPreference::NativeOnly => {
                match self.select_meta(host, |target| target.ospm.is_none()) {
                    SelectOutcome::Matched(target) => Ok(target),
                    SelectOutcome::AmbiguousTied(_) => Err(ambiguous_meta_error(host)),
                    SelectOutcome::NoMatch => Err(CoreError::Manifest(format!(
                        "no non-OSPM metapackage target available for target {host} (available: {})",
                        available_targets(&self.targets, &meta_triple)
                    ))),
                }
            }
            MetaTargetPreference::OspmFirst => {
                match self.select_meta(host, |target| target.ospm.is_some()) {
                    SelectOutcome::Matched(target) => Ok(target),
                    SelectOutcome::AmbiguousTied(_) => {
                        let providers = self.tied_ospm_providers(host);
                        Err(CoreError::Manifest(format!(
                            "ambiguous metapackage OSPM target for target {host}: multiple ospm targets match with equal specificity (providers: {}); pass `--provider <name>` or set `VAELGET_PROVIDER`",
                            providers.join(", ")
                        )))
                    }
                    SelectOutcome::NoMatch => {
                        match self.select_meta(host, |target| target.ospm.is_none()) {
                            SelectOutcome::Matched(target) => Ok(target),
                            SelectOutcome::AmbiguousTied(_) => Err(ambiguous_meta_error(host)),
                            SelectOutcome::NoMatch => Err(self.no_meta_target_error(host)),
                        }
                    }
                }
            }
            MetaTargetPreference::Provider(wanted) => {
                let wanted_lower = wanted.to_ascii_lowercase();
                let wanted = normalize_meta_provider_name(&wanted_lower).to_owned();
                match self.select_meta(host, |target| {
                    target.ospm.as_ref().is_some_and(|ospm| {
                        normalize_meta_provider_name(ospm.provider.as_str()) == wanted
                    })
                }) {
                    SelectOutcome::Matched(target) => Ok(target),
                    SelectOutcome::AmbiguousTied(_) => Err(ambiguous_meta_error(host)),
                    SelectOutcome::NoMatch => {
                        let providers: BTreeSet<String> = self
                            .targets
                            .iter()
                            .filter_map(|target| target.ospm.as_ref())
                            .map(|ospm| {
                                normalize_meta_provider_name(ospm.provider.as_str()).to_owned()
                            })
                            .collect();
                        let provider_list = if providers.is_empty() {
                            "none".to_owned()
                        } else {
                            providers.into_iter().collect::<Vec<_>>().join(", ")
                        };
                        Err(CoreError::Manifest(format!(
                            "no metapackage OSPM target for provider `{wanted}` matching target {host} (available: {}; providers: {provider_list})",
                            available_targets(&self.targets, &meta_triple)
                        )))
                    }
                }
            }
        }
    }

    fn select_meta<F>(&self, host: &TargetTriple, predicate: F) -> SelectOutcome<'_, MetaTarget>
    where
        F: Fn(&MetaTarget) -> bool,
    {
        let mut best_score: Option<u8> = None;
        let mut best_item: Option<&MetaTarget> = None;
        let mut tied_items: Vec<&MetaTarget> = Vec::new();
        for item in self.targets.iter().filter(|target| predicate(target)) {
            let Some(triple) = meta_triple(item) else {
                continue;
            };
            let Some(score) = triple.specificity(host) else {
                continue;
            };
            match best_score {
                None => {
                    best_score = Some(score);
                    best_item = Some(item);
                    tied_items.clear();
                }
                Some(prev) if score > prev => {
                    best_score = Some(score);
                    best_item = Some(item);
                    tied_items.clear();
                }
                Some(prev) if score == prev => {
                    if let Some(first) = best_item
                        && tied_items.is_empty()
                    {
                        tied_items.push(first);
                    }
                    tied_items.push(item);
                }
                Some(_) => {}
            }
        }
        if tied_items.len() > 1 {
            SelectOutcome::AmbiguousTied(tied_items)
        } else if let Some(item) = best_item {
            SelectOutcome::Matched(item)
        } else {
            SelectOutcome::NoMatch
        }
    }

    fn tied_ospm_providers(&self, host: &TargetTriple) -> Vec<String> {
        let mut providers = BTreeSet::new();
        if let SelectOutcome::AmbiguousTied(tied) =
            self.select_meta(host, |target| target.ospm.is_some())
        {
            for target in tied {
                if let Some(ospm) = &target.ospm {
                    providers
                        .insert(normalize_meta_provider_name(ospm.provider.as_str()).to_owned());
                }
            }
        }
        providers.into_iter().collect()
    }

    fn no_meta_target_error(&self, host: &TargetTriple) -> CoreError {
        CoreError::Manifest(format!(
            "no metapackage target available for target {host} (available: {})",
            available_targets(&self.targets, &meta_triple)
        ))
    }

    /// Resolves the best-matching [`ExternalSource`] for `host`.
    ///
    /// Fails if `kind != External`; when no source matches, returns
    /// [`CoreError::Manifest`] listing the available targets; when multiple
    /// sources tie at the highest specificity score, returns
    /// [`CoreError::Manifest`] reporting a tie at the highest specificity
    /// score.
    pub fn resolve_external_source(&self, host: &TargetTriple) -> Outcome<&ExternalSource> {
        if self.package.kind != PackageKind::External {
            return Err(CoreError::Manifest(
                "resolve_external_source requires package.kind = \"external\"".to_owned(),
            ));
        }
        let to_triple = |s: &ExternalSource| TargetTriple::new(s.os, s.arch, s.abi.clone()).ok();
        match select_best(&self.sources, host, to_triple) {
            SelectOutcome::Matched(source) => Ok(source),
            SelectOutcome::AmbiguousTied(_) => Err(CoreError::Manifest(format!(
                "ambiguous external source for target {host} (multiple sources match with equal specificity)"
            ))),
            SelectOutcome::NoMatch => Err(CoreError::Manifest(format!(
                "no external source available for target {host} (available: {})",
                available_targets(&self.sources, &to_triple)
            ))),
        }
    }

    /// Returns dependencies applicable to `host`.
    pub fn active_dependencies(&self, host: &TargetTriple) -> Vec<&DependencySpec> {
        self.dependencies
            .iter()
            .filter(|dep| {
                let os_ok = dep
                    .os
                    .as_ref()
                    .is_none_or(|list| list.iter().any(|o| o.matches(host.os)));
                let arch_ok = dep
                    .arch
                    .as_ref()
                    .is_none_or(|list| list.iter().any(|a| a.matches(host.arch)));
                os_ok && arch_ok
            })
            .collect()
    }
}

fn meta_triple(target: &MetaTarget) -> Option<TargetTriple> {
    TargetTriple::new(target.os, target.arch, target.abi.clone()).ok()
}

fn ambiguous_meta_error(host: &TargetTriple) -> CoreError {
    CoreError::Manifest(format!(
        "ambiguous metapackage target for target {host} (multiple targets match with equal specificity)"
    ))
}

/// Renders the unique available target triples, sorted, for `NoMatch` errors.
fn available_targets<T, F>(items: &[T], to_triple: &F) -> String
where
    F: Fn(&T) -> Option<TargetTriple>,
{
    let unique: BTreeSet<TargetTriple> = items.iter().filter_map(to_triple).collect();
    if unique.is_empty() {
        "none".to_owned()
    } else {
        unique
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn select_best<'a, T, F>(items: &'a [T], host: &TargetTriple, to_triple: F) -> SelectOutcome<'a, T>
where
    F: Fn(&T) -> Option<TargetTriple>,
{
    let mut best_score: Option<u8> = None;
    let mut best_item: Option<&'a T> = None;
    let mut tied_items: Vec<&'a T> = Vec::new();

    for item in items {
        let Some(triple) = to_triple(item) else {
            continue;
        };
        let Some(score) = triple.specificity(host) else {
            continue;
        };
        match best_score {
            None => {
                best_score = Some(score);
                best_item = Some(item);
                tied_items.clear();
            }
            Some(prev) if score > prev => {
                best_score = Some(score);
                best_item = Some(item);
                tied_items.clear();
            }
            Some(prev) if score == prev => {
                if let Some(first) = best_item
                    && tied_items.is_empty()
                {
                    tied_items.push(first);
                }
                tied_items.push(item);
            }
            Some(_) => {}
        }
    }

    if tied_items.len() > 1 {
        SelectOutcome::AmbiguousTied(tied_items)
    } else if let Some(item) = best_item {
        SelectOutcome::Matched(item)
    } else {
        SelectOutcome::NoMatch
    }
}
