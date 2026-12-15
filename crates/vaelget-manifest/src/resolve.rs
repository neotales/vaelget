//! Deterministic target-triple resolution for metapackages, external sources,
//! and platform-scoped dependencies.

use std::collections::BTreeSet;

use vaelget_core::{CoreError, Outcome, TargetTriple};

use crate::schema::{DependencySpec, ExternalSource, MetaTarget, PackageKind, VaelManifest};

/// Outcome of [`select_best`], distinguishing a missing match from a tie.
enum SelectOutcome<'a, T> {
    /// The single best-matching item.
    Matched(&'a T),
    /// No item matched `host`.
    NoMatch,
    /// Multiple items tied at the highest specificity score.
    Ambiguous,
}

impl VaelManifest {
    /// Resolves the best-matching [`MetaTarget`] for `host` using specificity scoring.
    ///
    /// Fails if `kind != Meta`; when no target matches, returns
    /// [`CoreError::Manifest`] listing the available targets; when multiple
    /// targets tie at the highest specificity score, returns
    /// [`CoreError::Manifest`] reporting a tie at the highest specificity
    /// score.
    pub fn resolve_meta_target(&self, host: &TargetTriple) -> Outcome<&MetaTarget> {
        if self.package.kind != PackageKind::Meta {
            return Err(CoreError::Manifest(
                "resolve_meta_target requires package.kind = \"meta\"".to_owned(),
            ));
        }
        let to_triple = |t: &MetaTarget| TargetTriple::new(t.os, t.arch, t.abi.clone()).ok();
        match select_best(&self.targets, host, to_triple) {
            SelectOutcome::Matched(target) => Ok(target),
            SelectOutcome::NoMatch => Err(CoreError::Manifest(format!(
                "no metapackage target available for target {host} (available: {})",
                available_targets(&self.targets, &to_triple)
            ))),
            SelectOutcome::Ambiguous => Err(CoreError::Manifest(format!(
                "ambiguous metapackage target for target {host} (multiple targets match with equal specificity)"
            ))),
        }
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
            SelectOutcome::NoMatch => Err(CoreError::Manifest(format!(
                "no external source available for target {host} (available: {})",
                available_targets(&self.sources, &to_triple)
            ))),
            SelectOutcome::Ambiguous => Err(CoreError::Manifest(format!(
                "ambiguous external source for target {host} (multiple sources match with equal specificity)"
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
    let mut tied = false;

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
                tied = false;
            }
            Some(prev) if score > prev => {
                best_score = Some(score);
                best_item = Some(item);
                tied = false;
            }
            Some(prev) if score == prev => {
                tied = true;
            }
            Some(_) => {}
        }
    }

    if tied {
        SelectOutcome::Ambiguous
    } else if let Some(item) = best_item {
        SelectOutcome::Matched(item)
    } else {
        SelectOutcome::NoMatch
    }
}
