//! Deterministic target-triple resolution for metapackages, external sources,
//! and platform-scoped dependencies.

use vaelget_core::{CoreError, Outcome, TargetTriple};

use crate::schema::{DependencySpec, ExternalSource, MetaTarget, PackageKind, VaelManifest};

impl VaelManifest {
    /// Resolves the best-matching [`MetaTarget`] for `host` using specificity scoring.
    ///
    /// Fails if `kind != Meta`, no target matches `host`, or multiple targets tie
    /// at the highest specificity score.
    pub fn resolve_meta_target(&self, host: &TargetTriple) -> Outcome<&MetaTarget> {
        if self.package.kind != PackageKind::Meta {
            return Err(CoreError::Manifest(
                "resolve_meta_target requires package.kind = \"meta\"".to_owned(),
            ));
        }
        select_best(&self.targets, host, |t| {
            TargetTriple::new(t.os, t.arch, t.abi.clone()).ok()
        })
        .ok_or_else(|| {
            CoreError::Manifest(format!(
                "no unambiguous metapackage target found for {host}"
            ))
        })
    }

    /// Resolves the best-matching [`ExternalSource`] for `host`.
    pub fn resolve_external_source(&self, host: &TargetTriple) -> Outcome<&ExternalSource> {
        if self.package.kind != PackageKind::External {
            return Err(CoreError::Manifest(
                "resolve_external_source requires package.kind = \"external\"".to_owned(),
            ));
        }
        select_best(&self.sources, host, |s| {
            TargetTriple::new(s.os, s.arch, s.abi.clone()).ok()
        })
        .ok_or_else(|| {
            CoreError::Manifest(format!("no unambiguous external source found for {host}"))
        })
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

fn select_best<'a, T, F>(items: &'a [T], host: &TargetTriple, to_triple: F) -> Option<&'a T>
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

    if tied { None } else { best_item }
}
