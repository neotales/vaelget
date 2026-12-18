//! Hardened download, mandatory checksum verification, and bounded archive
//! extraction for `kind = "external"` manifests and remote `.vpkg` artifacts.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
#[cfg(feature = "network")]
use std::time::Duration;

use tempfile::NamedTempFile;
use vaelget_core::{Checksum, CoreError, Outcome, validate_filename, validate_relative_path};
use vaelget_manifest::{ArchiveFormat, ExternalSource};

use crate::archive::{EphemeralDirSink, ExtractionBudget, extract_archive_file_with_options};

/// Maximum compressed download size (512 MiB).
pub const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
#[cfg(feature = "network")]
const MAX_HTTPS_REDIRECTS: usize = 5;

/// Downloads (HTTPS with zero HTTP-downgrade redirects, or explicit `file://`),
/// verifies mandatory SHA-256 (and optional BLAKE3) checksum BEFORE any extraction,
/// and unpacks into `staging_dir`.
///
/// Returns the verified SHA-256 hex digest.
pub fn fetch_and_extract_external(
    source: &ExternalSource,
    staging_dir: &Path,
    allow_file_urls: bool,
) -> Outcome<String> {
    fetch_and_extract_external_with_hosts(source, staging_dir, allow_file_urls, &[])
}

/// Downloads and verifies an external upstream artifact, optionally enforcing a hostname
/// allowlist (`allowed_hosts`) on the initial URL and all HTTPS redirects.
pub fn fetch_and_extract_external_with_hosts(
    source: &ExternalSource,
    staging_dir: &Path,
    allow_file_urls: bool,
    allowed_hosts: &[String],
) -> Outcome<String> {
    let url = resolve_source_url(source)?;
    fs::create_dir_all(staging_dir)?;

    let tmp_download = NamedTempFile::new_in(staging_dir)?;
    download_to_path_with_hosts(&url, tmp_download.path(), allow_file_urls, allowed_hosts)?;

    let sha = Checksum::sha256(&source.sha256)?;
    sha.verify_file(tmp_download.path())?;
    if let Some(ref b3_hex) = source.blake3 {
        let b3 = Checksum::blake3(b3_hex)?;
        b3.verify_file(tmp_download.path())?;
    }

    match source.format {
        ArchiveFormat::Raw => {
            let name = derive_raw_filename(&url)?;
            let dest = staging_dir.join(validate_relative_path(&name)?);
            fs::copy(tmp_download.path(), &dest)?;
        }
        format => {
            let mut budget = ExtractionBudget::default();
            let mut sink = EphemeralDirSink {
                root: staging_dir.to_path_buf(),
                overwrite: true,
            };
            extract_archive_file_with_options(
                tmp_download.path(),
                format,
                source.strip_components,
                &source.members,
                source.allow_relative_symlinks,
                &mut budget,
                &mut sink,
            )?;
        }
    }

    if let Some(ref verify_bin) = source.verify_bin {
        let rel = validate_relative_path(verify_bin)?;
        let bin_path = staging_dir.join(rel);
        if !bin_path.is_file() {
            return Err(CoreError::Archive(format!(
                "verify_bin {:?} missing after archive extraction",
                verify_bin
            )));
        }
    }

    Ok(sha.hex().to_owned())
}

/// Downloads an `https://` or `file://` URL to `dest_path`, refusing HTTP downgrades on redirects.
pub fn download_to_path(url: &str, dest_path: &Path, allow_file_urls: bool) -> Outcome<()> {
    download_to_path_with_hosts(url, dest_path, allow_file_urls, &[])
}

/// Returns the `ring` crypto provider for `rustls`.
///
/// Intentionally uses the deprecated `rustls::crypto::ring::default_provider()`:
/// this keeps `vaelget-installer` (and `vaelget-registry`) free of
/// `aws-lc-sys`/CMake/NASM build dependencies for lightweight embedders,
/// accepting the lack of PQ TLS key exchange until a non-`aws-lc-sys` PQ
/// provider is available.
#[cfg(feature = "network")]
#[allow(deprecated)]
fn ring_crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

/// Downloads an `https://` or `file://` URL to `dest_path`, enforcing credential-free HTTPS URLs
/// and an optional hostname allowlist (`allowed_hosts`) across initial and redirected hops.
///
/// This is [`download_to_path_bounded`] with [`MAX_DOWNLOAD_BYTES`]; behavior and
/// error text are identical to the historical unbounded-by-caller helper.
pub fn download_to_path_with_hosts(
    url: &str,
    dest_path: &Path,
    allow_file_urls: bool,
    allowed_hosts: &[String],
) -> Outcome<()> {
    download_to_path_bounded(
        url,
        dest_path,
        allow_file_urls,
        allowed_hosts,
        MAX_DOWNLOAD_BYTES,
    )
}

/// Downloads an `https://` or `file://` URL to `dest_path`, refusing to transfer
/// more than `max_bytes` bytes, enforcing credential-free HTTPS URLs and an
/// optional hostname allowlist (`allowed_hosts`) across initial and redirected hops.
///
/// Callers such as `self_update` use tight caps (128 B for `latest.txt`, 1 MiB
/// for `SHA256SUMS.txt`, 100 MiB for a release archive) instead of the
/// [`MAX_DOWNLOAD_BYTES`] ceiling used by [`download_to_path_with_hosts`].
pub fn download_to_path_bounded(
    url: &str,
    dest_path: &Path,
    allow_file_urls: bool,
    allowed_hosts: &[String],
    max_bytes: u64,
) -> Outcome<()> {
    let mut out = File::create(dest_path)?;
    match download_bounded_to_writer(url, allow_file_urls, allowed_hosts, max_bytes, &mut out) {
        Ok(()) => Ok(()),
        Err(error) => {
            drop(out);
            let _ = fs::remove_file(dest_path);
            Err(error)
        }
    }
}

/// Downloads an `https://` or `file://` URL into memory, refusing to transfer
/// more than `max_bytes` bytes, with the same HTTPS/redirect/file policy as
/// [`download_to_path_bounded`]. Callers that must verify a digest over the
/// exact bytes they later consume (self-update) use this entry point so the
/// verified buffer is the buffer that gets extracted.
pub fn download_to_bytes_bounded(
    url: &str,
    allow_file_urls: bool,
    allowed_hosts: &[String],
    max_bytes: u64,
) -> Outcome<Vec<u8>> {
    let mut buf = Vec::new();
    download_bounded_to_writer(url, allow_file_urls, allowed_hosts, max_bytes, &mut buf)?;
    Ok(buf)
}

/// Shared bounded-download core writing to `out`.
fn download_bounded_to_writer(
    url: &str,
    allow_file_urls: bool,
    allowed_hosts: &[String],
    max_bytes: u64,
    out: &mut dyn Write,
) -> Outcome<()> {
    if let Some(file_path) = url.strip_prefix("file://") {
        if !allow_file_urls {
            return Err(CoreError::Installer(
                "file:// source URLs are disabled by policy".to_owned(),
            ));
        }
        // A local Windows file URL has a leading slash before its drive letter.
        #[cfg(windows)]
        let file_path = if file_path.as_bytes().get(2) == Some(&b':') && file_path.starts_with('/')
        {
            &file_path[1..]
        } else {
            file_path
        };
        let path = Path::new(file_path);
        let meta = fs::metadata(path)?;
        if meta.len() > max_bytes {
            return Err(CoreError::Archive(format!(
                "local artifact exceeds {} limit",
                download_limit_label(max_bytes)
            )));
        }
        let source = File::open(path)?;
        let copied = io::copy(&mut source.take(max_bytes.saturating_add(1)), out)?;
        if copied > max_bytes {
            return Err(CoreError::Archive(format!(
                "local artifact exceeds {} limit",
                download_limit_label(max_bytes)
            )));
        }
        return Ok(());
    }

    validate_https_host(url, allowed_hosts)?;

    #[cfg(not(feature = "network"))]
    {
        let _ = (url, max_bytes, out);
        Err(CoreError::Unsupported(
            "HTTPS external downloads require the `network` feature on `vaelget-installer`",
        ))
    }

    #[cfg(feature = "network")]
    {
        let mut current = url.to_owned();
        // Granular timeouts: connect/response fail fast on hung peers.
        // `timeout_per_read` is the per-read stall guard: it restarts on
        // every successful transport read, so a peer that stops sending
        // mid-body is caught within 60s even though the transfer is still
        // progressing overall. In contrast, `timeout_global` is the total
        // per-hop budget (10 minutes) for up to 512 MiB artifacts (e.g.
        // large SDKs) on slower links. A total body budget would be
        // redundant with `timeout_global` and would not detect stalls.
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(ring_crypto_provider())
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .timeout_per_read(Some(Duration::from_secs(60)))
            .timeout_global(Some(Duration::from_secs(600)))
            .max_redirects(0)
            .build();
        let agent = ureq::Agent::new_with_config(config);

        for hop in 0..=MAX_HTTPS_REDIRECTS {
            validate_https_host(&current, allowed_hosts)?;
            let resp = agent.get(&current).call().map_err(|e| {
                CoreError::Installer(format!("HTTPS download failed for {current}: {e}"))
            })?;

            if resp.status().is_redirection() {
                if hop == MAX_HTTPS_REDIRECTS {
                    return Err(CoreError::Installer(
                        "too many HTTPS redirects while downloading artifact".to_owned(),
                    ));
                }
                let location = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        CoreError::Installer("redirect response missing Location header".to_owned())
                    })?;
                validate_https_host(location, allowed_hosts)?;
                current = location.to_owned();
                continue;
            }

            let mut reader = resp
                .into_body()
                .into_reader()
                .take(max_bytes.saturating_add(1));
            let copied = io::copy(&mut reader, out)?;
            if copied > max_bytes {
                return Err(CoreError::Archive(format!(
                    "download exceeds {} limit",
                    download_limit_label(max_bytes)
                )));
            }
            return Ok(());
        }

        Err(CoreError::Installer(
            "HTTPS redirect loop exceeded limit".to_owned(),
        ))
    }
}

/// Formats a byte cap for size-limit error messages, preserving the historical
/// `512 MiB` wording for the default [`MAX_DOWNLOAD_BYTES`] ceiling.
fn download_limit_label(max_bytes: u64) -> String {
    if max_bytes == MAX_DOWNLOAD_BYTES {
        "512 MiB".to_owned()
    } else {
        format!("{max_bytes} bytes")
    }
}

/// Validates that `url` uses `https://` without embedded credentials and matches `allowed_hosts` when non-empty.
pub fn validate_https_host(url: &str, allowed_hosts: &[String]) -> Outcome<()> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(CoreError::Installer(format!(
            "refusing non-HTTPS download URL: {url}"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(CoreError::Installer(format!(
            "download URL must specify a host without embedded credentials: {url}"
        )));
    }
    let host = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(CoreError::Installer(format!(
                "invalid IPv6 host in download URL: {url}"
            )));
        };
        authority[1..end].to_ascii_lowercase()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    if host.is_empty() {
        return Err(CoreError::Installer(format!(
            "download URL has empty hostname: {url}"
        )));
    }
    if !allowed_hosts.is_empty() {
        let permitted = allowed_hosts.iter().any(|allowed| {
            let pat = allowed.trim().trim_end_matches('.').to_ascii_lowercase();
            !pat.is_empty() && (host == pat || host.ends_with(&format!(".{pat}")))
        });
        if !permitted {
            return Err(CoreError::Installer(format!(
                "external download host `{host}` is not permitted by network.allowed_external_hosts"
            )));
        }
    }
    Ok(())
}

fn resolve_source_url(source: &ExternalSource) -> Outcome<String> {
    if let Some(ref url) = source.url {
        return Ok(url.clone());
    }
    if let Some(ref gh) = source.github {
        return Ok(format!(
            "https://github.com/{}/releases/download/{}/{}",
            gh.repo, gh.tag, gh.asset
        ));
    }
    Err(CoreError::Manifest(
        "external source missing url and github fields".to_owned(),
    ))
}

fn derive_raw_filename(url: &str) -> Outcome<String> {
    let without_frag = url.split('#').next().unwrap_or(url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let candidate = without_query
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("artifact.bin");
    validate_filename(candidate)
}
