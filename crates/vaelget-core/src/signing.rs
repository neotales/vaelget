//! Domain-separated Ed25519 signatures for package artifacts.
//!
//! The JSON envelope contains the lowercase SHA-256 digest and an Ed25519
//! signature over `vaelget-ed25519-v1\n` followed by that digest. A signature
//! authenticates only the signed bytes, not adjacent files.
//!
//! ```
//! use vaelget_core::signing::SigningKeyPair;
//! let key = SigningKeyPair::generate().unwrap();
//! let signature = key.sign_bytes(b"artifact").unwrap();
//! key.public_key().verify_bytes(b"artifact", &signature).unwrap();
//! ```
use crate::{CoreError, Outcome, Sha256Hasher, sha256_hex};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    rand::SystemRandom,
    signature::{self, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

const PACKAGE_DOMAIN_V1: &str = "vaelget-ed25519-v1";
const FEED_DOMAIN_V1: &str = "vaelget-feed-ed25519-v1";
const BEGIN: &str = "-----BEGIN VAELGET ED25519 PRIVATE KEY-----";
const END: &str = "-----END VAELGET ED25519 PRIVATE KEY-----";
fn error(message: &str) -> CoreError {
    CoreError::Archive(message.to_owned())
}
fn domain_message(domain: &str, hash: &str) -> String {
    format!("{domain}\n{hash}")
}
fn file_hash(path: &Path) -> Outcome<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(error("expected a regular non-symlink file"));
    }
    let mut file = File::open(path)?;
    let mut hash = Sha256Hasher::new();
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hash.finalize_hex())
}
/// Versioned detached signature, encoded as JSON by callers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelope {
    /// Format version, currently 1.
    pub schema_version: u32,
    /// Signature algorithm, `ed25519`.
    pub algorithm: String,
    /// Identifier of the signing public key.
    pub key_id: String,
    /// Lowercase SHA-256 digest of the payload.
    pub sha256: String,
    /// Base64-encoded Ed25519 signature.
    pub signature: String,
}
/// Multi-signature container envelope for feed signatures (`schema_version = 2`),
/// supporting key rotation and future hybrid/post-quantum algorithms.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureBundle {
    /// Bundle format version, currently `2`.
    pub schema_version: u32,
    /// Ordered list of detached signature envelopes covering the same payload digest.
    pub signatures: Vec<SignatureEnvelope>,
}

/// Detached feed signature file (`feed.json.sig`), accepting either a version-2
/// [`SignatureBundle`] or a single legacy [`SignatureEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FeedSignatureFile {
    /// Multi-signature container (`schema_version = 2`).
    Bundle(SignatureBundle),
    /// Single detached signature envelope (`schema_version = 1`).
    Single(SignatureEnvelope),
}

impl FeedSignatureFile {
    /// Wraps a single envelope as a standalone [`FeedSignatureFile::Single`].
    pub fn from_single(envelope: SignatureEnvelope) -> Self {
        Self::Single(envelope)
    }

    /// Wraps one or more envelopes as a v2 [`FeedSignatureFile::Bundle`].
    pub fn from_bundle(signatures: Vec<SignatureEnvelope>) -> Self {
        Self::Bundle(SignatureBundle {
            schema_version: 2,
            signatures,
        })
    }

    /// Validates container framing and returns the contained signature envelopes.
    pub fn envelopes(&self) -> Outcome<&[SignatureEnvelope]> {
        match self {
            Self::Bundle(bundle) => {
                if bundle.schema_version != 2 || bundle.signatures.is_empty() {
                    return Err(error("invalid feed signature bundle"));
                }
                Ok(&bundle.signatures)
            }
            Self::Single(env) => Ok(std::slice::from_ref(env)),
        }
    }
}

/// An Ed25519 public verification key.
#[derive(Clone, Eq, PartialEq)]
pub struct VerifyingKey([u8; 32]);
impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}
impl VerifyingKey {
    /// Parses a prefixed or bare base64 public key.
    pub fn parse(raw: &str) -> Outcome<Self> {
        let bytes = STANDARD
            .decode(raw.strip_prefix("vaelget-ed25519:").unwrap_or(raw))
            .map_err(|_| error("invalid public key encoding"))?;
        Ok(Self(
            bytes
                .try_into()
                .map_err(|_| error("public key must be 32 bytes"))?,
        ))
    }
    /// Returns the canonical prefixed base64 encoding.
    pub fn to_encoded(&self) -> String {
        format!("vaelget-ed25519:{}", STANDARD.encode(self.0))
    }
    /// Returns the first 16 lowercase hex digits of the key digest.
    pub fn key_id(&self) -> String {
        sha256_hex(&self.0)[..16].to_owned()
    }
    fn verify_hash_with_domain(
        &self,
        domain: &str,
        hash: &str,
        envelope: &SignatureEnvelope,
    ) -> Outcome<()> {
        if envelope.schema_version != 1
            || envelope.algorithm != "ed25519"
            || envelope.key_id != self.key_id()
            || envelope.sha256 != hash
        {
            return Err(error("signature envelope does not match payload or key"));
        }
        let sig = STANDARD
            .decode(&envelope.signature)
            .map_err(|_| error("invalid signature encoding"))?;
        signature::UnparsedPublicKey::new(&signature::ED25519, self.0)
            .verify(domain_message(domain, hash).as_bytes(), &sig)
            .map_err(|_| error("invalid Ed25519 signature"))
    }
    /// Verifies the payload and envelope against this key.
    pub fn verify_bytes(&self, payload: &[u8], envelope: &SignatureEnvelope) -> Outcome<()> {
        self.verify_hash_with_domain(PACKAGE_DOMAIN_V1, &sha256_hex(payload), envelope)
    }
    /// Verifies a feed descriptor payload against this key (`vaelget-feed-ed25519-v1`).
    pub fn verify_feed_bytes(&self, payload: &[u8], envelope: &SignatureEnvelope) -> Outcome<()> {
        self.verify_hash_with_domain(FEED_DOMAIN_V1, &sha256_hex(payload), envelope)
    }
    /// Streams and verifies a regular, non-symlink payload file.
    pub fn verify_file(&self, path: &Path, envelope: &SignatureEnvelope) -> Outcome<()> {
        self.verify_hash_with_domain(PACKAGE_DOMAIN_V1, &file_hash(path)?, envelope)
    }
}
/// Ed25519 signing key with zeroized PKCS#8 storage.
pub struct SigningKeyPair {
    der: Zeroizing<Vec<u8>>,
    key: signature::Ed25519KeyPair,
}
impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("key_id", &self.public_key().key_id())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}
impl SigningKeyPair {
    /// Generates a fresh cryptographically random key pair.
    pub fn generate() -> Outcome<Self> {
        let der = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| error("key generation failed"))?;
        Self::from_der(Zeroizing::new(der.as_ref().to_vec()))
    }
    fn from_der(der: Zeroizing<Vec<u8>>) -> Outcome<Self> {
        let key = signature::Ed25519KeyPair::from_pkcs8(&der)
            .map_err(|_| error("invalid Ed25519 private key"))?;
        Ok(Self { der, key })
    }
    /// Parses the Vaelget PEM encoding of a PKCS#8 private key.
    pub fn from_pkcs8_pem(pem: &str) -> Outcome<Self> {
        let body = pem
            .trim()
            .strip_prefix(BEGIN)
            .and_then(|s| s.strip_suffix(END))
            .ok_or_else(|| error("invalid private key PEM"))?;
        let encoded = Zeroizing::new(
            body.chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>(),
        );
        let der = Zeroizing::new(
            STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| error("invalid private key base64"))?,
        );
        Self::from_der(der)
    }
    /// Encodes the private key as zeroized PEM text.
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        let encoded = Zeroizing::new(STANDARD.encode(&*self.der));
        Zeroizing::new(format!("{BEGIN}\n{}\n{END}\n", encoded.as_str()))
    }
    /// Creates a new private key file; on Unix its mode is 0600.
    /// On Windows the file inherits its parent directory's ACL.
    pub fn write_private_key_file(&self, path: &Path) -> Outcome<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(self.to_pkcs8_pem().as_bytes())?;
        Ok(())
    }
    /// Reads a non-symlink private key file of at most 16 KiB.
    /// Unix files must not grant group or other access; Windows ACLs are not checked.
    pub fn read_private_key_file(path: &Path) -> Outcome<Self> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 16384 {
            return Err(error("invalid private key file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(error(
                    "private key file must not be accessible by group or others",
                ));
            }
        }
        let mut text = Zeroizing::new(String::new());
        File::open(path)?.take(16385).read_to_string(&mut text)?;
        if text.len() > 16384 {
            return Err(error("private key file too large"));
        }
        Self::from_pkcs8_pem(&text)
    }
    /// Returns the corresponding public key.
    pub fn public_key(&self) -> VerifyingKey {
        let mut bytes = [0; 32];
        bytes.copy_from_slice(self.key.public_key().as_ref());
        VerifyingKey(bytes)
    }
    fn sign_hash_with_domain(&self, domain: &str, hash: String) -> SignatureEnvelope {
        SignatureEnvelope {
            schema_version: 1,
            algorithm: "ed25519".to_owned(),
            key_id: self.public_key().key_id(),
            signature: STANDARD.encode(
                self.key
                    .sign(domain_message(domain, &hash).as_bytes())
                    .as_ref(),
            ),
            sha256: hash,
        }
    }
    /// Signs bytes using the domain-separated SHA-256 digest.
    pub fn sign_bytes(&self, payload: &[u8]) -> Outcome<SignatureEnvelope> {
        Ok(self.sign_hash_with_domain(PACKAGE_DOMAIN_V1, sha256_hex(payload)))
    }
    /// Signs a feed descriptor payload using the feed-specific signing domain.
    pub fn sign_feed_bytes(&self, payload: &[u8]) -> Outcome<SignatureEnvelope> {
        Ok(self.sign_hash_with_domain(FEED_DOMAIN_V1, sha256_hex(payload)))
    }
    /// Streams and signs a regular, non-symlink file.
    pub fn sign_file(&self, path: &Path) -> Outcome<SignatureEnvelope> {
        Ok(self.sign_hash_with_domain(PACKAGE_DOMAIN_V1, file_hash(path)?))
    }
}
/// Verifies a file against a matching trusted key, failing closed.
pub fn verify_envelope_against_keys(
    payload_path: &Path,
    envelope: &SignatureEnvelope,
    keys: &[VerifyingKey],
) -> Outcome<VerifyingKey> {
    for key in keys.iter().filter(|key| key.key_id() == envelope.key_id) {
        if key.verify_file(payload_path, envelope).is_ok() {
            return Ok(key.clone());
        }
    }
    Err(error("no trusted key verified the signature"))
}

/// Verifies exact feed descriptor bytes against a detached [`FeedSignatureFile`] and trusted keys.
///
/// Unknown signature algorithms inside a multi-signature bundle are ignored so future PQ/hybrid
/// signatures can coexist cleanly, while verification still fails closed unless at least one
/// supported signature matches a trusted key.
pub fn verify_feed_signatures(
    payload: &[u8],
    sig_file: &FeedSignatureFile,
    keys: &[VerifyingKey],
) -> Outcome<VerifyingKey> {
    let envelopes = sig_file.envelopes()?;
    if keys.is_empty() || envelopes.is_empty() {
        return Err(error("no trusted feed key verified the feed signature"));
    }
    for envelope in envelopes {
        if envelope.algorithm != "ed25519" {
            continue;
        }
        for key in keys.iter().filter(|k| k.key_id() == envelope.key_id) {
            if key.verify_feed_bytes(payload, envelope).is_ok() {
                return Ok(key.clone());
            }
        }
    }
    Err(error("no trusted feed key verified the feed signature"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_signatures_enforce_domain_separation_and_support_bundles() {
        let key = SigningKeyPair::generate().unwrap();
        let other = SigningKeyPair::generate().unwrap();
        let feed_bytes = br#"{"schema_version":2}"#;

        let feed_env = key.sign_feed_bytes(feed_bytes).unwrap();
        key.public_key()
            .verify_feed_bytes(feed_bytes, &feed_env)
            .unwrap();

        // Cross-domain replay must fail closed in both directions.
        assert!(
            key.public_key()
                .verify_bytes(feed_bytes, &feed_env)
                .is_err()
        );
        let pkg_env = key.sign_bytes(feed_bytes).unwrap();
        assert!(
            key.public_key()
                .verify_feed_bytes(feed_bytes, &pkg_env)
                .is_err()
        );

        let single = FeedSignatureFile::from_single(feed_env.clone());
        assert_eq!(
            verify_feed_signatures(feed_bytes, &single, &[key.public_key()]).unwrap(),
            key.public_key()
        );
        assert!(verify_feed_signatures(feed_bytes, &single, &[other.public_key()]).is_err());

        // Unknown PQ algorithm alongside valid ed25519 succeeds, tampered payload fails.
        let pq_stub = SignatureEnvelope {
            schema_version: 1,
            algorithm: "ml-dsa-65".to_owned(),
            key_id: "future-pq-key".to_owned(),
            sha256: sha256_hex(feed_bytes),
            signature: "AAAA".to_owned(),
        };
        let bundle = FeedSignatureFile::from_bundle(vec![pq_stub, feed_env]);
        assert_eq!(
            verify_feed_signatures(feed_bytes, &bundle, &[key.public_key()]).unwrap(),
            key.public_key()
        );
        assert!(verify_feed_signatures(b"tampered", &bundle, &[key.public_key()]).is_err());
    }
}
