use anyhow::{Context, Result};
use localsend::crypto::cert::{
    fingerprint_from_cert_der, generate_self_signed, public_key_from_cert_der, verify_cert_from_der,
};
use localsend::http::dto_v2::RegisterDtoV2;
use localsend::http::state::ClientInfo;
use localsend::model::discovery::{DeviceType, PROTOCOL_VERSION_V2, ProtocolType};
use localsend::multicast::MulticastDevice;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Persistent device identity using a self-signed RSA-2048 X.509 certificate
/// compatible with LocalSend Protocol v2.2 mTLS fingerprint verification.
#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    pub private_key_pem: String,
    pub public_key_pem: String,
    pub certificate_pem: String,
    /// Uppercase hex SHA-256 of the DER-encoded certificate.
    pub fingerprint: String,
    pub alias: String,
    pub device_model: String,
    pub device_type: DeviceType,
    pub identity_dir: PathBuf,
}

fn default_alias() -> String {
    let host = fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains("localhost"))
        .unwrap_or_else(|| "Linux".to_string());
    let short = host.split('.').next().unwrap_or(&host);
    format!("SFF-{short}")
}

fn default_device_model() -> String {
    if let Ok(model) = fs::read_to_string("/sys/class/dmi/id/product_name") {
        let trimmed = model.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "Linux".to_string()
}

/// Extract DER bytes from the first PEM block without extra dependencies.
fn decode_pem_der(pem_text: &str) -> Result<Vec<u8>> {
    let mut in_block = false;
    let mut ended = false;
    let mut body = String::new();
    for line in pem_text.lines() {
        let trimmed = line.trim();
        if !in_block {
            if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
                in_block = true;
            }
            continue;
        }
        if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
            ended = true;
            break;
        }
        body.push_str(trimmed);
    }
    if !in_block || !ended || body.is_empty() {
        anyhow::bail!("missing or incomplete PEM block");
    }
    decode_base64(&body)
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => anyhow::bail!("invalid base64 byte in PEM certificate"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    if !dir.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("failed to create {}", dir.display()))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to set 0700 permissions on {}", dir.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))
}

#[cfg(unix)]
fn restrict_key_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to set 0600 permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn restrict_key_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn write_atomic_with_mode(path: &Path, content: &[u8], _mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .context("target path has no parent directory")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("identity");
    let tmp = parent.join(format!(".{name}.tmp.{}", uuid::Uuid::new_v4()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(_mode);
    }

    let write_res = (|| -> Result<()> {
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("failed to create {}", tmp.display()))?;
        file.write_all(content)
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", tmp.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to rename into {}", path.display()));
    }
    Ok(())
}

/// Validate that `certificate_pem` and `private_key_pem` form a valid, matching X.509 keypair.
fn validate_cert_and_key_pair(certificate_pem: &str, private_key_pem: &str) -> Result<Vec<u8>> {
    let der = decode_pem_der(certificate_pem).context("invalid certificate PEM")?;
    verify_cert_from_der(&der, None).context("invalid or expired device certificate")?;

    let cert_der = CertificateDer::from_pem_slice(certificate_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("invalid certificate PEM for TLS: {e}"))?;
    let key_der = PrivateKeyDer::from_pem_slice(private_key_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("invalid private key PEM for TLS: {e}"))?;

    // rustls validates both private key structure and that the private key matches cert_der.
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS versions for identity validation")?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .context("certificate and private key do not match")?;

    Ok(der)
}

impl DeviceIdentity {
    /// Load an existing identity from `config_dir/identity`, or generate and save a new one.
    pub fn load_or_create(config_dir: &Path, force_regenerate: bool) -> Result<Self> {
        let identity_dir = config_dir.join("identity");
        let cert_path = identity_dir.join("cert.pem");
        let key_path = identity_dir.join("key.pem");
        let pub_path = identity_dir.join("pub.pem");
        let alias_path = identity_dir.join("alias");

        if !force_regenerate && cert_path.exists() && key_path.exists() {
            ensure_private_dir(&identity_dir)?;
            restrict_key_permissions(&key_path)?;

            let certificate_pem = fs::read_to_string(&cert_path)
                .with_context(|| format!("failed to read {}", cert_path.display()))?;
            let private_key_pem = fs::read_to_string(&key_path)
                .with_context(|| format!("failed to read {}", key_path.display()))?;
            let der = validate_cert_and_key_pair(&certificate_pem, &private_key_pem)?;
            let fingerprint = fingerprint_from_cert_der(&der);
            let public_key_pem = public_key_from_cert_der(&der)?;
            if !pub_path.exists() {
                let _ = write_atomic_with_mode(&pub_path, public_key_pem.as_bytes(), 0o644);
            }
            let alias = fs::read_to_string(&alias_path)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(default_alias);

            return Ok(Self {
                private_key_pem,
                public_key_pem,
                certificate_pem,
                fingerprint,
                alias,
                device_model: default_device_model(),
                device_type: DeviceType::Desktop,
                identity_dir,
            });
        }

        Self::generate_and_save(&identity_dir, None)
    }

    /// Generate a fresh in-memory identity (useful for isolated tests).
    pub fn generate_ephemeral(alias: impl Into<String>) -> Result<Self> {
        let generated = generate_self_signed()?;
        Ok(Self {
            private_key_pem: generated.private_key_pem,
            public_key_pem: generated.public_key_pem,
            certificate_pem: generated.certificate_pem,
            fingerprint: generated.fingerprint,
            alias: alias.into(),
            device_model: default_device_model(),
            device_type: DeviceType::Desktop,
            identity_dir: PathBuf::new(),
        })
    }

    fn generate_and_save(identity_dir: &Path, alias_override: Option<String>) -> Result<Self> {
        ensure_private_dir(identity_dir)?;
        let generated = generate_self_signed()?;
        validate_cert_and_key_pair(&generated.certificate_pem, &generated.private_key_pem)?;
        let alias = alias_override.unwrap_or_else(default_alias);

        let cert_path = identity_dir.join("cert.pem");
        let key_path = identity_dir.join("key.pem");
        let pub_path = identity_dir.join("pub.pem");
        let alias_path = identity_dir.join("alias");
        let fp_path = identity_dir.join("fingerprint");

        // Write private key atomically with 0600 permissions before exposing cert/metadata.
        write_atomic_with_mode(&key_path, generated.private_key_pem.as_bytes(), 0o600)?;
        write_atomic_with_mode(&cert_path, generated.certificate_pem.as_bytes(), 0o644)?;
        write_atomic_with_mode(&pub_path, generated.public_key_pem.as_bytes(), 0o644)?;
        write_atomic_with_mode(&alias_path, format!("{alias}\n").as_bytes(), 0o644)?;
        write_atomic_with_mode(
            &fp_path,
            format!("{}\n", generated.fingerprint).as_bytes(),
            0o644,
        )?;

        Ok(Self {
            private_key_pem: generated.private_key_pem,
            public_key_pem: generated.public_key_pem,
            certificate_pem: generated.certificate_pem,
            fingerprint: generated.fingerprint,
            alias,
            device_model: default_device_model(),
            device_type: DeviceType::Desktop,
            identity_dir: identity_dir.to_path_buf(),
        })
    }

    pub fn to_client_info(&self) -> ClientInfo {
        ClientInfo {
            alias: self.alias.clone(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some(self.device_model.clone()),
            device_type: Some(self.device_type.clone()),
            token: self.fingerprint.clone(),
        }
    }

    pub fn to_register_dto_v2(
        &self,
        port: u16,
        protocol: ProtocolType,
        download: bool,
    ) -> RegisterDtoV2 {
        RegisterDtoV2 {
            alias: self.alias.clone(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some(self.device_model.clone()),
            device_type: Some(self.device_type.clone()),
            fingerprint: self.fingerprint.clone(),
            port,
            protocol,
            download,
        }
    }

    pub fn to_multicast_device(
        &self,
        port: u16,
        protocol: ProtocolType,
        download: bool,
    ) -> MulticastDevice {
        MulticastDevice {
            alias: self.alias.clone(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some(self.device_model.clone()),
            device_type: Some(self.device_type.clone()),
            fingerprint: self.fingerprint.clone(),
            port,
            protocol,
            download,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_and_reloads_matching_fingerprint() {
        let dir = std::env::temp_dir().join(format!("sff-id-{}", uuid::Uuid::new_v4()));
        let first = DeviceIdentity::load_or_create(&dir, false).unwrap();
        let second = DeviceIdentity::load_or_create(&dir, false).unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(first.fingerprint.len(), 64);
        assert_eq!(first.certificate_pem, second.certificate_pem);

        let third = DeviceIdentity::load_or_create(&dir, true).unwrap();
        assert_ne!(first.fingerprint, third.fingerprint);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn enforces_private_permissions_on_create_and_repairs_on_load() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("sff-id-perm-{}", uuid::Uuid::new_v4()));
        let _ = DeviceIdentity::load_or_create(&dir, false).unwrap();
        let id_dir = dir.join("identity");
        let key_path = id_dir.join("key.pem");

        assert_eq!(
            fs::metadata(&id_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Simulate overly permissive legacy permissions and verify reload tightens them.
        fs::set_permissions(&id_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

        let _ = DeviceIdentity::load_or_create(&dir, false).unwrap();
        assert_eq!(
            fs::metadata(&id_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_pem_stops_at_first_block_and_rejects_mismatched_keypair() {
        let dir = std::env::temp_dir().join(format!("sff-id-val-{}", uuid::Uuid::new_v4()));
        let first = DeviceIdentity::load_or_create(&dir, false).unwrap();
        let other = DeviceIdentity::generate_ephemeral("Other").unwrap();

        // Appending a second PEM block must not corrupt decoding of the first block.
        let combined = format!("{}\n{}", first.certificate_pem, other.certificate_pem);
        let first_der = decode_pem_der(&first.certificate_pem).unwrap();
        let combined_der = decode_pem_der(&combined).unwrap();
        assert_eq!(first_der, combined_der);

        // Empty/incomplete PEM must fail.
        assert!(decode_pem_der("").is_err());
        assert!(decode_pem_der("-----BEGIN CERTIFICATE-----\nAAAA").is_err());

        // Mismatched cert.pem + key.pem on disk must be rejected on load.
        fs::write(dir.join("identity/key.pem"), &other.private_key_pem).unwrap();
        assert!(DeviceIdentity::load_or_create(&dir, false).is_err());

        // Empty cert.pem must be rejected even if pub.pem exists.
        fs::write(dir.join("identity/cert.pem"), "").unwrap();
        assert!(DeviceIdentity::load_or_create(&dir, false).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
