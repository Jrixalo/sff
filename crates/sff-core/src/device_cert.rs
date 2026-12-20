use anyhow::{Context, Result};
use localsend::crypto::cert::{
    fingerprint_from_cert_der, generate_self_signed, public_key_from_cert_der,
};
use localsend::http::dto_v2::RegisterDtoV2;
use localsend::http::state::ClientInfo;
use localsend::model::discovery::{DeviceType, PROTOCOL_VERSION_V2, ProtocolType};
use localsend::multicast::MulticastDevice;
use std::fs;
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
    use std::io::Write;
    let body: String = pem_text
        .lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .map(str::trim)
        .collect();
    let _ = std::io::sink().write_all(&[]);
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
fn restrict_key_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_key_permissions(_path: &Path) {}

impl DeviceIdentity {
    /// Load an existing identity from `config_dir/identity`, or generate and save a new one.
    pub fn load_or_create(config_dir: &Path, force_regenerate: bool) -> Result<Self> {
        let identity_dir = config_dir.join("identity");
        let cert_path = identity_dir.join("cert.pem");
        let key_path = identity_dir.join("key.pem");
        let pub_path = identity_dir.join("pub.pem");
        let alias_path = identity_dir.join("alias");

        if !force_regenerate && cert_path.exists() && key_path.exists() {
            let certificate_pem = fs::read_to_string(&cert_path)
                .with_context(|| format!("failed to read {}", cert_path.display()))?;
            let private_key_pem = fs::read_to_string(&key_path)
                .with_context(|| format!("failed to read {}", key_path.display()))?;
            let der = decode_pem_der(&certificate_pem)?;
            let fingerprint = fingerprint_from_cert_der(&der);
            let public_key_pem = if pub_path.exists() {
                fs::read_to_string(&pub_path)?
            } else {
                public_key_from_cert_der(&der)?
            };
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
        fs::create_dir_all(identity_dir)
            .with_context(|| format!("failed to create {}", identity_dir.display()))?;
        let generated = generate_self_signed()?;
        let alias = alias_override.unwrap_or_else(default_alias);

        let cert_path = identity_dir.join("cert.pem");
        let key_path = identity_dir.join("key.pem");
        let pub_path = identity_dir.join("pub.pem");
        let alias_path = identity_dir.join("alias");
        let fp_path = identity_dir.join("fingerprint");

        fs::write(&cert_path, &generated.certificate_pem)?;
        fs::write(&key_path, &generated.private_key_pem)?;
        restrict_key_permissions(&key_path);
        fs::write(&pub_path, &generated.public_key_pem)?;
        fs::write(&alias_path, format!("{alias}\n"))?;
        fs::write(&fp_path, format!("{}\n", generated.fingerprint))?;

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
}
