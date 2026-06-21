use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "pqc-openssl-unstable")]
use sts_jose::MlDsaJoseSigner;
use sts_jose::{JoseSigner, PublicJwk, RsaJoseSigner, rsa_public_key_bits_from_jwk};

use crate::{CliError, RotateArgs, sanitize, sanitize_path};

use super::{akp_public_bytes, inspect_public_keys, normalize_jwks_value};

pub(crate) fn rotate_signing_key(args: RotateArgs) -> Result<String, CliError> {
    let key_file = resolve_key_file(&args);
    let extra_jwks_file = resolve_extra_jwks_file(&args, &key_file);

    if args.dry_run {
        let current = load_current_signing_key(&key_file)?;
        let overlap = load_existing_overlap(&extra_jwks_file)?;
        return Ok(render_rotation_dry_run(&current, &overlap, &key_file, &extra_jwks_file));
    }

    let _lock = RotationLock::acquire(&key_file)?;
    let current = load_current_signing_key(&key_file)?;
    let generated = RsaJoseSigner::generate_private_jwk()
        .map_err(|err| CliError::runtime(format!("failed to generate replacement key: {err}")))?;
    let overlap = load_existing_overlap(&extra_jwks_file)?;
    let mut retained = Vec::new();
    for key in overlap {
        if key.kid != current.kid && key.kid != generated.public_jwk.kid {
            retained.push(key);
        }
    }
    retained.push(current.clone());
    let staged = sts_jose::JwksDocument::new(retained);

    atomic_write_json(&extra_jwks_file, &staged, 0o644)?;
    atomic_write_text(&key_file, &generated.private_jwk_json, 0o600)?;

    Ok(render_rotation_success(
        &current,
        &generated.public_jwk,
        staged.keys.len(),
        &key_file,
        &extra_jwks_file,
    ))
}

fn resolve_key_file(args: &RotateArgs) -> PathBuf {
    args.key_file.clone().unwrap_or_else(|| {
        std::env::var_os("OBO_STS_KEY_FILE").map(PathBuf::from).unwrap_or_else(|| {
            let secrets = std::env::var_os("STS_SECRETS_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./secrets"));
            secrets.join("obo_sts_private_key.json")
        })
    })
}

fn resolve_extra_jwks_file(args: &RotateArgs, key_file: &Path) -> PathBuf {
    args.extra_jwks_file.clone().unwrap_or_else(|| {
        std::env::var_os("OBO_STS_EXTRA_JWKS_FILE").map(PathBuf::from).unwrap_or_else(|| {
            key_file.parent().unwrap_or_else(|| Path::new(".")).join("obo_sts_retiring_jwks.json")
        })
    })
}

fn load_current_signing_key(path: &Path) -> Result<PublicJwk, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::runtime(format!("failed to read current signing key {}: {err}", path.display()))
    })?;
    let value: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        CliError::usage(format!(
            "current signing key {} must be an RSA private JWK JSON object: {err}",
            path.display()
        ))
    })?;
    let Some(object) = value.as_object() else {
        return Err(CliError::usage(format!(
            "current signing key {} must be an RSA private JWK JSON object",
            path.display()
        )));
    };
    if object.keys().any(|member| member == "k") || object.get("d").is_none() {
        return Err(CliError::usage(format!(
            "current signing key {} must be an RSA private JWK",
            path.display()
        )));
    }
    match object.get("kid").and_then(serde_json::Value::as_str) {
        Some(kid) if !kid.is_empty() => {}
        _ => {
            return Err(CliError::usage(format!(
                "current signing key {} must include a non-empty kid for overlap staging",
                path.display()
            )));
        }
    }

    let signer = RsaJoseSigner::from_private_jwk(&raw, "unused").map_err(|err| {
        CliError::usage(format!("current signing key {} is invalid: {err}", path.display()))
    })?;
    signer
        .public_jwks()
        .keys
        .into_iter()
        .next()
        .ok_or_else(|| CliError::runtime("current signing key produced no public JWK"))
}

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn load_current_pqc_signing_key(path: &Path) -> Result<PublicJwk, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::runtime(format!(
            "failed to read current PQC signing key {}: {err}",
            sanitize_path(path)
        ))
    })?;
    let value: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        CliError::usage(format!(
            "current PQC signing key {} must be an AKP private JWK JSON object: {err}",
            sanitize_path(path)
        ))
    })?;
    let Some(object) = value.as_object() else {
        return Err(CliError::usage(format!(
            "current PQC signing key {} must be an AKP private JWK JSON object",
            sanitize_path(path)
        )));
    };
    if object.get("priv").is_none()
        || object.get("kty").and_then(serde_json::Value::as_str) != Some("AKP")
    {
        return Err(CliError::usage(format!(
            "current PQC signing key {} must be an AKP private JWK",
            sanitize_path(path)
        )));
    }
    let alg = object
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::usage("current PQC signing key missing alg"))?;
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &sts_jose::BackendSelection::parse(alg),
        &raw,
        "",
    )
    .map_err(|err| {
        CliError::usage(format!(
            "current PQC signing key {} is invalid: {err}",
            sanitize_path(path)
        ))
    })?;
    signer
        .public_jwks()
        .keys
        .into_iter()
        .next()
        .ok_or_else(|| CliError::runtime("current PQC signing key produced no public JWK"))
}

pub(crate) fn load_existing_overlap(path: &Path) -> Result<Vec<PublicJwk>, CliError> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(CliError::runtime(format!(
                "failed to read overlap JWKS {}: {err}",
                path.display()
            )));
        }
    };
    parse_public_jwks_document(&raw, "overlap JWKS")
}

fn parse_public_jwks_document(raw: &str, label: &str) -> Result<Vec<PublicJwk>, CliError> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|err| CliError::usage(format!("{label} is invalid JSON: {err}")))?;
    let keys = normalize_jwks_value(&value)?;
    inspect_public_keys(&keys)?;

    let mut public_keys = Vec::with_capacity(keys.len());
    for (index, key) in keys.into_iter().enumerate() {
        let jwk: PublicJwk = serde_json::from_value(serde_json::Value::Object(key.clone()))
            .map_err(|err| {
                CliError::usage(format!("{label} key[{index}] is not a valid public JWK: {err}"))
            })?;
        if jwk.kty == "RSA" {
            let bits = rsa_public_key_bits_from_jwk(&jwk).map_err(|err| {
                CliError::usage(format!(
                    "{label} key[{index}] is not a valid RSA public JWK: {err}"
                ))
            })?;
            if bits < 2048 {
                return Err(CliError::usage(format!(
                    "{label} key[{index}] RSA modulus must be at least 2048 bits"
                )));
            }
        } else if jwk.kty == "AKP" {
            let _ = akp_public_bytes(&jwk)?;
        } else {
            return Err(CliError::usage(format!(
                "{label} key[{index}] unsupported JWK kty {}",
                jwk.kty
            )));
        }
        public_keys.push(jwk);
    }
    Ok(public_keys)
}

fn render_rotation_dry_run(
    current: &PublicJwk,
    overlap: &[PublicJwk],
    key_file: &Path,
    extra_jwks_file: &Path,
) -> String {
    let retained = overlap.iter().filter(|key| key.kid != current.kid).count();
    format!(
        "rotate_status=dry_run\ncurrent_kid={}\nwould_stage_kid={}\nwould_overlap_keys={}\nprivate_key_file={}\noverlap_jwks_file={}\nrestart_required=true\n",
        sanitize(&current.kid),
        sanitize(&current.kid),
        retained + 1,
        sanitize_path(key_file),
        sanitize_path(extra_jwks_file),
    )
}

fn render_rotation_success(
    old: &PublicJwk,
    new: &PublicJwk,
    overlap_keys: usize,
    key_file: &Path,
    extra_jwks_file: &Path,
) -> String {
    format!(
        "rotate_status=rotated\nold_kid={}\nnew_kid={}\nprivate_key_file={}\nprivate_key_mode=0600\noverlap_jwks_file={}\noverlap_keys={overlap_keys}\nrestart_required=true\n",
        sanitize(&old.kid),
        sanitize(&new.kid),
        sanitize_path(key_file),
        sanitize_path(extra_jwks_file),
    )
}

pub(crate) fn atomic_write_json(
    path: &Path,
    value: &sts_jose::JwksDocument,
    mode: u32,
) -> Result<(), CliError> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| CliError::runtime(format!("failed to encode {}: {err}", path.display())))?;
    bytes.push(b'\n');
    atomic_write_bytes(path, &bytes, mode)
}

pub(crate) fn atomic_write_text(path: &Path, value: &str, mode: u32) -> Result<(), CliError> {
    atomic_write_bytes(path, value.as_bytes(), mode)
}

fn atomic_write_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CliError> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::runtime(format!("failed to create directory {}: {err}", parent.display()))
        })?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = unique_temp_path_for(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&tmp_path).map_err(|err| {
        CliError::runtime(format!("failed to create temp file {}: {err}", tmp_path.display()))
    })?;
    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::runtime(format!(
            "failed to write temp file {}: {err}",
            tmp_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CliError::runtime(format!(
                "failed to set permissions on {}: {err}",
                tmp_path.display()
            )));
        }
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::runtime(format!(
            "failed to replace {} atomically: {err}",
            path.display()
        )));
    }
    let _ = File::open(parent).and_then(|dir| dir.sync_all());
    Ok(())
}

fn unique_temp_path_for(path: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let filename = path.file_name().and_then(|name| name.to_str()).unwrap_or("sts-key");
    path.parent().unwrap_or_else(|| Path::new(".")).join(format!(
        ".{filename}.{}.{}.tmp",
        std::process::id(),
        nanos
    ))
}

pub(crate) struct RotationLock {
    path: PathBuf,
}

impl RotationLock {
    pub(crate) fn acquire(key_file: &Path) -> Result<Self, CliError> {
        let mut lock_name = key_file.as_os_str().to_os_string();
        lock_name.push(".rotate.lock");
        let lock_path = PathBuf::from(lock_name);
        if let Some(parent) = lock_path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| {
                CliError::runtime(format!(
                    "failed to create lock directory {}: {err}",
                    parent.display()
                ))
            })?;
        }
        OpenOptions::new().write(true).create_new(true).open(&lock_path).map_err(|err| {
            CliError::runtime(format!(
                "failed to acquire rotation lock {}: {err}",
                lock_path.display()
            ))
        })?;
        Ok(Self { path: lock_path })
    }
}

impl Drop for RotationLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
