#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use sts_dpop::DpopHolderKey;
use sts_jose::{JoseSigner, JwksDocument, verify_claims_against_jwks_with_header};
#[cfg(feature = "pqc-openssl-unstable")]
use sts_jose::{MlDsaAlgorithm, MlDsaJoseSigner};
#[cfg(test)]
use sts_jose::{PublicJwk, RsaJoseSigner};

mod exchange;
mod keys;
mod util;

use exchange::{
    RotationLock, atomic_write_json, atomic_write_json_if_allowed, atomic_write_text, run_exchange,
    verify_token, write_new_secret_text, write_secret_text,
};
use keys::{
    InspectMode, akp_public_bytes, akp_public_sha256_prefix, inspect_file, inspect_public_keys,
    load_current_pqc_signing_key, load_existing_overlap, normalize_jwks_value, render_inspection,
    rotate_signing_key,
};
use util::*;

pub(crate) const PRIVATE_JWK_MEMBERS: &[&str] =
    &["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const DEFAULT_STS_SIGNING_ALG: &str = "ML-DSA-65";

/// Operator/runtime CLI for `qumint-sts`.
#[derive(Debug, Parser)]
#[command(name = "qumint-sts-cli")]
#[command(about = "Operate and validate the QuMint STS runtime")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Load runtime config and start the HTTP STS.
    Serve,
    /// Load runtime config, keys, trust anchors, and replay policy, then exit.
    BootstrapCheck,
    /// Run a local startup smoke check without hidden network access by default.
    Smoke(SmokeArgs),
    /// Inspect live-canary configuration without printing configured values.
    Canary {
        #[command(subcommand)]
        command: CanaryCommand,
    },
    /// Inspect public JWKS documents without printing private key material.
    Jwks {
        #[command(subcommand)]
        command: JwksCommand,
    },
    /// Inspect one public JWK without printing private key material.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Manage DPoP holder keys for sender-constrained token exchange.
    Dpop {
        #[command(subcommand)]
        command: DpopCommand,
    },
    /// Inspect PQC backend readiness without printing key or token material.
    Pqc {
        #[command(subcommand)]
        command: PqcCommand,
    },
    /// Verify a minted compact JWT against a public JWKS and print safe claims.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Call the STS token endpoint with a redacted RFC 8693 token exchange request.
    Exchange(Box<ExchangeArgs>),
}

#[derive(Debug, Args)]
struct SmokeArgs {
    /// Allow IdP JWKS retrieval over the network during bootstrap.
    #[arg(long)]
    allow_network: bool,
}

#[derive(Debug, Subcommand)]
enum CanaryCommand {
    /// Check required CANARY_* names and report only names/status.
    CheckConfig,
}

#[derive(Debug, Subcommand)]
enum JwksCommand {
    /// Inspect a public JWKS or single public JWK file.
    Inspect(InspectFileArgs),
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Inspect exactly one public JWK from a file.
    Inspect(InspectFileArgs),
    /// Rotate a file-backed RSA private JWK and stage the old public key for overlap.
    Rotate(RotateArgs),
}

#[derive(Debug, Subcommand)]
enum DpopCommand {
    /// Manage DPoP holder keys.
    Key {
        #[command(subcommand)]
        command: DpopKeyCommand,
    },
}

#[derive(Debug, Subcommand)]
enum DpopKeyCommand {
    /// Generate a private P-256 DPoP holder JWK without printing private material.
    Generate(DpopKeyGenerateArgs),
}

#[derive(Debug, Subcommand)]
enum PqcCommand {
    /// Check compiled feature status and ML-DSA sign/verify availability.
    Preflight,
    /// Manage ML-DSA signing keys for the experimental PQC backend.
    Key {
        #[command(subcommand)]
        command: PqcKeyCommand,
    },
}

#[derive(Debug, Subcommand)]
enum PqcKeyCommand {
    /// Generate an ML-DSA private AKP JWK and optional public JWKS.
    Generate(PqcKeyGenerateArgs),
    /// Inspect one ML-DSA AKP key or JWKS without printing private material.
    Inspect(InspectFileArgs),
    /// Rotate a file-backed ML-DSA private AKP JWK and stage overlap JWKS.
    Rotate(PqcKeyRotateArgs),
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Verify a compact JWT against a public JWKS.
    Verify(TokenVerifyArgs),
}

#[derive(Debug, Args)]
struct InspectFileArgs {
    /// Path to a public JWKS or public JWK JSON file.
    #[arg(long, value_name = "PATH")]
    file: PathBuf,
}

#[derive(Debug, Args)]
struct RotateArgs {
    /// Current RSA private JWK file. Defaults to OBO_STS_KEY_FILE or ./secrets/obo_sts_private_key.json.
    #[arg(long, value_name = "PATH")]
    key_file: Option<PathBuf>,
    /// Public overlap JWKS file. Defaults to OBO_STS_EXTRA_JWKS_FILE or a sibling retiring JWKS file.
    #[arg(long, value_name = "PATH")]
    extra_jwks_file: Option<PathBuf>,
    /// Validate the rotation plan without writing files or generating replacement key material.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct DpopKeyGenerateArgs {
    /// Output path for the private DPoP holder JWK. The file must not already exist.
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
}

#[derive(Debug, Args)]
struct PqcKeyGenerateArgs {
    /// ML-DSA JOSE algorithm: ML-DSA-44, ML-DSA-65, or ML-DSA-87.
    #[arg(long, default_value = "ML-DSA-65")]
    alg: String,
    /// Optional key id. Defaults to the RFC 9964 AKP thumbprint.
    #[arg(long)]
    kid: Option<String>,
    /// Output path for the private AKP JWK. The file must not already exist unless --force is used.
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// Optional output path for the public JWKS.
    #[arg(long, value_name = "PATH")]
    public_jwks_out: Option<PathBuf>,
    /// Replace existing output files.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct PqcKeyRotateArgs {
    /// Current ML-DSA private AKP JWK file.
    #[arg(long, value_name = "PATH")]
    key_file: PathBuf,
    /// Public overlap JWKS file.
    #[arg(long, value_name = "PATH")]
    extra_jwks_file: PathBuf,
    /// Optional replacement key id. Defaults to the RFC 9964 AKP thumbprint.
    #[arg(long)]
    kid: Option<String>,
    /// Validate the rotation plan without writing files or generating replacement key material.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct TokenVerifyArgs {
    /// File containing the compact JWT to verify. The token is never printed.
    #[arg(long, value_name = "PATH")]
    token_file: PathBuf,
    /// Public JWKS file used to verify the compact JWT.
    #[arg(long, value_name = "PATH", conflicts_with = "jwks_url")]
    jwks_file: Option<PathBuf>,
    /// Public JWKS URL used to verify the compact JWT.
    #[arg(long, value_name = "URL", conflicts_with = "jwks_file")]
    jwks_url: Option<String>,
    /// Output style. All styles redact the compact token.
    #[arg(long, value_enum, default_value = "redacted")]
    output: ExchangeOutputFormat,
}

#[derive(Debug, Args)]
struct ExchangeArgs {
    /// STS issuer/base URL; the token endpoint is derived by appending /token.
    #[arg(long, value_name = "URL", conflicts_with = "token_endpoint")]
    sts_url: Option<String>,
    /// Exact token endpoint URL to call instead of deriving from --sts-url.
    #[arg(long, value_name = "URL", conflicts_with = "sts_url")]
    token_endpoint: Option<String>,
    /// File containing the subject token. The token is never printed by default.
    #[arg(long, value_name = "PATH")]
    subject_token_file: PathBuf,
    /// Subject token type URN.
    #[arg(long, default_value = ACCESS_TOKEN_TYPE)]
    subject_token_type: String,
    /// File containing the actor token for delegation mode.
    #[arg(long, value_name = "PATH")]
    actor_token_file: Option<PathBuf>,
    /// Actor token type URN. Sent only when --actor-token-file is present.
    #[arg(long, default_value = JWT_TOKEN_TYPE)]
    actor_token_type: String,
    /// File containing a private_key_jwt client assertion.
    #[arg(long, value_name = "PATH")]
    client_assertion_file: Option<PathBuf>,
    /// Client assertion type URN. Sent only when --client-assertion-file is present.
    #[arg(long, default_value = CLIENT_ASSERTION_TYPE)]
    client_assertion_type: String,
    /// Optional OAuth client_id to send alongside a client assertion.
    #[arg(long)]
    client_id: Option<String>,
    /// Target audience. May be repeated.
    #[arg(long, value_name = "AUDIENCE")]
    audience: Vec<String>,
    /// Target resource URI. May be repeated.
    #[arg(long, value_name = "URI")]
    resource: Vec<String>,
    /// Requested downscoped scope string.
    #[arg(long)]
    scope: Option<String>,
    /// Requested token type URN.
    #[arg(long)]
    requested_token_type: Option<String>,
    /// File containing a precomputed DPoP proof JWT to send in the DPoP header.
    #[arg(long, value_name = "PATH", conflicts_with = "dpop_key_file")]
    dpop_proof_file: Option<PathBuf>,
    /// Private DPoP holder JWK used to generate a fresh token-endpoint proof.
    #[arg(long, value_name = "PATH", conflicts_with = "dpop_proof_file")]
    dpop_key_file: Option<PathBuf>,
    /// Public JWKS file used to verify the minted JWT before printing claims.
    #[arg(long, value_name = "PATH", conflicts_with = "jwks_url")]
    jwks_file: Option<PathBuf>,
    /// Public JWKS URL used to verify the minted JWT before printing claims.
    #[arg(long, value_name = "URL", conflicts_with = "jwks_file")]
    jwks_url: Option<String>,
    /// Output style. All styles redact submitted tokens by default.
    #[arg(long, value_enum, default_value = "redacted")]
    output: ExchangeOutputFormat,
    /// Print the minted access token. This is intentionally off by default.
    #[arg(long)]
    print_token: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ExchangeOutputFormat {
    Redacted,
    Claims,
    Json,
}

#[derive(Debug)]
struct CliError {
    code: i32,
    message: String,
}

impl CliError {
    fn usage(message: impl Into<String>) -> Self {
        Self { code: 2, message: message.into() }
    }

    fn runtime(message: impl Into<String>) -> Self {
        Self { code: 1, message: message.into() }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl From<sts_http::BootstrapError> for CliError {
    fn from(value: sts_http::BootstrapError) -> Self {
        Self::runtime(value.to_string())
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(output) => print!("{output}"),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(err.code);
        }
    }
}

async fn run(cli: Cli) -> Result<String, CliError> {
    match cli.command {
        Command::Serve => {
            sts_http::serve_from_env().await?;
            Ok(String::new())
        }
        Command::BootstrapCheck => {
            sts_http::bootstrap_check_from_env().await?;
            Ok("bootstrap_status=ok\n".to_string())
        }
        Command::Smoke(args) => run_smoke(args).await,
        Command::Canary { command } => match command {
            CanaryCommand::CheckConfig => Ok(render_canary_config_status_from_env()),
        },
        Command::Jwks { command } => match command {
            JwksCommand::Inspect(args) => inspect_file(&args.file, InspectMode::Jwks),
        },
        Command::Key { command } => match command {
            KeyCommand::Inspect(args) => inspect_file(&args.file, InspectMode::SingleKey),
            KeyCommand::Rotate(args) => rotate_signing_key(args),
        },
        Command::Dpop { command } => match command {
            DpopCommand::Key { command } => match command {
                DpopKeyCommand::Generate(args) => generate_dpop_key(args),
            },
        },
        Command::Pqc { command } => match command {
            PqcCommand::Preflight => run_pqc_preflight(),
            PqcCommand::Key { command } => match command {
                PqcKeyCommand::Generate(args) => generate_pqc_key(args),
                PqcKeyCommand::Inspect(args) => inspect_pqc_key(&args.file),
                PqcKeyCommand::Rotate(args) => rotate_pqc_key(args),
            },
        },
        Command::Token { command } => match command {
            TokenCommand::Verify(args) => verify_token(args).await,
        },
        Command::Exchange(args) => run_exchange(*args).await,
    }
}

async fn run_smoke(args: SmokeArgs) -> Result<String, CliError> {
    if !args.allow_network && std::env::var_os("IDP_JWKS_FILE").is_none() {
        return Err(CliError::usage(
            "offline smoke requires IDP_JWKS_FILE; pass --allow-network to allow live IdP JWKS retrieval",
        ));
    }
    sts_http::bootstrap_check_from_env().await?;
    let network = if args.allow_network { "allowed" } else { "disabled" };
    Ok(format!("smoke_status=ok\nnetwork={network}\n"))
}

fn generate_dpop_key(args: DpopKeyGenerateArgs) -> Result<String, CliError> {
    let generated = DpopHolderKey::generate_private_jwk()
        .map_err(|err| CliError::runtime(format!("failed to generate DPoP holder key: {err}")))?;
    write_new_secret_text(&args.out, &generated.private_jwk_json, 0o600)?;
    Ok(format!(
        "dpop_key_status=generated\nprivate_key_file={}\nprivate_key_mode=0600\nalg=ES256\ncrv=P-256\njkt_sha256_prefix={}\n",
        sanitize_path(&args.out),
        sha256_hex_prefix(&generated.public_jkt),
    ))
}

fn run_pqc_preflight() -> Result<String, CliError> {
    let selected_alg = std::env::var("STS_SIGNING_ALG")
        .ok()
        .map(|value| sanitize(value.trim()))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("{DEFAULT_STS_SIGNING_ALG}(default)"));
    let mut lines = vec![
        "pqc_preflight_status=ok".to_string(),
        format!("selected_sts_signing_alg={selected_alg}"),
    ];

    match sts_jose::openssl_version_text() {
        Some(version) => {
            lines.push("pqc_openssl_feature_enabled=true".to_string());
            lines.push(format!("openssl_version={}", sanitize(&version)));
        }
        None => {
            lines.push("pqc_openssl_feature_enabled=false".to_string());
            lines.push("openssl_version=not_compiled".to_string());
            lines.push("mldsa_sign_verify=not_compiled".to_string());
            lines.push(String::new());
            return Ok(lines.join("\n"));
        }
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        for (algorithm, seed) in [
            (sts_jose::MlDsaAlgorithm::MlDsa44, [44_u8; 32]),
            (sts_jose::MlDsaAlgorithm::MlDsa65, [65_u8; 32]),
            (sts_jose::MlDsaAlgorithm::MlDsa87, [87_u8; 32]),
        ] {
            let result = (|| -> Result<(), String> {
                let signer = sts_jose::MlDsaJoseSigner::from_seed_for_tests(
                    algorithm,
                    seed,
                    "pqc-preflight",
                )
                .map_err(|err| sanitize_oauth_text(&err.to_string()))?;
                let token = signer
                    .sign_json_claims(&serde_json::json!({
                        "iss": "urn:qumint-sts:pqc-preflight",
                        "sub": "preflight",
                        "aud": "urn:qumint-sts:pqc-preflight",
                        "iat": 1,
                        "exp": 2
                    }))
                    .map_err(|err| sanitize_oauth_text(&err.to_string()))?;
                verify_claims_against_jwks_with_header::<serde_json::Value>(
                    &token,
                    &signer.public_jwks(),
                )
                .map_err(|err| sanitize_oauth_text(&err.to_string()))?;
                Ok(())
            })();
            match result {
                Ok(()) => lines.push(format!("{}_sign_verify=ok", algorithm.jose_alg())),
                Err(err) => {
                    lines.push(format!("{}_sign_verify=fail", algorithm.jose_alg()));
                    return Err(CliError::runtime(format!(
                        "PQC preflight failed for {}: {err}",
                        algorithm.jose_alg()
                    )));
                }
            }
        }
    }

    lines.push(String::new());
    Ok(lines.join("\n"))
}

#[cfg(feature = "pqc-openssl-unstable")]
fn parse_mldsa_algorithm(value: &str) -> Result<MlDsaAlgorithm, CliError> {
    MlDsaAlgorithm::from_jose_alg(value)
        .or_else(|| MlDsaAlgorithm::from_selector(value))
        .ok_or_else(|| CliError::usage("PQC algorithm must be ML-DSA-44, ML-DSA-65, or ML-DSA-87"))
}

fn generate_pqc_key(args: PqcKeyGenerateArgs) -> Result<String, CliError> {
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        let _ = args;
        Err(CliError::runtime("pqc key generate requires the pqc-openssl-unstable feature"))
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        let algorithm = parse_mldsa_algorithm(&args.alg)?;
        let generated = MlDsaJoseSigner::generate_private_jwk(algorithm, args.kid.as_deref())
            .map_err(|err| CliError::runtime(format!("failed to generate ML-DSA key: {err}")))?;
        write_secret_text(&args.out, &generated.private_jwk_json, 0o600, args.force)?;
        if let Some(path) = &args.public_jwks_out {
            atomic_write_json_if_allowed(
                path,
                &JwksDocument::new(vec![generated.public_jwk.clone()]),
                0o644,
                args.force,
            )?;
        }
        Ok(format!(
            "pqc_key_status=generated\nprivate_key_file={}\nprivate_key_mode=0600\nalg={}\nkty=AKP\nkid={}\npublic_key_sha256_prefix={}\npublic_jwks_file={}\n",
            sanitize_path(&args.out),
            generated.public_jwk.alg,
            sanitize(&generated.public_jwk.kid),
            akp_public_sha256_prefix(&generated.public_jwk)?,
            args.public_jwks_out
                .as_deref()
                .map(sanitize_path)
                .unwrap_or_else(|| "(not-written)".to_string()),
        ))
    }
}

fn inspect_pqc_key(path: &Path) -> Result<String, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::runtime(format!("failed to read PQC key file {}: {err}", sanitize_path(path)))
    })?;
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|err| CliError::usage(format!("PQC key file is invalid JSON: {err}")))?;
    if value.get("priv").is_some() {
        return inspect_pqc_private_key(&raw);
    }
    let keys = normalize_jwks_value(&value)?;
    let inspected = inspect_public_keys(&keys)?;
    Ok(render_inspection(&inspected, InspectMode::Jwks))
}

fn inspect_pqc_private_key(raw: &str) -> Result<String, CliError> {
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        let _ = raw;
        Err(CliError::runtime(
            "pqc key inspect for private AKP JWK requires the pqc-openssl-unstable feature",
        ))
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        let value: serde_json::Value = serde_json::from_str(raw)
            .map_err(|err| CliError::usage(format!("PQC private key JSON is invalid: {err}")))?;
        let alg = value
            .get("alg")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CliError::usage("PQC private key missing alg"))?;
        let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
            &sts_jose::BackendSelection::parse(alg),
            raw,
            "",
        )
        .map_err(|err| CliError::usage(format!("PQC private key is invalid: {err}")))?;
        let public = signer.public_jwks().keys[0].clone();
        Ok(format!(
            "pqc_key_status=private-valid\nalg={}\nkty=AKP\nkid={}\npublic_key_bytes={}\npublic_key_sha256_prefix={}\nprivate_material=redacted\n",
            public.alg,
            sanitize(&public.kid),
            akp_public_bytes(&public)?,
            akp_public_sha256_prefix(&public)?,
        ))
    }
}

fn rotate_pqc_key(args: PqcKeyRotateArgs) -> Result<String, CliError> {
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        let _ = args;
        Err(CliError::runtime("pqc key rotate requires the pqc-openssl-unstable feature"))
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        let current = load_current_pqc_signing_key(&args.key_file)?;
        let overlap = load_existing_overlap(&args.extra_jwks_file)?;
        if args.dry_run {
            return Ok(format!(
                "pqc_rotate_status=dry_run\ncurrent_kid={}\ncurrent_alg={}\nwould_stage_kid={}\nwould_overlap_keys={}\nprivate_key_file={}\noverlap_jwks_file={}\nrestart_required=true\n",
                sanitize(&current.kid),
                current.alg,
                sanitize(&current.kid),
                overlap.iter().filter(|key| key.kid != current.kid).count() + 1,
                sanitize_path(&args.key_file),
                sanitize_path(&args.extra_jwks_file),
            ));
        }

        let _lock = RotationLock::acquire(&args.key_file)?;
        let algorithm = parse_mldsa_algorithm(&current.alg)?;
        let generated = MlDsaJoseSigner::generate_private_jwk(algorithm, args.kid.as_deref())
            .map_err(|err| {
                CliError::runtime(format!("failed to generate replacement ML-DSA key: {err}"))
            })?;
        let mut retained = vec![current.clone()];
        for key in overlap {
            if key.kid != current.kid && key.kid != generated.public_jwk.kid {
                retained.push(key);
            }
        }
        atomic_write_json(&args.extra_jwks_file, &JwksDocument::new(retained), 0o644)?;
        atomic_write_text(&args.key_file, &generated.private_jwk_json, 0o600)?;
        Ok(format!(
            "pqc_rotate_status=rotated\nold_kid={}\nnew_kid={}\nalg={}\nprivate_key_file={}\nprivate_key_mode=0600\noverlap_jwks_file={}\nrestart_required=true\n",
            sanitize(&current.kid),
            sanitize(&generated.public_jwk.kid),
            generated.public_jwk.alg,
            sanitize_path(&args.key_file),
            sanitize_path(&args.extra_jwks_file),
        ))
    }
}

fn render_canary_config_status_from_env() -> String {
    let present = |key: &str| std::env::var_os(key).is_some_and(|value| !value.is_empty());
    render_canary_config_status(present)
}

fn render_canary_config_status<F>(present: F) -> String
where
    F: Fn(&str) -> bool,
{
    let mut missing = Vec::new();
    for name in [
        "CANARY_STS_BASE_URL",
        "CANARY_IDP_ISSUER",
        "CANARY_EXPECTED_SUBJECT_AUD",
        "CANARY_TARGET_AUDIENCE",
        "CANARY_TARGET_SCOPE",
        "CANARY_ACTOR_ID",
    ] {
        if !present(name) {
            missing.push(name.to_string());
        }
    }
    if !present("CANARY_SUBJECT_TOKEN") && !present("CANARY_SUBJECT_TOKEN_FILE") {
        missing.push("CANARY_SUBJECT_TOKEN or CANARY_SUBJECT_TOKEN_FILE".to_string());
    }
    if !present("CANARY_ACTOR_PRIVATE_JWK") && !present("CANARY_ACTOR_PRIVATE_JWK_FILE") {
        missing.push("CANARY_ACTOR_PRIVATE_JWK or CANARY_ACTOR_PRIVATE_JWK_FILE".to_string());
    }

    if missing.is_empty() {
        "canary_status=configured\nnetwork=disabled\n".to_string()
    } else {
        format!("canary_status=not_configured\nmissing={}\n", missing.join(","))
    }
}

#[cfg(test)]
mod tests;
