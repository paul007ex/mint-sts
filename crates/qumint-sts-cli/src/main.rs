#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
#[cfg(test)]
use sts_jose::{PublicJwk, RsaJoseSigner};

mod commands;
mod exchange;
mod keys;
mod render;
mod util;

#[allow(unused_imports)]
pub(crate) use commands::{
    generate_dpop_key, generate_pqc_key, inspect_pqc_key, render_canary_config_status,
    render_canary_config_status_from_env, rotate_pqc_key, run_pqc_preflight, run_smoke,
};
#[allow(unused_imports)]
pub(crate) use exchange::{run_exchange, verify_token};
#[allow(unused_imports)]
pub(crate) use keys::{
    InspectMode, akp_public_bytes, akp_public_sha256_prefix, inspect_file, inspect_public_keys,
    load_current_pqc_signing_key, load_existing_overlap, normalize_jwks_value, render_inspection,
    rotate_signing_key,
};
#[allow(unused_imports)]
pub(crate) use util::*;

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

#[cfg(test)]
mod tests;
