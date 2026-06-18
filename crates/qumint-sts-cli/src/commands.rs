#![forbid(unsafe_code)]

use sts_dpop::DpopHolderKey;

use crate::exchange::write_new_secret_text;
use crate::util::{sanitize_path, sha256_hex_prefix};
use crate::{CliError, DpopKeyGenerateArgs, SmokeArgs};

mod canary;
mod pqc;

pub(crate) use canary::{render_canary_config_status, render_canary_config_status_from_env};
pub(crate) use pqc::{generate_pqc_key, inspect_pqc_key, rotate_pqc_key, run_pqc_preflight};

pub(crate) async fn run_smoke(args: SmokeArgs) -> Result<String, CliError> {
    if !args.allow_network && std::env::var_os("IDP_JWKS_FILE").is_none() {
        return Err(CliError::usage(
            "offline smoke requires IDP_JWKS_FILE; pass --allow-network to allow live IdP JWKS retrieval",
        ));
    }
    sts_http::bootstrap_check_from_env().await?;
    let network = if args.allow_network { "allowed" } else { "disabled" };
    Ok(format!("smoke_status=ok\nnetwork={network}\n"))
}

pub(crate) fn generate_dpop_key(args: DpopKeyGenerateArgs) -> Result<String, CliError> {
    let generated = DpopHolderKey::generate_private_jwk()
        .map_err(|err| CliError::runtime(format!("failed to generate DPoP holder key: {err}")))?;
    write_new_secret_text(&args.out, &generated.private_jwk_json, 0o600)?;
    Ok(format!(
        "dpop_key_status=generated\nprivate_key_file={}\nprivate_key_mode=0600\nalg=ES256\ncrv=P-256\njkt_sha256_prefix={}\n",
        sanitize_path(&args.out),
        sha256_hex_prefix(&generated.public_jkt),
    ))
}
