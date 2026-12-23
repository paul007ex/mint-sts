use super::*;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use sts_dpop::DpopHolderKey;
use sts_jose::{JoseSigner, JwksDocument};
#[cfg(feature = "pqc-openssl-unstable")]
use sts_jose::{MlDsaAlgorithm, MlDsaJoseSigner};

use crate::exchange::{resolve_token_endpoint, unix_timestamp_now};
use crate::keys::{InspectMode, inspect_json};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[test]
fn parser_accepts_explicit_jwks_inspect_command() -> TestResult {
    let cli = Cli::try_parse_from(["mint-sts-cli", "jwks", "inspect", "--file", "jwks.json"])?;

    assert!(matches!(
        cli.command,
        Command::Jwks { command: JwksCommand::Inspect(ref args) } if args.file.as_path() == Path::new("jwks.json")
    ));
    Ok(())
}

#[test]
fn parser_accepts_explicit_key_rotate_command() -> TestResult {
    let cli = Cli::try_parse_from([
        "mint-sts-cli",
        "key",
        "rotate",
        "--key-file",
        "sts-key.json",
        "--extra-jwks-file",
        "retiring.json",
        "--dry-run",
    ])?;

    assert!(matches!(
        cli.command,
        Command::Key { command: KeyCommand::Rotate(ref args) }
            if args.key_file == Some(PathBuf::from("sts-key.json"))
                && args.extra_jwks_file == Some(PathBuf::from("retiring.json"))
                && args.dry_run
    ));
    Ok(())
}

#[test]
fn parser_accepts_dpop_key_generate_command() -> TestResult {
    let cli =
        Cli::try_parse_from(["mint-sts-cli", "dpop", "key", "generate", "--out", "dpop.json"])?;

    assert!(matches!(
        cli.command,
        Command::Dpop {
            command: DpopCommand::Key { command: DpopKeyCommand::Generate(ref args) }
        } if args.out.as_path() == Path::new("dpop.json")
    ));
    Ok(())
}

#[test]
fn parser_accepts_pqc_preflight_command() -> TestResult {
    let cli = Cli::try_parse_from(["mint-sts-cli", "pqc", "preflight"])?;
    assert!(matches!(cli.command, Command::Pqc { command: PqcCommand::Preflight }));
    Ok(())
}

#[test]
fn top_level_help_hides_pqc_command() {
    let help = Cli::command().render_long_help().to_string();
    assert!(!help.contains("pqc"), "top-level help must not advertise hidden commands");
}

#[test]
fn parser_accepts_pqc_key_generate_command() -> TestResult {
    let cli = Cli::try_parse_from([
        "mint-sts-cli",
        "pqc",
        "key",
        "generate",
        "--alg",
        "ML-DSA-87",
        "--kid",
        "ml-key",
        "--out",
        "mldsa-private.json",
        "--public-jwks-out",
        "mldsa-public.jwks.json",
    ])?;
    assert!(matches!(
        cli.command,
        Command::Pqc {
            command: PqcCommand::Key { command: PqcKeyCommand::Generate(ref args) }
        } if args.alg == "ML-DSA-87"
            && args.kid.as_deref() == Some("ml-key")
            && args.out.as_path() == Path::new("mldsa-private.json")
            && args.public_jwks_out.as_deref() == Some(Path::new("mldsa-public.jwks.json"))
    ));
    Ok(())
}

#[test]
fn parser_defaults_to_mldsa87_and_rejects_other_key_algorithms() -> TestResult {
    let args = ["mint-sts-cli", "pqc", "key", "generate", "--out", "mldsa-private.json"];
    let cli = Cli::try_parse_from(args)?;
    assert!(matches!(
        cli.command,
        Command::Pqc {
            command: PqcCommand::Key { command: PqcKeyCommand::Generate(ref args) }
        } if args.alg == "ML-DSA-87" && args.alg == DEFAULT_STS_SIGNING_ALG
    ));
    for alg in ["ML-DSA-44", "ML-DSA-65", "mldsa87", "ml-dsa-87", "ML-DSA-87 ", "RS256", ""] {
        assert!(Cli::try_parse_from(args.into_iter().chain(["--alg", alg])).is_err(), "{alg:?}");
    }
    Ok(())
}

#[test]
fn parser_accepts_pqc_key_rotate_command() -> TestResult {
    let cli = Cli::try_parse_from([
        "mint-sts-cli",
        "pqc",
        "key",
        "rotate",
        "--key-file",
        "mldsa-private.json",
        "--extra-jwks-file",
        "mldsa-retiring.jwks.json",
        "--kid",
        "new-ml-key",
        "--dry-run",
    ])?;
    assert!(matches!(
        cli.command,
        Command::Pqc {
            command: PqcCommand::Key { command: PqcKeyCommand::Rotate(ref args) }
        } if args.key_file.as_path() == Path::new("mldsa-private.json")
            && args.extra_jwks_file.as_path() == Path::new("mldsa-retiring.jwks.json")
            && args.kid.as_deref() == Some("new-ml-key")
            && args.dry_run
    ));
    Ok(())
}

#[test]
fn parser_accepts_token_verify_command() -> TestResult {
    let cli = Cli::try_parse_from([
        "mint-sts-cli",
        "token",
        "verify",
        "--token-file",
        "token.jwt",
        "--jwks-file",
        "jwks.json",
    ])?;
    assert!(matches!(
        cli.command,
        Command::Token { command: TokenCommand::Verify(ref args) }
            if args.token_file.as_path() == Path::new("token.jwt")
                && args.jwks_file.as_deref() == Some(Path::new("jwks.json"))
    ));
    Ok(())
}

#[test]
fn pqc_preflight_validates_explicit_signing_algorithms() -> TestResult {
    for alg in ["ML-DSA-44", "ML-DSA-65", "mldsa87", "ml-dsa-87", "rs256", "", " "] {
        let err = run_pqc_preflight(Ok(alg.to_string())).unwrap_err();
        assert!(err.message.contains("STS_SIGNING_ALG"));
    }
    let classical = run_pqc_preflight(Ok("RS256".to_string()))?;
    assert!(classical.contains("selected_sts_signing_alg=RS256"));
    assert_eq!(
        run_pqc_preflight(Ok("ML-DSA-87".to_string())).is_ok(),
        cfg!(feature = "pqc-openssl-unstable")
    );
    Ok(())
}

#[cfg(not(feature = "pqc-openssl-unstable"))]
#[test]
fn pqc_preflight_reports_not_compiled_without_feature() -> TestResult {
    let output = run_pqc_preflight(Err(std::env::VarError::NotPresent))?;
    assert!(output.contains("pqc_preflight_status=ok"));
    assert!(output.contains("selected_sts_signing_alg=unset"));
    assert!(output.contains("pqc_openssl_feature_enabled=false"));
    assert!(output.contains("openssl_version=not_compiled"));
    assert!(output.contains("mldsa_sign_verify=not_compiled"));
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn pqc_preflight_reports_openssl_mldsa_readiness() -> TestResult {
    let output = run_pqc_preflight(Err(std::env::VarError::NotPresent))?;
    assert!(output.contains("pqc_preflight_status=ok"));
    assert!(output.contains("selected_sts_signing_alg=unset"));
    assert!(output.contains("pqc_openssl_feature_enabled=true"));
    assert!(output.contains("openssl_version=OpenSSL"));
    assert!(!output.contains("ML-DSA-44"));
    assert!(!output.contains("ML-DSA-65"));
    assert!(output.contains("ML-DSA-87_sign_verify=ok"));
    assert!(!output.contains("eyJ"));
    assert!(!output.contains("priv"));
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn pqc_key_generate_and_inspect_do_not_print_private_material() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-pqc-key")?;
    let private_file = dir.join("mldsa-private.json");
    let public_file = dir.join("mldsa-public.jwks.json");
    let output = generate_pqc_key(PqcKeyGenerateArgs {
        alg: "ML-DSA-87".to_string(),
        kid: Some("ml-key".to_string()),
        out: private_file.clone(),
        public_jwks_out: Some(public_file.clone()),
        force: false,
    })?;

    assert!(output.contains("pqc_key_status=generated"));
    assert!(output.contains("alg=ML-DSA-87"));
    assert!(output.contains("kid=ml-key"));
    assert!(!output.contains("\"priv\""));
    assert!(fs::read_to_string(&private_file)?.contains("\"priv\""));
    let public = fs::read_to_string(&public_file)?;
    assert!(public.contains("\"pub\""));
    assert!(!public.contains("\"priv\""));

    let private_inspect = inspect_pqc_key(&private_file)?;
    assert!(private_inspect.contains("pqc_key_status=private-valid"));
    assert!(private_inspect.contains("private_material=redacted"));
    assert!(!private_inspect.contains("\"priv\""));

    let public_inspect = inspect_pqc_key(&public_file)?;
    assert!(public_inspect.contains("jwks_status=public"));
    assert!(public_inspect.contains("key[0].kty=AKP"));
    assert!(public_inspect.contains("key[0].alg=ML-DSA-87"));
    assert!(public_inspect.contains("key[0].akp_public_bytes=2592"));

    let err = generate_pqc_key(PqcKeyGenerateArgs {
        alg: "ML-DSA-87".to_string(),
        kid: Some("ml-key".to_string()),
        out: private_file,
        public_jwks_out: None,
        force: false,
    })
    .unwrap_err();
    assert!(err.message.contains("failed to create secret file"));
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn pqc_key_generation_and_rotation_reject_lower_algorithms_without_writes() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-pqc-reject-lower")?;
    let key_file = dir.join("private.json");
    let overlap_file = dir.join("retiring.jwks.json");
    for alg in ["ML-DSA-44", "ML-DSA-65"] {
        let input = serde_json::json!({
            "kty": "AKP", "alg": alg, "priv": "unused", "pub": "unused"
        })
        .to_string();
        fs::write(&key_file, &input)?;
        let err = generate_pqc_key(PqcKeyGenerateArgs {
            alg: alg.to_string(),
            kid: None,
            out: key_file.clone(),
            public_jwks_out: Some(overlap_file.clone()),
            force: true,
        })
        .unwrap_err();
        assert!(err.message.contains("ML-DSA-87"));
        for dry_run in [true, false] {
            let err = rotate_pqc_key(PqcKeyRotateArgs {
                key_file: key_file.clone(),
                extra_jwks_file: overlap_file.clone(),
                kid: None,
                dry_run,
            })
            .unwrap_err();
            assert!(err.message.contains("ML-DSA-87"));
        }
        assert_eq!(fs::read_to_string(&key_file)?, input);
        assert!(!overlap_file.exists());
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn pqc_key_rotate_dry_run_validates_without_writing_files() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-pqc-rotate-dry-run")?;
    let key_file = dir.join("sts_mldsa_private.json");
    let overlap_file = dir.join("sts_mldsa_retiring.jwks.json");
    let (old_private, _) = mldsa_private_jwk_with_kid("old-ml-kid")?;
    fs::write(&key_file, &old_private)?;

    let output = run(Cli {
        command: Command::Pqc {
            command: PqcCommand::Key {
                command: PqcKeyCommand::Rotate(PqcKeyRotateArgs {
                    key_file: key_file.clone(),
                    extra_jwks_file: overlap_file.clone(),
                    kid: Some("new-ml-kid".to_string()),
                    dry_run: true,
                }),
            },
        },
    })
    .await?;

    assert!(output.contains("pqc_rotate_status=dry_run"));
    assert!(output.contains("current_kid=old-ml-kid"));
    assert!(output.contains("current_alg=ML-DSA-87"));
    assert!(output.contains("would_overlap_keys=1"));
    assert_eq!(fs::read_to_string(&key_file)?, old_private);
    assert!(!overlap_file.exists());
    assert!(!output.contains("\"priv\""));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn pqc_key_rotate_stages_old_public_key_before_replacing_private_key() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-pqc-rotate-success")?;
    let key_file = dir.join("sts_mldsa_private.json");
    let overlap_file = dir.join("sts_mldsa_retiring.jwks.json");
    let (old_private, old_public) = mldsa_private_jwk_with_kid("old-ml-kid")?;
    let (_, older_public) = mldsa_private_jwk_with_kid("older-ml-kid")?;
    fs::write(&key_file, old_private)?;
    write_jwks(&overlap_file, vec![older_public.clone()])?;

    let output = run(Cli {
        command: Command::Pqc {
            command: PqcCommand::Key {
                command: PqcKeyCommand::Rotate(PqcKeyRotateArgs {
                    key_file: key_file.clone(),
                    extra_jwks_file: overlap_file.clone(),
                    kid: Some("new-ml-kid".to_string()),
                    dry_run: false,
                }),
            },
        },
    })
    .await?;

    assert!(output.contains("pqc_rotate_status=rotated"));
    assert!(output.contains("old_kid=old-ml-kid"));
    assert!(output.contains("new_kid=new-ml-kid"));
    assert!(output.contains("private_key_mode=0600"));
    assert!(!output.contains("\"priv\""));

    let new_private = fs::read_to_string(&key_file)?;
    let new_value: serde_json::Value = serde_json::from_str(&new_private)?;
    assert_eq!(new_value.get("kid").and_then(serde_json::Value::as_str), Some("new-ml-kid"));
    assert_eq!(new_value.get("kty").and_then(serde_json::Value::as_str), Some("AKP"));
    assert_eq!(new_value.get("alg").and_then(serde_json::Value::as_str), Some("ML-DSA-87"));
    assert!(new_value.get("priv").is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&key_file)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&overlap_file)?.permissions().mode() & 0o777, 0o644);
    }

    let overlap = read_jwks(&overlap_file)?;
    let kids: BTreeSet<String> = overlap.keys.iter().map(|key| key.kid.clone()).collect();
    assert_eq!(kids, BTreeSet::from(["older-ml-kid".to_string(), "old-ml-kid".to_string()]));
    let staged_old = overlap.keys.iter().find(|key| key.kid == "old-ml-kid").ok_or("old key")?;
    assert_eq!(staged_old, &old_public);
    let raw_overlap = fs::read_to_string(&overlap_file)?;
    assert!(!raw_overlap.contains("\"priv\""));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn pqc_key_rotate_rejects_public_current_key_without_writing_overlap() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-pqc-rotate-public-current")?;
    let key_file = dir.join("sts_mldsa_public.json");
    let overlap_file = dir.join("sts_mldsa_retiring.jwks.json");
    let (_, old_public) = mldsa_private_jwk_with_kid("public-only-ml")?;
    fs::write(&key_file, serde_json::to_string(&old_public)?)?;

    let err = run(Cli {
        command: Command::Pqc {
            command: PqcCommand::Key {
                command: PqcKeyCommand::Rotate(PqcKeyRotateArgs {
                    key_file: key_file.clone(),
                    extra_jwks_file: overlap_file.clone(),
                    kid: None,
                    dry_run: false,
                }),
            },
        },
    })
    .await
    .expect_err("public key must fail");

    assert_eq!(err.code, 2);
    assert!(err.message.contains("must be an AKP private JWK"));
    assert!(!overlap_file.exists());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn token_verify_accepts_mldsa_akp_jwks_and_redacts_token() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-token-verify-mldsa")?;
    let token_file = dir.join("token.jwt");
    let jwks_file = dir.join("jwks.json");
    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa87, Some("sts-mldsa-kid"))?;
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &sts_jose::BackendSelection::parse("ML-DSA-87"),
        &generated.private_jwk_json,
        "",
    )?;
    let token = signer.sign_json_claims(&serde_json::json!({
        "iss": "http://127.0.0.1:8888/tenant1",
        "sub": "user@example.com",
        "aud": "api://chat-mcp",
        "scope": "chat.read",
        "act": {"sub": "chat-mcp"},
        "iat": 1_000,
        "exp": 2_000,
        "jti": "minted-jti-secret"
    }))?;
    fs::write(&token_file, &token)?;
    write_jwks(&jwks_file, signer.public_jwks().keys)?;

    let output = verify_token(TokenVerifyArgs {
        token_file,
        jwks_file: Some(jwks_file),
        jwks_url: None,
        output: ExchangeOutputFormat::Redacted,
    })
    .await?;
    assert!(output.contains("token_verify_status=ok"));
    assert!(output.contains("jwt_signature_verified=true"));
    assert!(output.contains("jwt_header_alg=ML-DSA-87"));
    assert!(output.contains("claims.act_sub=chat-mcp"));
    assert!(!output.contains(&token));
    assert!(!output.contains("minted-jti-secret"));
    Ok(())
}

#[test]
fn parser_accepts_exchange_command() -> TestResult {
    let cli = Cli::try_parse_from([
        "mint-sts-cli",
        "exchange",
        "--sts-url",
        "http://127.0.0.1:8888/tenant1",
        "--subject-token-file",
        "subject.txt",
        "--actor-token-file",
        "actor.jwt",
        "--audience",
        "api://chat-mcp",
        "--resource",
        "https://chat.example/resource",
        "--scope",
        "chat.read",
        "--dpop-key-file",
        "dpop-private.json",
        "--dpop-htu",
        "https://sts.example.invalid/token",
        "--jwks-file",
        "jwks.json",
    ])?;

    assert!(matches!(
        cli.command,
        Command::Exchange(ref args)
            if args.sts_url.as_deref() == Some("http://127.0.0.1:8888/tenant1")
                && args.subject_token_file.as_path() == Path::new("subject.txt")
                && args.actor_token_file.as_deref() == Some(Path::new("actor.jwt"))
                && args.subject_token_type == ACCESS_TOKEN_TYPE
                && args.actor_token_type == JWT_TOKEN_TYPE
                && args.audience == vec!["api://chat-mcp"]
                && args.resource == vec!["https://chat.example/resource"]
                && args.scope.as_deref() == Some("chat.read")
                && args.dpop_key_file == Some(PathBuf::from("dpop-private.json"))
                && args.dpop_htu.as_deref() == Some("https://sts.example.invalid/token")
                && args.jwks_file == Some(PathBuf::from("jwks.json"))
                && args.output == ExchangeOutputFormat::Redacted
    ));
    Ok(())
}

#[test]
fn exchange_endpoint_derives_token_path_from_path_bearing_issuer() -> TestResult {
    let args = exchange_args(
        Some("http://127.0.0.1:8888/tenant1/".to_string()),
        None,
        PathBuf::from("subject.txt"),
        None,
    );

    assert_eq!(resolve_token_endpoint(&args)?, "http://127.0.0.1:8888/tenant1/token");
    Ok(())
}

#[tokio::test]
async fn exchange_posts_form_and_prints_verified_redacted_claims() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-exchange-success")?;
    let subject_file = dir.join("subject.txt");
    let actor_file = dir.join("actor.jwt");
    let dpop_file = dir.join("dpop.jwt");
    let jwks_file = dir.join("jwks.json");
    fs::write(&subject_file, "subject-token-secret\n")?;
    fs::write(&actor_file, "actor-token-secret\n")?;
    fs::write(&dpop_file, "dpop.proof.secret\n")?;

    let signer = RsaJoseSigner::generate_for_tests("sts-kid")?;
    write_jwks(&jwks_file, signer.public_jwks().keys)?;
    let minted_token = signer.sign_json_claims(&serde_json::json!({
        "iss": "http://127.0.0.1:8888/tenant1",
        "sub": "user@example.com",
        "aud": "api://chat-mcp",
        "scope": "chat.read",
        "act": {"sub": "chat-mcp"},
        "client_id": "chat-client",
        "iat": 1_000,
        "exp": 2_000,
        "jti": "minted-jti-secret"
    }))?;
    let (sts_url, captured, handle) = spawn_exchange_server(
        200,
        serde_json::json!({
            "access_token": minted_token,
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": "chat.read"
        })
        .to_string(),
    )?;

    let mut args = exchange_args(Some(sts_url), None, subject_file.clone(), Some(actor_file));
    args.audience = vec!["api://chat-mcp".to_string()];
    args.scope = Some("chat.read".to_string());
    args.dpop_proof_file = Some(dpop_file);
    args.jwks_file = Some(jwks_file);

    let output = run(Cli { command: Command::Exchange(Box::new(args)) }).await?;
    let request = captured.recv_timeout(Duration::from_secs(3))??;
    handle.join().map_err(|_| "server joined")?;

    assert!(request.request_line.starts_with("POST /token HTTP/1.1"));
    assert!(
        request
            .headers
            .to_ascii_lowercase()
            .contains("content-type: application/x-www-form-urlencoded")
    );
    assert!(request.headers.to_ascii_lowercase().contains("dpop: dpop.proof.secret"));

    let form = serde_urlencoded::from_bytes::<Vec<(String, String)>>(request.body.as_bytes())?;
    assert_eq!(form_value(&form, "grant_type"), Some(TOKEN_EXCHANGE_GRANT_TYPE));
    assert_eq!(form_value(&form, "subject_token"), Some("subject-token-secret"));
    assert_eq!(form_value(&form, "subject_token_type"), Some(ACCESS_TOKEN_TYPE));
    assert_eq!(form_value(&form, "actor_token"), Some("actor-token-secret"));
    assert_eq!(form_value(&form, "actor_token_type"), Some(JWT_TOKEN_TYPE));
    assert_eq!(form_value(&form, "audience"), Some("api://chat-mcp"));
    assert_eq!(form_value(&form, "scope"), Some("chat.read"));

    assert!(output.contains("exchange_status=ok"));
    assert!(output.contains("http_status=200"));
    assert!(output.contains("token_type=Bearer"));
    assert!(output.contains("jwt_signature_verified=true"));
    assert!(output.contains("jwt_verification_source=file"));
    assert!(output.contains("jwt_header_alg=RS256"));
    assert!(output.contains("jwt_header_kid=sts-kid"));
    assert!(output.contains("claims.iss=http://127.0.0.1:8888/tenant1"));
    assert!(output.contains("claims.aud=api://chat-mcp"));
    assert!(output.contains("claims.act_sub=chat-mcp"));
    assert!(output.contains("claims.sub_sha256_prefix="));
    assert!(output.contains("claims.jti_sha256_prefix="));
    assert!(output.contains("access_token_sha256_prefix="));
    assert!(!output.contains("subject-token-secret"));
    assert!(!output.contains("actor-token-secret"));
    assert!(!output.contains("dpop.proof.secret"));
    assert!(!output.contains("minted-jti-secret"));
    assert!(!output.contains("user@example.com"));
    assert!(!output.contains("eyJ"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn exchange_verifies_mldsa_akp_jwks_and_redacts_token() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-exchange-mldsa-success")?;
    let subject_file = dir.join("subject.txt");
    let actor_file = dir.join("actor.jwt");
    let jwks_file = dir.join("jwks.json");
    fs::write(&subject_file, "subject-token-secret\n")?;
    fs::write(&actor_file, "actor-token-secret\n")?;

    let signer = sts_jose::MlDsaJoseSigner::from_seed_for_tests(
        sts_jose::MlDsaAlgorithm::MlDsa87,
        [65_u8; 32],
        "sts-mldsa-kid",
    )?;
    write_jwks(&jwks_file, signer.public_jwks().keys)?;
    let minted_token = signer.sign_json_claims(&serde_json::json!({
        "iss": "http://127.0.0.1:8888/tenant1",
        "sub": "user@example.com",
        "aud": "api://pqc-vpn",
        "scope": "vpn.connect",
        "act": {"sub": "pqc-vpn-client"},
        "client_id": "pqc-vpn-client",
        "iat": 1_000,
        "exp": 2_000,
        "jti": "minted-pqc-jti-secret"
    }))?;
    let (sts_url, _captured, handle) = spawn_exchange_server(
        200,
        serde_json::json!({
            "access_token": minted_token,
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": "vpn.connect"
        })
        .to_string(),
    )?;

    let mut args = exchange_args(Some(sts_url), None, subject_file.clone(), Some(actor_file));
    args.audience = vec!["api://pqc-vpn".to_string()];
    args.scope = Some("vpn.connect".to_string());
    args.jwks_file = Some(jwks_file);

    let output = run(Cli { command: Command::Exchange(Box::new(args)) }).await?;
    handle.join().map_err(|_| "server joined")?;

    assert!(output.contains("exchange_status=ok"));
    assert!(output.contains("jwt_signature_verified=true"));
    assert!(output.contains("jwt_verification_source=file"));
    assert!(output.contains("jwt_header_alg=ML-DSA-87"));
    assert!(output.contains("jwt_header_kid=sts-mldsa-kid"));
    assert!(output.contains("claims.aud=api://pqc-vpn"));
    assert!(output.contains("claims.act_sub=pqc-vpn-client"));
    assert!(output.contains("access_token_sha256_prefix="));
    assert!(!output.contains("subject-token-secret"));
    assert!(!output.contains("actor-token-secret"));
    assert!(!output.contains("minted-pqc-jti-secret"));
    assert!(!output.contains("user@example.com"));
    assert!(!output.contains("eyJ"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn exchange_rejects_wrong_mldsa_akp_jwks_without_printing_token() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-exchange-mldsa-wrong-jwks")?;
    let subject_file = dir.join("subject.txt");
    let actor_file = dir.join("actor.jwt");
    let jwks_file = dir.join("jwks.json");
    fs::write(&subject_file, "subject-token-secret\n")?;
    fs::write(&actor_file, "actor-token-secret\n")?;

    let signer = sts_jose::MlDsaJoseSigner::from_seed_for_tests(
        sts_jose::MlDsaAlgorithm::MlDsa87,
        [66_u8; 32],
        "sts-mldsa-kid",
    )?;
    let wrong_signer = sts_jose::MlDsaJoseSigner::from_seed_for_tests(
        sts_jose::MlDsaAlgorithm::MlDsa87,
        [67_u8; 32],
        "sts-mldsa-kid",
    )?;
    write_jwks(&jwks_file, wrong_signer.public_jwks().keys)?;
    let minted_token = signer.sign_json_claims(&serde_json::json!({
        "iss": "http://127.0.0.1:8888/tenant1",
        "sub": "user@example.com",
        "aud": "api://pqc-vpn",
        "scope": "vpn.connect",
        "act": {"sub": "pqc-vpn-client"},
        "client_id": "pqc-vpn-client",
        "iat": 1_000,
        "exp": 2_000,
        "jti": "minted-pqc-jti-secret"
    }))?;
    let (sts_url, _captured, handle) = spawn_exchange_server(
        200,
        serde_json::json!({
            "access_token": minted_token,
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": "vpn.connect"
        })
        .to_string(),
    )?;

    let mut args = exchange_args(Some(sts_url), None, subject_file.clone(), Some(actor_file));
    args.audience = vec!["api://pqc-vpn".to_string()];
    args.scope = Some("vpn.connect".to_string());
    args.jwks_file = Some(jwks_file);

    let err = run(Cli { command: Command::Exchange(Box::new(args)) })
        .await
        .expect_err("wrong AKP JWKS must fail verification");
    handle.join().map_err(|_| "server joined")?;
    assert!(err.message.contains("minted token verification failed"));
    assert!(!err.message.contains("eyJ"));
    assert!(!err.message.contains("minted-pqc-jti-secret"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn exchange_generates_dpop_proof_and_checks_holder_binding() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-exchange-dpop-generated")?;
    let subject_file = dir.join("subject.txt");
    let actor_file = dir.join("actor.jwt");
    let dpop_key_file = dir.join("dpop_private_jwk.json");
    let jwks_file = dir.join("jwks.json");
    fs::write(&subject_file, "subject-token-secret\n")?;
    fs::write(&actor_file, "actor-token-secret\n")?;
    let generated = DpopHolderKey::generate_private_jwk()?;
    fs::write(&dpop_key_file, &generated.private_jwk_json)?;

    let signer = RsaJoseSigner::generate_for_tests("sts-kid")?;
    write_jwks(&jwks_file, signer.public_jwks().keys)?;
    let minted_token = signer.sign_json_claims(&serde_json::json!({
        "iss": "http://127.0.0.1:8888/tenant1",
        "sub": "user@example.com",
        "aud": "api://chat-mcp",
        "scope": "chat.read",
        "act": {"sub": "chat-mcp"},
        "cnf": {"jkt": generated.public_jkt},
        "iat": 1_000,
        "exp": 2_000,
        "jti": "minted-dpop-jti-secret"
    }))?;
    let (sts_url, captured, handle) = spawn_exchange_server(
        200,
        serde_json::json!({
            "access_token": minted_token,
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "DPoP",
            "expires_in": 300,
            "scope": "chat.read"
        })
        .to_string(),
    )?;

    let mut args = exchange_args(Some(sts_url.clone()), None, subject_file, Some(actor_file));
    args.audience = vec!["api://chat-mcp".to_string()];
    args.scope = Some("chat.read".to_string());
    args.dpop_key_file = Some(dpop_key_file);
    args.jwks_file = Some(jwks_file);

    let output = run(Cli { command: Command::Exchange(Box::new(args)) }).await?;
    let request = captured.recv_timeout(Duration::from_secs(3))??;
    handle.join().map_err(|_| "server joined")?;

    let proof = header_value(&request.headers, "DPoP").ok_or("dpop header")?;
    let htu = format!("{sts_url}/token");
    let binding = sts_dpop::validate_dpop_proof(sts_dpop::DpopProofRequest {
        proof,
        htm: "POST",
        htu: &htu,
        now: unix_timestamp_now()?,
        clock_skew_leeway: 300,
    })?;
    assert_eq!(binding.jkt, generated.public_jkt);

    assert!(output.contains("exchange_status=ok"));
    assert!(output.contains("token_type=DPoP"));
    assert!(output.contains("dpop_cnf_jkt_matches_holder=true"));
    assert!(output.contains("dpop_holder_jkt_sha256_prefix="));
    assert!(output.contains("claims.cnf_jkt_sha256_prefix="));
    assert!(!output.contains("subject-token-secret"));
    assert!(!output.contains("actor-token-secret"));
    assert!(!output.contains(&generated.public_jkt));
    assert!(!output.contains("minted-dpop-jti-secret"));
    assert!(!output.contains("user@example.com"));
    assert!(!output.contains("eyJ"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn exchange_generates_dpop_proof_with_public_htu_override() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-exchange-dpop-public-htu")?;
    let subject_file = dir.join("subject.txt");
    let actor_file = dir.join("actor.jwt");
    let dpop_key_file = dir.join("dpop_private_jwk.json");
    let jwks_file = dir.join("jwks.json");
    fs::write(&subject_file, "subject-token-secret\n")?;
    fs::write(&actor_file, "actor-token-secret\n")?;
    let generated = DpopHolderKey::generate_private_jwk()?;
    fs::write(&dpop_key_file, &generated.private_jwk_json)?;

    let signer = RsaJoseSigner::generate_for_tests("sts-kid")?;
    write_jwks(&jwks_file, signer.public_jwks().keys)?;
    let minted_token = signer.sign_json_claims(&serde_json::json!({
        "iss": "https://sts.example.invalid",
        "sub": "user@example.com",
        "aud": "api://chat-mcp",
        "scope": "chat.read",
        "act": {"sub": "chat-mcp"},
        "cnf": {"jkt": generated.public_jkt},
        "iat": 1_000,
        "exp": 2_000,
        "jti": "minted-dpop-jti-secret"
    }))?;
    let (local_sts_url, captured, handle) = spawn_exchange_server(
        200,
        serde_json::json!({
            "access_token": minted_token,
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "DPoP",
            "expires_in": 300,
            "scope": "chat.read"
        })
        .to_string(),
    )?;

    let public_htu = "https://sts.example.invalid/token";
    let mut args =
        exchange_args(None, Some(format!("{local_sts_url}/token")), subject_file, Some(actor_file));
    args.audience = vec!["api://chat-mcp".to_string()];
    args.scope = Some("chat.read".to_string());
    args.dpop_key_file = Some(dpop_key_file);
    args.dpop_htu = Some(public_htu.to_string());
    args.jwks_file = Some(jwks_file);

    let output = run(Cli { command: Command::Exchange(Box::new(args)) }).await?;
    let request = captured.recv_timeout(Duration::from_secs(3))??;
    handle.join().map_err(|_| "server joined")?;

    assert_eq!(request.request_line, "POST /token HTTP/1.1");
    let proof = header_value(&request.headers, "DPoP").ok_or("dpop header")?;
    let binding = sts_dpop::validate_dpop_proof(sts_dpop::DpopProofRequest {
        proof,
        htm: "POST",
        htu: public_htu,
        now: unix_timestamp_now()?,
        clock_skew_leeway: 300,
    })?;
    assert_eq!(binding.jkt, generated.public_jkt);
    assert!(
        sts_dpop::validate_dpop_proof(sts_dpop::DpopProofRequest {
            proof,
            htm: "POST",
            htu: &format!("{local_sts_url}/token"),
            now: unix_timestamp_now()?,
            clock_skew_leeway: 300,
        })
        .is_err()
    );

    assert!(output.contains("exchange_status=ok"));
    assert!(output.contains("token_type=DPoP"));
    assert!(output.contains("dpop_cnf_jkt_matches_holder=true"));
    assert!(!output.contains("subject-token-secret"));
    assert!(!output.contains("actor-token-secret"));
    assert!(!output.contains(&generated.public_jkt));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn exchange_oauth_error_is_redacted_and_returns_runtime_error() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-exchange-error")?;
    let subject_file = dir.join("subject.txt");
    let actor_file = dir.join("actor.jwt");
    fs::write(&subject_file, "subject-token-secret\n")?;
    fs::write(&actor_file, "actor-token-secret\n")?;

    let (sts_url, captured, handle) = spawn_exchange_server(
        400,
        serde_json::json!({
            "error": "invalid_target",
            "error_description": "audience is not allowed"
        })
        .to_string(),
    )?;
    let mut args = exchange_args(Some(sts_url), None, subject_file, Some(actor_file));
    args.audience = vec!["api://denied".to_string()];

    let err = run(Cli { command: Command::Exchange(Box::new(args)) })
        .await
        .expect_err("invalid target must fail");
    let request = captured.recv_timeout(Duration::from_secs(3))??;
    handle.join().map_err(|_| "server joined")?;

    assert_eq!(err.code, 1);
    assert!(err.message.contains("exchange_status=error"));
    assert!(err.message.contains("http_status=400"));
    assert!(err.message.contains("error=invalid_target"));
    assert!(err.message.contains("error_description=audience is not allowed"));
    assert!(!err.message.contains("subject-token-secret"));
    assert!(!err.message.contains("actor-token-secret"));
    assert!(request.body.contains("audience=api%3A%2F%2Fdenied"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn jwks_inspection_rejects_non_public_key_material_without_printing_value() {
    let raw = format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"public","n":"AQAB","e":"AQAB","{}":""}}]}}"#,
        PRIVATE_JWK_MEMBERS[0]
    );
    let err = inspect_json(&raw, InspectMode::Jwks).expect_err("private material must fail");

    assert_eq!(err.code, 2);
    assert!(err.message.contains("non-public key material"));
    assert!(!err.message.contains(PRIVATE_JWK_MEMBERS[0]));
}

#[test]
fn jwks_inspection_prints_public_metadata_only() -> TestResult {
    let output = inspect_json(
        r#"{"keys":[{"kty":"RSA","kid":"kid-1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"}]}"#,
        InspectMode::Jwks,
    )?;

    assert!(output.contains("jwks_status=public"));
    assert!(output.contains("key_count=1"));
    assert!(output.contains("key[0].kid=kid-1"));
    assert!(output.contains("key[0].rsa_modulus_bits=17"));
    assert!(!output.contains("\"n\""));
    assert!(!output.contains("AQAB"));
    Ok(())
}

#[tokio::test]
async fn key_inspect_command_reads_public_file() -> TestResult {
    let path = unique_temp_path("mint-sts-cli-public-key.json")?;
    fs::write(
        &path,
        r#"{"kty":"RSA","kid":"kid-1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"}"#,
    )?;

    let output = run(Cli {
        command: Command::Key {
            command: KeyCommand::Inspect(InspectFileArgs { file: path.clone() }),
        },
    })
    .await?;

    fs::remove_file(path)?;
    assert!(output.contains("key_status=public"));
    assert!(output.contains("key[0].kid=kid-1"));
    Ok(())
}

#[tokio::test]
async fn dpop_key_generate_writes_private_file_without_printing_material() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-dpop-key-generate")?;
    let key_file = dir.join("dpop_private_jwk.json");

    let output = run(Cli {
        command: Command::Dpop {
            command: DpopCommand::Key {
                command: DpopKeyCommand::Generate(DpopKeyGenerateArgs { out: key_file.clone() }),
            },
        },
    })
    .await?;

    let raw = fs::read_to_string(&key_file)?;
    let value: serde_json::Value = serde_json::from_str(&raw)?;
    assert_eq!(value["kty"], "EC");
    assert_eq!(value["crv"], "P-256");
    assert_eq!(value["alg"], "ES256");
    assert!(value.get("d").is_some());
    DpopHolderKey::from_private_jwk(&raw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&key_file)?.permissions().mode() & 0o777, 0o600);
    }

    assert!(output.contains("dpop_key_status=generated"));
    assert!(output.contains("private_key_mode=0600"));
    assert!(output.contains("jkt_sha256_prefix="));
    assert!(!output.contains(r#""d""#));
    assert!(!output.contains(value["d"].as_str().ok_or("d")?));

    let err = run(Cli {
        command: Command::Dpop {
            command: DpopCommand::Key {
                command: DpopKeyCommand::Generate(DpopKeyGenerateArgs { out: key_file }),
            },
        },
    })
    .await
    .expect_err("existing key must not be overwritten");
    assert_eq!(err.code, 1);
    assert!(err.message.contains("failed to create secret file"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn key_rotate_dry_run_validates_without_writing_files() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-rotate-dry-run")?;
    let key_file = dir.join("obo_sts_private_key.json");
    let overlap_file = dir.join("obo_sts_retiring_jwks.json");
    let (old_private, _) = private_jwk_with_kid("old-kid")?;
    fs::write(&key_file, &old_private)?;

    let output = run(Cli {
        command: Command::Key {
            command: KeyCommand::Rotate(RotateArgs {
                key_file: Some(key_file.clone()),
                extra_jwks_file: Some(overlap_file.clone()),
                dry_run: true,
            }),
        },
    })
    .await?;

    assert!(output.contains("rotate_status=dry_run"));
    assert!(output.contains("current_kid=old-kid"));
    assert!(output.contains("would_overlap_keys=1"));
    assert_eq!(fs::read_to_string(&key_file)?, old_private);
    assert!(!overlap_file.exists());
    assert!(!output.contains(r#""d""#));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn key_rotate_stages_old_public_key_before_replacing_private_key() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-rotate-success")?;
    let key_file = dir.join("obo_sts_private_key.json");
    let overlap_file = dir.join("obo_sts_retiring_jwks.json");
    let (old_private, old_public) = private_jwk_with_kid("old-kid")?;
    let (_, older_public) = private_jwk_with_kid("older-kid")?;
    fs::write(&key_file, old_private)?;
    write_jwks(&overlap_file, vec![older_public.clone()])?;

    let output = run(Cli {
        command: Command::Key {
            command: KeyCommand::Rotate(RotateArgs {
                key_file: Some(key_file.clone()),
                extra_jwks_file: Some(overlap_file.clone()),
                dry_run: false,
            }),
        },
    })
    .await?;

    assert!(output.contains("rotate_status=rotated"));
    assert!(output.contains("old_kid=old-kid"));
    assert!(output.contains("overlap_keys=2"));
    assert!(!output.contains(r#""d""#));
    assert!(!output.contains("BEGIN PRIVATE KEY"));

    let new_private = fs::read_to_string(&key_file)?;
    let new_value: serde_json::Value = serde_json::from_str(&new_private)?;
    assert_ne!(new_value.get("kid").and_then(serde_json::Value::as_str), Some("old-kid"));
    assert!(new_value.get("d").is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&key_file)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&overlap_file)?.permissions().mode() & 0o777, 0o644);
    }

    let overlap = read_jwks(&overlap_file)?;
    let kids: BTreeSet<String> = overlap.keys.iter().map(|key| key.kid.clone()).collect();
    assert_eq!(kids, BTreeSet::from(["older-kid".to_string(), "old-kid".to_string()]));
    let staged_old = overlap.keys.iter().find(|key| key.kid == "old-kid").ok_or("old key")?;
    assert_eq!(staged_old, &old_public);
    let raw_overlap = fs::read_to_string(&overlap_file)?;
    assert!(!raw_overlap.contains(r#""d""#));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn key_rotate_rejects_public_current_key_without_writing_overlap() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-rotate-public-current")?;
    let key_file = dir.join("obo_sts_private_key.json");
    let overlap_file = dir.join("obo_sts_retiring_jwks.json");
    let (_, old_public) = private_jwk_with_kid("public-only")?;
    fs::write(&key_file, serde_json::to_string(&old_public)?)?;

    let err = run(Cli {
        command: Command::Key {
            command: KeyCommand::Rotate(RotateArgs {
                key_file: Some(key_file.clone()),
                extra_jwks_file: Some(overlap_file.clone()),
                dry_run: false,
            }),
        },
    })
    .await
    .expect_err("public key must fail");

    assert_eq!(err.code, 2);
    assert!(err.message.contains("must be an RSA private JWK"));
    assert!(!overlap_file.exists());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn key_rotate_rejects_bad_overlap_without_replacing_private_key() -> TestResult {
    let dir = unique_temp_dir("mint-sts-cli-rotate-bad-overlap")?;
    let key_file = dir.join("obo_sts_private_key.json");
    let overlap_file = dir.join("obo_sts_retiring_jwks.json");
    let (old_private, _) = private_jwk_with_kid("old-kid")?;
    fs::write(&key_file, &old_private)?;
    fs::write(&overlap_file, "{not-json")?;

    let err = run(Cli {
        command: Command::Key {
            command: KeyCommand::Rotate(RotateArgs {
                key_file: Some(key_file.clone()),
                extra_jwks_file: Some(overlap_file.clone()),
                dry_run: false,
            }),
        },
    })
    .await
    .expect_err("bad overlap must fail");

    assert_eq!(err.code, 2);
    assert!(err.message.contains("overlap JWKS is invalid JSON"));
    assert_eq!(fs::read_to_string(&key_file)?, old_private);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn key_rotate_rejects_private_overlap_without_leaking_or_replacing_private_key() -> TestResult
{
    let dir = unique_temp_dir("mint-sts-cli-rotate-private-overlap")?;
    let key_file = dir.join("obo_sts_private_key.json");
    let overlap_file = dir.join("obo_sts_retiring_jwks.json");
    let (old_private, _) = private_jwk_with_kid("old-kid")?;
    let (_, overlap_public) = private_jwk_with_kid("retiring-kid")?;
    fs::write(&key_file, &old_private)?;
    let mut overlap_private = serde_json::to_value(&overlap_public)?;
    overlap_private["d"] = serde_json::Value::String("do-not-print-this-secret".to_string());
    fs::write(&overlap_file, serde_json::json!({ "keys": [overlap_private] }).to_string())?;

    let err = run(Cli {
        command: Command::Key {
            command: KeyCommand::Rotate(RotateArgs {
                key_file: Some(key_file.clone()),
                extra_jwks_file: Some(overlap_file.clone()),
                dry_run: false,
            }),
        },
    })
    .await
    .expect_err("private overlap must fail");

    assert_eq!(err.code, 2);
    assert!(err.message.contains("non-public key material"));
    assert!(!err.message.contains("do-not-print-this-secret"));
    assert_eq!(fs::read_to_string(&key_file)?, old_private);
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn private_jwk_with_kid(kid: &str) -> TestResult<(String, PublicJwk)> {
    let generated = RsaJoseSigner::generate_private_jwk()?;
    let mut value: serde_json::Value = serde_json::from_str(&generated.private_jwk_json)?;
    value["kid"] = serde_json::Value::String(kid.to_string());
    let private_jwk = format!("{}\n", serde_json::to_string_pretty(&value)?);
    let signer = RsaJoseSigner::from_private_jwk(&private_jwk, "fallback")?;
    let public = signer.public_jwks().keys.into_iter().next().ok_or("public jwk")?;
    Ok((private_jwk, public))
}

#[cfg(feature = "pqc-openssl-unstable")]
fn mldsa_private_jwk_with_kid(kid: &str) -> TestResult<(String, PublicJwk)> {
    let generated = MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa87, Some(kid))?;
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &sts_jose::BackendSelection::parse("ML-DSA-87"),
        &generated.private_jwk_json,
        "",
    )?;
    let public = signer.public_jwks().keys.into_iter().next().ok_or("public jwk")?;
    Ok((generated.private_jwk_json, public))
}

fn write_jwks(path: &Path, keys: Vec<PublicJwk>) -> TestResult {
    let jwks = JwksDocument::new(keys);
    fs::write(path, serde_json::to_string(&jwks)?)?;
    Ok(())
}

fn read_jwks(path: &Path) -> TestResult<JwksDocument> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

#[derive(Debug)]
struct CapturedRequest {
    request_line: String,
    headers: String,
    body: String,
}

fn spawn_exchange_server(
    status: u16,
    body: String,
) -> TestResult<(String, mpsc::Receiver<TestResult<CapturedRequest>>, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(_) => return,
        };
        if sender.send(read_http_request(&mut stream)).is_err() {
            return;
        }
        let reason = if status < 400 { "OK" } else { "Bad Request" };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).is_err() {}
    });
    Ok((format!("http://{addr}"), receiver, handle))
}

fn read_http_request(stream: &mut TcpStream) -> TestResult<CapturedRequest> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut buffer = Vec::new();
    let mut temp = [0_u8; 1024];
    loop {
        let read = stream.read(&mut temp)?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&temp[..read]);
        if let Some(header_end) = find_header_end(&buffer) {
            let headers = String::from_utf8_lossy(&buffer[..header_end]).to_string();
            let content_length = content_length(&headers);
            let body_start = header_end + 4;
            if buffer.len() >= body_start + content_length {
                break;
            }
        }
    }
    let header_end = find_header_end(&buffer).ok_or("header end")?;
    let headers = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let body_start = header_end + 4;
    let body_len = content_length(&headers);
    let body = String::from_utf8_lossy(&buffer[body_start..body_start + body_len]).to_string();
    let request_line = headers.lines().next().unwrap_or_default().to_string();
    Ok(CapturedRequest { request_line, headers, body })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn content_length(headers: &str) -> usize {
    headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0)
}

fn form_value<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
}

fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (header_name, value) = line.split_once(':')?;
        header_name.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn exchange_args(
    sts_url: Option<String>,
    token_endpoint: Option<String>,
    subject_token_file: PathBuf,
    actor_token_file: Option<PathBuf>,
) -> ExchangeArgs {
    ExchangeArgs {
        sts_url,
        token_endpoint,
        subject_token_file,
        subject_token_type: ACCESS_TOKEN_TYPE.to_string(),
        actor_token_file,
        actor_token_type: JWT_TOKEN_TYPE.to_string(),
        client_assertion_file: None,
        client_assertion_type: CLIENT_ASSERTION_TYPE.to_string(),
        client_id: None,
        audience: Vec::new(),
        resource: Vec::new(),
        scope: None,
        requested_token_type: None,
        dpop_proof_file: None,
        dpop_key_file: None,
        dpop_htu: None,
        jwks_file: None,
        jwks_url: None,
        output: ExchangeOutputFormat::Redacted,
        print_token: false,
    }
}

fn unique_temp_dir(name: &str) -> TestResult<PathBuf> {
    let path = unique_temp_path(name)?;
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn unique_temp_path(name: &str) -> TestResult<PathBuf> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
    Ok(std::env::temp_dir().join(format!("{nanos}-{name}")))
}
