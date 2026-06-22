# KMS/HSM Signer SPI

This page supports the signer-provider and key-custody architecture work tracked
by issue #222 and release-evidence issue #250. The current implementation
includes JOSE-level external signer trait boundaries. Runtime AWS KMS, Google
Cloud KMS, and PKCS#11/HSM providers remain future provider implementations.

## Current Boundary

The default `file` signing provider loads local private key material from
`OBO_STS_KEY_FILE` during bootstrap and stores an `Arc<dyn JoseSigner>` in
`HttpState`. `sts-jose` owns the `JoseSigner` trait:

```rust
pub trait JoseSigner: Send + Sync {
    fn alg(&self) -> &'static str;
    fn sign_claims(&self, claims: &MintedClaims) -> Result<String, JoseError>;
    fn public_jwks(&self) -> JwksDocument;
    fn verify_claims(&self, token: &str) -> Result<MintedClaims, JoseError>;
}
```

That shape works for local file-backed signing and future external signing
providers. External providers do not move key custody into `sts-http`, and
provider selection must not silently fall back to the file signer when provider
calls fail.

## Implemented Trait Boundary

`sts-jose` includes external provider traits that keep JOSE serialization in Rust
but delegate the private signing operation:

- `alg`: initially `RS256`;
- `kid`: configured expected key ID;
- `public_jwk`: derived from provider public-key metadata, not from private key
  material;
- `sign_rs256`: signs the exact JWS signing input bytes;
- `verify_claims`: verifies the compact JWS against `public_jwks()` just like local
  signers.

Unit tests exercise this boundary with in-process fixture providers. Those
fixtures are not runtime signing providers and are not deployable custody
options.

## Provider Examples To Evaluate

| Provider | Public-key path | Signing path | Notes |
| --- | --- | --- | --- |
| AWS KMS asymmetric signing key | `GetPublicKey` returns public key material for an asymmetric KMS key. | `Sign` signs messages with an asymmetric KMS key. | Use RSA signing key specs and `RSASSA_PKCS1_V1_5_SHA_256` for RS256 compatibility. |
| Google Cloud KMS asymmetric signing key | Public key is available for asymmetric keys. | Asymmetric signing uses key purpose `ASYMMETRIC_SIGN`. | Needs algorithm mapping and IAM docs. |
| PKCS#11/HSM | Token exposes public key/certificate object. | `C_Sign` with an RSA signing mechanism. | Needs slot/session/login lifecycle and careful blocking behavior. |

## Config Shape

Do not overload `OBO_STS_KEY_FILE` for KMS/HSM:

```text
STS_SIGNING_PROVIDER=file
STS_SIGNING_ALG=RS256
STS_SIGNING_KID=<expected kid>
AWS_KMS_KEY_ID=<provider key id, provider-specific>
```

Provider credentials should come from the cloud runtime identity or a mounted
credential file managed by the deployment, never from command-line arguments or
issue evidence.

Only `file` is implemented as a runtime provider today. `aws-kms`, `gcp-kms`,
and `pkcs11` must fail closed until their providers are implemented and tested
against the selected algorithm family.

## Implemented Tests

- external signer trait tests mint a token that verifies against the signer's
  published public JWKS;
- published JWKS includes only public JWK members;
- mismatched external public key metadata fails signer construction;
- provider signing failure fails closed at the JOSE boundary;
- unsupported runtime provider names fail closed instead of falling back to
  `OBO_STS_KEY_FILE`;
- file-backed signer is the only runtime provider until a real external provider
  implementation lands.

## Open Design Choice

The current `JoseSigner` trait is synchronous. Real KMS/HSM providers may need
network or blocking FFI. The implementation PR should choose one of:

- make signing async through the HTTP path; or
- keep the trait synchronous and isolate provider calls in a bounded blocking pool.

Do not perform blocking network or HSM calls on the async executor.
