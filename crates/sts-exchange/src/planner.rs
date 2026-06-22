use sts_config::{RuntimeConfig, TargetPolicy};
use sts_core::ExchangeRequest;

use crate::{
    ConfiguredExchangeMode, EffectiveExchangeMode, ExchangeError, SigningDecision,
    configured_exchange_mode, effective_exchange_mode, resolve_scope_for_request,
    resolve_target_for_request, signing_decision_for_target, validate_request_params,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangePlanner {
    config: ExchangePlannerConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangePlannerConfig {
    pub max_token_len: usize,
    pub token_exchange_mode: ConfiguredExchangeMode,
    pub target_policy: TargetPolicy,
    pub signer_alg: String,
    pub pqc_preferred: bool,
    pub pqc_preferred_algs: Vec<String>,
    pub allow_non_pqc: bool,
    pub subject_scope_bound_required: bool,
}

#[derive(Debug, Default)]
pub struct ExchangePlannerBuilder {
    max_token_len: Option<usize>,
    token_exchange_mode: Option<ConfiguredExchangeMode>,
    target_policy: Option<TargetPolicy>,
    signer_alg: Option<String>,
    pqc_preferred: Option<bool>,
    pqc_preferred_algs: Option<Vec<String>>,
    allow_non_pqc: Option<bool>,
    subject_scope_bound_required: Option<bool>,
}

#[derive(Debug, Clone, Copy)]
pub struct SubjectScope<'a> {
    pub scope: Option<&'a str>,
    pub scp: Option<&'a serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangePlan {
    pub mode: EffectiveExchangeMode,
    pub target: String,
    pub scope: String,
    pub signing_decision: SigningDecision,
}

impl ExchangePlanner {
    pub fn builder() -> ExchangePlannerBuilder {
        ExchangePlannerBuilder::default()
    }

    pub fn from_config(config: ExchangePlannerConfig) -> Result<Self, ExchangeError> {
        validate_config(&config)?;
        Ok(Self { config })
    }

    pub fn from_runtime_config(
        runtime: &RuntimeConfig,
        signer_alg: impl Into<String>,
    ) -> Result<Self, ExchangeError> {
        Self::builder()
            .max_token_len(runtime.max_token_len)
            .token_exchange_mode(configured_exchange_mode(runtime.token_exchange_mode))
            .target_policy(runtime.target_policy.clone())
            .signer_alg(signer_alg)
            .pqc_preferred(runtime.pqc_preferred)
            .pqc_preferred_algs(runtime.pqc_preferred_algs.clone())
            .allow_non_pqc(runtime.allow_non_pqc)
            .subject_scope_bound_required(runtime.subject_scope_bound_required)
            .build()
    }

    pub fn plan(
        &self,
        request: &ExchangeRequest,
        subject_scope: SubjectScope<'_>,
        empty_actor_token_supplied: bool,
    ) -> Result<ExchangePlan, ExchangeError> {
        self.validate_request(request)?;
        let target = self.resolve_target(request)?;
        let mode = self.effective_mode(request, empty_actor_token_supplied);
        let scope = self.resolve_scope(request, subject_scope, &target)?;
        let signing_decision = self.signing_decision(&target)?;
        Ok(ExchangePlan { mode, target, scope, signing_decision })
    }

    pub fn validate_request(&self, request: &ExchangeRequest) -> Result<(), ExchangeError> {
        validate_request_params(request, self.config.max_token_len)
    }

    pub fn effective_mode(
        &self,
        request: &ExchangeRequest,
        empty_actor_token_supplied: bool,
    ) -> EffectiveExchangeMode {
        effective_exchange_mode(
            self.config.token_exchange_mode,
            request,
            empty_actor_token_supplied,
        )
    }

    pub fn resolve_target(&self, request: &ExchangeRequest) -> Result<String, ExchangeError> {
        resolve_target_for_request(request, &self.config.target_policy)
    }

    pub fn resolve_scope(
        &self,
        request: &ExchangeRequest,
        subject_scope: SubjectScope<'_>,
        target: &str,
    ) -> Result<String, ExchangeError> {
        resolve_scope_for_request(
            request,
            &self.config.target_policy,
            subject_scope.scope,
            subject_scope.scp,
            target,
            self.config.subject_scope_bound_required,
        )
    }

    pub fn signing_decision(&self, target: &str) -> Result<SigningDecision, ExchangeError> {
        signing_decision_for_target(
            &self.config.target_policy,
            target,
            &self.config.signer_alg,
            self.config.pqc_preferred,
            &self.config.pqc_preferred_algs,
            self.config.allow_non_pqc,
        )
    }
}

impl ExchangePlannerBuilder {
    pub fn max_token_len(mut self, value: usize) -> Self {
        self.max_token_len = Some(value);
        self
    }

    pub fn token_exchange_mode(mut self, value: ConfiguredExchangeMode) -> Self {
        self.token_exchange_mode = Some(value);
        self
    }

    pub fn target_policy(mut self, value: TargetPolicy) -> Self {
        self.target_policy = Some(value);
        self
    }

    pub fn signer_alg(mut self, value: impl Into<String>) -> Self {
        self.signer_alg = Some(value.into());
        self
    }

    pub fn pqc_preferred(mut self, value: bool) -> Self {
        self.pqc_preferred = Some(value);
        self
    }

    pub fn pqc_preferred_algs<I, S>(mut self, value: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.pqc_preferred_algs = Some(value.into_iter().map(Into::into).collect());
        self
    }

    pub fn allow_non_pqc(mut self, value: bool) -> Self {
        self.allow_non_pqc = Some(value);
        self
    }

    pub fn subject_scope_bound_required(mut self, value: bool) -> Self {
        self.subject_scope_bound_required = Some(value);
        self
    }

    pub fn build(self) -> Result<ExchangePlanner, ExchangeError> {
        ExchangePlanner::from_config(ExchangePlannerConfig {
            max_token_len: self
                .max_token_len
                .ok_or_else(|| ExchangeError::invalid_request("max_token_len is required"))?,
            token_exchange_mode: self
                .token_exchange_mode
                .ok_or_else(|| ExchangeError::invalid_request("token_exchange_mode is required"))?,
            target_policy: self
                .target_policy
                .ok_or_else(|| ExchangeError::invalid_target("target_policy is required"))?,
            signer_alg: self
                .signer_alg
                .ok_or_else(|| ExchangeError::invalid_target("signer_alg is required"))?,
            pqc_preferred: self
                .pqc_preferred
                .ok_or_else(|| ExchangeError::invalid_target("pqc_preferred is required"))?,
            pqc_preferred_algs: self
                .pqc_preferred_algs
                .ok_or_else(|| ExchangeError::invalid_target("pqc_preferred_algs is required"))?,
            allow_non_pqc: self
                .allow_non_pqc
                .ok_or_else(|| ExchangeError::invalid_target("allow_non_pqc is required"))?,
            subject_scope_bound_required: self.subject_scope_bound_required.ok_or_else(|| {
                ExchangeError::invalid_target("subject_scope_bound_required is required")
            })?,
        })
    }
}

fn validate_config(config: &ExchangePlannerConfig) -> Result<(), ExchangeError> {
    if config.max_token_len == 0 {
        return Err(ExchangeError::invalid_request("max_token_len must be greater than zero"));
    }
    if config.target_policy.targets.is_empty() {
        return Err(ExchangeError::invalid_target(
            "target_policy must contain at least one target",
        ));
    }
    if config.signer_alg.trim().is_empty() {
        return Err(ExchangeError::invalid_target("signer_alg must not be empty"));
    }
    if config.pqc_preferred && config.pqc_preferred_algs.is_empty() {
        return Err(ExchangeError::invalid_target(
            "pqc_preferred_algs must not be empty when PQC is preferred",
        ));
    }
    Ok(())
}
