use sts_core::ExchangeRequest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfiguredExchangeMode {
    Delegation,
    Impersonation,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveExchangeMode {
    Delegation,
    Impersonation,
}

impl EffectiveExchangeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
            Self::Impersonation => "impersonation",
        }
    }
}

/// Resolve RFC 8693 delegation versus impersonation before caller authentication.
///
/// In `Both`, request shape is the dispatch signal: an `actor_token` selects
/// delegation, and its absence selects the private_key_jwt impersonation path.
pub fn effective_exchange_mode(
    configured_mode: ConfiguredExchangeMode,
    request: &ExchangeRequest,
    empty_actor_token_supplied: bool,
) -> EffectiveExchangeMode {
    match configured_mode {
        ConfiguredExchangeMode::Delegation => EffectiveExchangeMode::Delegation,
        ConfiguredExchangeMode::Impersonation => EffectiveExchangeMode::Impersonation,
        ConfiguredExchangeMode::Both => {
            if request.actor_token.is_some() || empty_actor_token_supplied {
                EffectiveExchangeMode::Delegation
            } else {
                EffectiveExchangeMode::Impersonation
            }
        }
    }
}
