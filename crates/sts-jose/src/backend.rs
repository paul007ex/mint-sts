use crate::{BackendSelection, JoseError, JoseErrorKind, MlDsaAlgorithm};

/// Resolve backend selection in a fail-closed way.
pub fn resolve_backend(selection: &BackendSelection) -> Result<(), JoseError> {
    match selection {
        BackendSelection::Classical => Ok(()),
        BackendSelection::RequestedPqc(requested) => {
            let _algorithm = MlDsaAlgorithm::from_selector(requested).ok_or_else(|| {
                JoseError::new(
                    JoseErrorKind::UnsupportedAlgorithm,
                    format!(
                        "requested signing backend {requested:?} is not supported; refusing to fall back to RS256"
                    ),
                )
            })?;
            #[cfg(feature = "pqc-openssl-unstable")]
            {
                Ok(())
            }
            #[cfg(not(feature = "pqc-openssl-unstable"))]
            {
                Err(JoseError::new(
                    JoseErrorKind::UnsupportedAlgorithm,
                    format!(
                        "requested PQC signing backend {requested:?} requires the pqc-openssl-unstable feature; refusing to fall back to RS256"
                    ),
                ))
            }
        }
    }
}

pub(crate) fn ensure_classical_backend(selection: &BackendSelection) -> Result<(), JoseError> {
    match selection {
        BackendSelection::Classical => Ok(()),
        BackendSelection::RequestedPqc(requested) => Err(JoseError::new(
            JoseErrorKind::UnsupportedAlgorithm,
            format!(
                "requested PQC signing backend {requested:?} cannot instantiate the RS256 signer; refusing to fall back to RS256"
            ),
        )),
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn selected_pqc_algorithm(
    selection: &BackendSelection,
) -> Result<MlDsaAlgorithm, JoseError> {
    match selection {
        BackendSelection::Classical => Err(JoseError::new(
            JoseErrorKind::UnsupportedAlgorithm,
            "classical signing selection does not identify an ML-DSA algorithm",
        )),
        BackendSelection::RequestedPqc(requested) => MlDsaAlgorithm::from_selector(requested)
            .ok_or_else(|| {
                JoseError::new(
                    JoseErrorKind::UnsupportedAlgorithm,
                    format!("requested PQC signing backend {requested:?} is not supported"),
                )
            }),
    }
}
