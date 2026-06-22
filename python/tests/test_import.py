import mint_sts


def test_import_exposes_version_metadata() -> None:
    assert mint_sts.__version__ == "0.1.0"
    assert mint_sts.version() == mint_sts.__version__


def test_exposes_thin_client_sdk() -> None:
    assert mint_sts.MintStsClient
    assert mint_sts.TokenExchangeResponse
