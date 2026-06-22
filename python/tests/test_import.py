import mint_sts


def test_import_exposes_version_metadata() -> None:
    assert mint_sts.__version__ == "0.1.0"
    assert mint_sts.version() == mint_sts.__version__


def test_slice_one_does_not_claim_exchange_api() -> None:
    assert not hasattr(mint_sts, "exchange_token")
    assert not hasattr(mint_sts, "ExchangeConfig")
