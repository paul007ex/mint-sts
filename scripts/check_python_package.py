#!/usr/bin/env python3
"""Build and verify the local Mint STS Python wheel without publishing it."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import venv
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
PYTHON_TESTS = REPO / "python" / "tests"


def run(command: list[str], *, cwd: Path = REPO, env: dict[str, str] | None = None) -> None:
    printable = " ".join(command)
    print(f"python_package_check command={printable}", flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def venv_python(path: Path) -> Path:
    if sys.platform == "win32":
        return path / "Scripts" / "python.exe"
    return path / "bin" / "python"


def create_venv(path: Path) -> Path:
    venv.EnvBuilder(with_pip=True).create(path)
    return venv_python(path)


def isolated_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.setdefault("PIP_DISABLE_PIP_VERSION_CHECK", "1")
    return env


def install_tools(python: Path, packages: list[str]) -> None:
    run([str(python), "-m", "pip", "install", "--upgrade", "pip"], env=isolated_env())
    run([str(python), "-m", "pip", "install", *packages], env=isolated_env())


def one_matching_wheel(dist: Path) -> Path:
    wheels = sorted(dist.glob("mint_sts-*.whl"))
    if len(wheels) != 1:
        raise SystemExit(f"expected exactly one mint_sts wheel in {dist}, found {len(wheels)}")
    return wheels[0]


def one_matching_sdist(dist: Path) -> Path:
    sdists = sorted(dist.glob("mint_sts-*.tar.gz"))
    if len(sdists) != 1:
        raise SystemExit(f"expected exactly one mint_sts sdist in {dist}, found {len(sdists)}")
    return sdists[0]


def assert_no_secret_like_files(names: set[str]) -> None:
    forbidden_suffixes = (".env", ".pem", ".key", "_private_key.json")
    forbidden = sorted(name for name in names if name.endswith(forbidden_suffixes))
    if forbidden:
        raise SystemExit(f"package contains forbidden secret-like files: {forbidden}")


def assert_wheel_contract(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    required = {
        "mint_sts/__init__.py",
        "mint_sts/__init__.pyi",
        "mint_sts/client.py",
        "mint_sts/py.typed",
    }
    missing = sorted(required - names)
    if missing:
        raise SystemExit(f"wheel missing required typed package files: {missing}")
    assert_no_secret_like_files(names)


def assert_sdist_contract(sdist: Path) -> None:
    with tarfile.open(sdist, mode="r:gz") as archive:
        names = set(archive.getnames())
    required_suffixes = {
        "pyproject.toml",
        "python/mint_sts/__init__.py",
        "python/mint_sts/__init__.pyi",
        "python/mint_sts/client.py",
        "python/mint_sts/py.typed",
        "crates/mint-sts-py/src/lib.rs",
    }
    missing = sorted(
        suffix for suffix in required_suffixes if not any(name.endswith(suffix) for name in names)
    )
    if missing:
        raise SystemExit(f"sdist missing required source/package files: {missing}")
    assert_no_secret_like_files(names)


def assert_installed_import(python: Path) -> None:
    script = textwrap.dedent(
        f"""
        from pathlib import Path
        import mint_sts

        package_file = Path(mint_sts.__file__).resolve()
        repo = Path({str(REPO)!r}).resolve()
        if repo in package_file.parents:
            raise SystemExit(f"import resolved to source tree: {{package_file}}")
        if "site-packages" not in str(package_file):
            raise SystemExit(f"import did not resolve to site-packages: {{package_file}}")
        if mint_sts.__version__ != mint_sts.version():
            raise SystemExit("version() and __version__ disagree")
        if not hasattr(mint_sts, "MintStsClient"):
            raise SystemExit("package does not expose MintStsClient")
        if not hasattr(mint_sts, "TokenExchangeResponse"):
            raise SystemExit("package does not expose TokenExchangeResponse")
        print(mint_sts.__version__)
        print(package_file)
        """
    )
    run([str(python), "-c", script], cwd=Path(tempfile.gettempdir()), env=isolated_env())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--keep-workdir",
        action="store_true",
        help="keep the temporary build directory for inspection",
    )
    args = parser.parse_args()

    workdir = Path(tempfile.mkdtemp(prefix="mint-sts-python-package-"))
    print(f"python_package_check workdir={workdir}")
    try:
        build_python = create_venv(workdir / "build-venv")
        install_tools(build_python, ["maturin>=1.14,<2", "twine>=6,<7"])

        dist = workdir / "dist"
        run([str(build_python), "-m", "maturin", "build", "--out", str(dist)])
        run([str(build_python), "-m", "maturin", "sdist", "--out", str(dist)])
        wheel = one_matching_wheel(dist)
        sdist = one_matching_sdist(dist)
        assert_wheel_contract(wheel)
        assert_sdist_contract(sdist)
        run([str(build_python), "-m", "twine", "check", str(wheel), str(sdist)])

        install_python = create_venv(workdir / "install-venv")
        install_tools(install_python, ["pytest>=8,<10"])
        run([str(install_python), "-m", "pip", "install", str(wheel)], env=isolated_env())
        assert_installed_import(install_python)
        run(
            [
                str(install_python),
                "-m",
                "pytest",
                "-q",
                "--import-mode=importlib",
                str(PYTHON_TESTS),
            ],
            cwd=Path(tempfile.gettempdir()),
            env=isolated_env(),
        )

        print("python_package_check result=pass")
        return 0
    finally:
        if args.keep_workdir:
            print(f"python_package_check kept_workdir={workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
