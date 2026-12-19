"""Nox sessions for testing and development tasks."""

import shutil
from pathlib import Path

import nox

nox.options.default_venv_backend = "uv"
nox.options.stop_on_first_error = True
nox.options.error_on_external_run = True
nox.options.sessions = ["lint", "test", "cov-combine"]

PYTHON_VERSIONS = ["3.14", "3.15"]
TOOLS_PYTHON = PYTHON_VERSIONS[-1]


@nox.session(python=PYTHON_VERSIONS)
def test(session: nox.Session) -> None:
    """Run tests with parallel coverage on one Python version."""
    session.install(".", "--group", "dev")
    test_args = session.posargs or ["tests"]
    junit_args = []
    if session.python == PYTHON_VERSIONS[-1]:
        junit_args = ["--junit-xml=tests-results.xml"]
    session.run(
        "coverage",
        "run",
        "--parallel-mode",
        "--source",
        "namerite",
        "-m",
        "pytest",
        "-qq",
        *junit_args,
        *test_args,
    )


@nox.session(python=TOOLS_PYTHON)
def lint(session: nox.Session) -> None:
    """Run Ruff lint and formatting checks."""
    session.install("ruff")
    session.run("ruff", "check", ".")
    session.run("ruff", "format", "--check", ".")


@nox.session(python=TOOLS_PYTHON, name="format")
def format_code(session: nox.Session) -> None:
    """Apply Ruff fixes and formatting."""
    session.install("ruff")
    session.run("ruff", "check", "--fix", "--unsafe-fixes", ".")
    session.run("ruff", "format", ".")


@nox.session(python=TOOLS_PYTHON, name="cov-clean")
def cov_clean(_session: nox.Session) -> None:
    """Remove coverage data and reports."""
    for path in Path().glob(".coverage*"):
        if path.is_file():
            path.unlink()
    htmlcov_path = Path("htmlcov")
    if htmlcov_path.exists():
        shutil.rmtree(htmlcov_path)
    coverage_xml = Path("coverage.xml")
    if coverage_xml.exists():
        coverage_xml.unlink()
    tests_results_xml = Path("tests-results.xml")
    if tests_results_xml.exists():
        tests_results_xml.unlink()


@nox.session(python=TOOLS_PYTHON, name="cov-combine")
def cov_combine(session: nox.Session) -> None:
    """Generate combined terminal, HTML, and XML coverage reports."""
    session.install("coverage")
    session.run("coverage", "combine", "--keep", success_codes=[0, 1])
    session.run("coverage", "report", "-m")
    session.run("coverage", "html")
    session.run("coverage", "xml")


@nox.session(python=TOOLS_PYTHON)
def badges(session: nox.Session) -> None:
    """Generate coverage and test badges from report files."""
    session.install("genbadge[coverage,tests]")
    docs_img = Path("docs/img")
    docs_img.mkdir(parents=True, exist_ok=True)
    coverage_xml = Path("coverage.xml")
    if coverage_xml.exists():
        session.run(
            "genbadge",
            "coverage",
            "-i",
            str(coverage_xml),
            "-o",
            str(docs_img / "coverage-badge.svg"),
        )
    else:
        session.warn("coverage.xml not found, skipping coverage badge")
    tests_xml = Path("tests-results.xml")
    if tests_xml.exists():
        session.run(
            "genbadge",
            "tests",
            "-i",
            str(tests_xml),
            "-o",
            str(docs_img / "tests-badge.svg"),
        )
    else:
        session.warn("tests-results.xml not found, skipping tests badge")


@nox.session(python=TOOLS_PYTHON)
def clean(session: nox.Session) -> None:
    """Remove generated build and test artifacts."""
    session.notify("cov-clean")
    patterns = [
        "**/*.pyc",
        "**/*.pyo",
        "**/__pycache__",
        "dist",
        "build",
        "*.egg-info",
        ".pytest_cache",
        ".ruff_cache",
        ".nox",
    ]
    for pattern in patterns:
        if pattern.startswith("**"):
            for path in Path().glob(pattern):
                if path.is_file():
                    path.unlink()
                elif path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
        else:
            for path in Path().glob(pattern):
                if path.is_file():
                    path.unlink()
                elif path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)


@nox.session(python=False)
def coverage(session: nox.Session) -> None:
    """Run lint, tests, and combined reports without stopping on failures."""
    session.run(
        "uv",
        "run",
        "nox",
        "--no-stop-on-first-error",
        "-s",
        "lint",
        "cov-clean",
        "test-3.14",
        "test-3.15",
        "cov-combine",
        external=True,
        success_codes=[0, 1],
    )
