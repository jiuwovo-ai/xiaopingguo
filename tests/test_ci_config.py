from pathlib import Path
import re


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def test_ci_covers_supported_python_and_node_versions():
    workflow = _read(".github/workflows/ci.yml")

    assert 'python-version: ["3.12", "3.13"]' in workflow
    assert "node-version: 24" in workflow
    assert "postgres:17" in workflow
    assert "TEST_DATABASE_URL:" in workflow


def test_ci_installs_locked_dependencies_and_runs_all_release_gates():
    workflow = _read(".github/workflows/ci.yml")

    for command in (
        "--require-hashes -r requirements.lock",
        "--no-build-isolation --no-deps -e .",
        "npm ci",
        'pytest tests -m "not postgres"',
        "pytest tests/test_postgres_integration.py",
        "npm test",
        "ruff check .",
        "compileall -q mail_manager tests",
        "pip_audit -r requirements.lock",
        "npm audit --audit-level=high",
        "gitleaks/gitleaks-action",
        "fetch-depth: 0",
    ):
        assert command in workflow


def test_ci_uses_versioned_public_actions_only():
    workflow = _read(".github/workflows/ci.yml")
    actions = re.findall(r"^\s*uses:\s*([^\s#]+)", workflow, re.MULTILINE)

    assert actions
    assert all("/" in action and "@" in action for action in actions)
    assert all(
        re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@v\d+", action)
        for action in actions
    )


def test_dependabot_checks_all_dependency_ecosystems_weekly():
    dependabot = _read(".github/dependabot.yml")

    assert dependabot.count('interval: "weekly"') == 3
    for ecosystem in ("pip", "npm", "github-actions"):
        assert f'package-ecosystem: "{ecosystem}"' in dependabot
    assert dependabot.count('directory: "/"') == 3
