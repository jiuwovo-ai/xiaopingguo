from pathlib import Path
import tomllib


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def test_license_is_complete_gpl_v3_only_text():
    license_text = _read("LICENSE")

    assert "GNU GENERAL PUBLIC LICENSE" in license_text
    assert "Version 3, 29 June 2007" in license_text
    assert "17. Interpretation of Sections 15 and 16." in license_text
    assert "END OF TERMS AND CONDITIONS" in license_text
    assert len(license_text) > 30_000


def test_package_metadata_uses_pep_639_without_legacy_license_classifier():
    project = tomllib.loads(_read("pyproject.toml"))["project"]

    assert project["readme"] == "README.md"
    assert project["license"] == "GPL-3.0-only"
    assert all(
        not classifier.startswith("License ::")
        for classifier in project["classifiers"]
    )


def test_readme_documents_safe_install_operations_and_architecture():
    readme = _read("README.md")

    for section in (
        "## 功能",
        "## 架构",
        "## 快速开始",
        "## 测试",
        "## 生产部署",
        "## 备份",
        "## 升级",
    ):
        assert section in readme
    assert "ACCESS_PASSWORD" in readme
    assert "SESSION_SECRET" in readme
    assert "Fernet.generate_key" in readme
    assert "--no-build-isolation --no-deps -e ." in readme
    assert "flask --app 'mail_manager:create_app()' init-db" in readme
    assert "TEST_DATABASE_URL" in readme
    assert "127.0.0.1:5000" in readme
    assert "禁止" in readme and "公网" in readme and "Gunicorn" in readme


def test_systemd_unit_is_non_root_loopback_only_and_hardened():
    unit = _read("deploy/mail-manager.service")

    for setting in (
        "User=mail-manager",
        "Group=mail-manager",
        "EnvironmentFile=/etc/mail-manager/mail-manager.env",
        "ExecStartPre=",
        "init-db",
        "--bind 127.0.0.1:5000",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "PrivateDevices=true",
        "ProtectSystem=strict",
        "ProtectHome=true",
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "ProtectControlGroups=true",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "LimitNOFILE=",
        "TasksMax=",
        "MemoryMax=",
    ):
        assert setting in unit
    assert "User=root" not in unit
    assert "--bind 0.0.0.0" not in unit
    assert "Environment=ACCESS_PASSWORD=" not in unit
    assert "Environment=SESSION_SECRET=" not in unit
    assert "Environment=CREDENTIALS_ENCRYPTION_KEY=" not in unit


def test_caddy_terminates_tls_limits_requests_and_sets_security_headers():
    caddyfile = _read("deploy/Caddyfile")

    for setting in (
        "{$MAIL_MANAGER_DOMAIN:mail.example.com}",
        "max_size 2MB",
        "reverse_proxy 127.0.0.1:5000",
        "dial_timeout",
        "response_header_timeout",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ):
        assert setting in caddyfile
    assert "http://{$MAIL_MANAGER_DOMAIN" not in caddyfile


def test_environment_example_contains_no_secret_defaults():
    environment = _read("deploy/mail-manager.env.example")

    for name in (
        "ACCESS_PASSWORD",
        "SESSION_SECRET",
        "CREDENTIALS_ENCRYPTION_KEY",
    ):
        assert f"{name}=\n" in environment
    assert "secrets.token_urlsafe" in environment
    assert "Fernet.generate_key" in environment
    assert "TRUST_PROXY=true" in environment
    assert "TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128" in environment


def test_security_and_contribution_policies_are_present():
    security = _read("SECURITY.md")
    contributing = _read("CONTRIBUTING.md")

    assert "Private vulnerability reporting" in security
    assert "公开 Issue" in security
    assert "红-绿-重构" in contributing
    assert "GPL-3.0-only" in contributing
    assert "秘密" in contributing
