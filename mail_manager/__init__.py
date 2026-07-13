from collections.abc import Mapping

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from mail_manager.config import Settings
from mail_manager import db
from mail_manager import auth


__all__ = ["Settings", "create_app"]


def create_app(
    test_config: Mapping[str, object] | None = None,
    *,
    settings: Settings | None = None,
) -> Flask:
    runtime_settings = settings if settings is not None else Settings.from_environ()
    app = Flask(__name__)

    app.config.from_mapping(
        DATABASE_URL=runtime_settings.DATABASE_URL,
        ACCESS_PASSWORD=runtime_settings.ACCESS_PASSWORD,
        SESSION_SECRET=runtime_settings.SESSION_SECRET,
        SECRET_KEY=runtime_settings.SESSION_SECRET,
        CREDENTIALS_ENCRYPTION_KEY=runtime_settings.CREDENTIALS_ENCRYPTION_KEY,
        PUBLIC_ORIGIN=runtime_settings.PUBLIC_ORIGIN,
        COOKIE_SECURE=runtime_settings.cookie_secure,
        SESSION_COOKIE_SECURE=runtime_settings.cookie_secure,
        MAX_CONTENT_LENGTH=runtime_settings.max_content_length,
        IMPORT_LIMIT=runtime_settings.import_limit,
        BOUND_CHECK_LIMIT=runtime_settings.bound_check_limit,
        MAIL_LIMIT=runtime_settings.mail_limit,
        TRUST_PROXY=runtime_settings.trust_proxy,
    )

    if test_config is not None:
        app.config.from_mapping(test_config)

    if app.config["TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    db.init_app(app)
    auth.init_app(app)

    return app
