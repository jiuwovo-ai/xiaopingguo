from collections.abc import Mapping
from ipaddress import ip_address

from flask import Flask, request
from werkzeug.middleware.proxy_fix import ProxyFix

from mail_manager.config import Settings
from mail_manager import db
from mail_manager import auth
from mail_manager import accounts
from mail_manager import mail


__all__ = ["Settings", "create_app"]


CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "frame-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    )
)


class _TrustedProxyFix:
    def __init__(self, application, trusted_proxy_cidrs):
        self._application = application
        self._proxy_application = ProxyFix(application, x_for=1, x_proto=1)
        self._trusted_proxy_cidrs = trusted_proxy_cidrs

    def __call__(self, environ, start_response):
        try:
            peer_address = ip_address(environ.get("REMOTE_ADDR", ""))
        except ValueError:
            peer_address = None
        if peer_address is not None and any(
            peer_address in network for network in self._trusted_proxy_cidrs
        ):
            return self._proxy_application(environ, start_response)
        return self._application(environ, start_response)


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
        EXPORT_LIMIT=runtime_settings.export_limit,
        BOUND_CHECK_LIMIT=runtime_settings.bound_check_limit,
        MAIL_LIMIT=runtime_settings.mail_limit,
        TRUST_PROXY=runtime_settings.trust_proxy,
        TRUSTED_PROXY_CIDRS=runtime_settings.TRUSTED_PROXY_CIDRS,
    )

    if test_config is not None:
        app.config.from_mapping(test_config)

    if app.config["TRUST_PROXY"]:
        app.wsgi_app = _TrustedProxyFix(
            app.wsgi_app,
            app.config["TRUSTED_PROXY_CIDRS"],
        )

    db.init_app(app)
    auth.init_app(app)
    accounts.init_app(app)
    mail.init_app(app)

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.after_request
    def secure_response(response):
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
            "microphone=(), payment=(), usb=()"
        )
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    return app
