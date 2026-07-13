from mail_manager import create_app

from flask import Flask


def test_create_app_returns_configured_flask_application():
    app = create_app({"TESTING": True})

    assert isinstance(app, Flask)
    assert app.config["TESTING"] is True
    assert app.name == "mail_manager"
