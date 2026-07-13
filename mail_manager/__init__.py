from flask import Flask


def create_app(config: dict[str, object] | None = None) -> Flask:
    app = Flask(__name__)

    if config is not None:
        app.config.from_mapping(config)

    return app
