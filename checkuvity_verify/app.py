"""Builds the Flask app: the API under /api/verification and the upload page at /."""

from __future__ import annotations

import logging
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from .api.routes import bp
from .services import services

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
MAX_UPLOAD_BYTES = 16 * 1024 * 1024


def create_app() -> Flask:
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    services.start()

    app = Flask(__name__, static_folder=str(WEB_DIR), static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    app.register_blueprint(bp, url_prefix="/api/verification")

    @app.route("/")
    def index():
        return send_from_directory(WEB_DIR, "index.html")

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({"error": "Not found", "message": f"Route {request.path} not found"}), 404

    return app
