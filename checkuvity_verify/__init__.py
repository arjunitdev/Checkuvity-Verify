"""Checkuvity-Verify: checks a signed file bundle and scores how far to trust it.

Start with app.py (the Flask app), then upload/pipeline.py (what happens on upload).
"""


def create_app():
    # Imported here so the upload pipeline and agents can be used and tested without Flask.
    from .app import create_app as _create_app

    return _create_app()


__all__ = ["create_app"]
