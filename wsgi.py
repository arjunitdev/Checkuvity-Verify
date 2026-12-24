"""Entry point for Vercel (see vercel.json). Vercel looks for `app` or `application`."""

try:
    from checkuvity_verify import create_app

    app = create_app()
except Exception as startup_error:  # keep the function alive so the error shows up in responses, not just logs
    from flask import Flask

    app = Flask(__name__)
    message = str(startup_error)

    @app.route("/")
    def index():
        return {"error": "App initialization failed", "message": message}, 500

    @app.route("/api/verification/health")
    def health():
        return {"status": "error", "message": "App initialization failed"}, 500

application = app

if __name__ == "__main__":
    app.run()
