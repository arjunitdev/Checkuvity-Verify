"""WSGI entry point for Vercel deployment."""

import sys
import os
from pathlib import Path

# Add paths for imports (same as app.py)
CURRENT_DIR = Path(__file__).resolve().parent

# Add current directory to path for local dependencies
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

# Try to import app - handle errors gracefully
try:
    from app import app
except Exception as e:
    # If app import fails, create a minimal Flask app
    from flask import Flask
    app = Flask(__name__)
    
    @app.route('/')
    def index():
        return {"error": "App initialization failed", "message": str(e)}, 500
    
    @app.route('/api/verification/health')
    def health():
        return {"status": "error", "message": "App initialization failed"}, 500

# Vercel expects 'application' variable
application = app

if __name__ == "__main__":
    app.run()

