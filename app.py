"""Application factory for the verification service."""

from __future__ import annotations

import sys
from pathlib import Path

from flask import Flask

# Handle imports for both direct execution and module import
CURRENT_DIR = Path(__file__).resolve().parent

# Add current directory to path for local dependencies
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

# Import controllers - try multiple import methods
verification_blueprint = None
import_error = None

try:
    # Try relative import first
    from .controllers import bp as verification_blueprint
    print("[APP] Successfully imported controllers using relative import")
except ImportError as e1:
    print(f"[APP] Relative import failed: {e1}")
    try:
        # Try absolute import
        from controllers import bp as verification_blueprint
        print("[APP] Successfully imported controllers using absolute import")
    except Exception as e2:
        print(f"[APP] Absolute import failed with exception: {e2}")
        import traceback
        traceback.print_exc()
        try:
            # Try as module
            from verification_service.controllers import bp as verification_blueprint
            print("[APP] Successfully imported controllers using module import")
        except ImportError as e3:
            import_error = f"Relative: {e1}, Absolute: {e2}, Module: {e3}"
            print(f"[APP] ERROR: Failed to import controllers: {import_error}")
            import traceback
            traceback.print_exc()
            # Create a minimal blueprint as fallback
            from flask import Blueprint, jsonify
            verification_blueprint = Blueprint("verification", __name__)
            
            @verification_blueprint.route('/health')
            def health():
                return jsonify({"status": "error", "message": f"Controllers not available: {import_error}"}), 500
            
            @verification_blueprint.route('/upload', methods=['POST'])
            def upload_fallback():
                return jsonify({"error": "Controllers not available", "message": import_error}), 500


def create_app() -> Flask:
    CURRENT_DIR = Path(__file__).resolve().parent
    static_folder = CURRENT_DIR / 'static'
    
    app = Flask(__name__, static_folder=str(static_folder), static_url_path='/static')
    app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size
    
    if verification_blueprint is not None:
        app.register_blueprint(verification_blueprint, url_prefix="/api/verification")
        print(f"[APP] Registered blueprint with {len(verification_blueprint.deferred_functions)} routes")
        # List all registered routes
        for rule in app.url_map.iter_rules():
            print(f"[APP] Route: {rule.rule} -> {rule.endpoint}")
    else:
        print("[APP] WARNING: verification_blueprint is None, using fallback routes")
        @app.route('/api/verification/health')
        def health_fallback():
            from flask import jsonify
            return jsonify({"status": "error", "message": "Controllers not available"}), 500
        
        @app.route('/api/verification/upload', methods=['POST'])
        def upload_fallback():
            from flask import jsonify
            return jsonify({"error": "Controllers not available", "message": "Blueprint not registered"}), 500
    
    # Add catch-all route for 404s to return JSON instead of HTML
    @app.errorhandler(404)
    def not_found(error):
        from flask import jsonify, request
        return jsonify({"error": "Not found", "message": f"Route {request.path} not found"}), 404
    
    @app.route('/')
    def index():
        from flask import send_from_directory
        return send_from_directory(static_folder, 'index.html')
    
    @app.route('/favicon.ico')
    def favicon():
        from flask import send_from_directory
        return send_from_directory(static_folder, 'favicon.ico'), 404  # Return 404 if not found
    
    # Serve static files explicitly
    @app.route('/static/<path:filename>')
    def serve_static(filename):
        from flask import send_from_directory
        return send_from_directory(static_folder, filename)
    
    return app


app = create_app()


if __name__ == "__main__":
    print("=" * 60)
    print("Starting Checkuvity Verifier Server...")
    print("=" * 60)
    print(f"Server running on: http://127.0.0.1:8000")
    print(f"Frontend: http://127.0.0.1:8000/")
    print(f"Health check: http://127.0.0.1:8000/api/verification/health")
    print(f"Upload endpoint: http://127.0.0.1:8000/api/verification/upload")
    print("=" * 60)
    print("Press Ctrl+C to stop the server")
    print("=" * 60)
    app.run(host="0.0.0.0", port=8000, debug=True)

