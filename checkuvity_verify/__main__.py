"""Run the service locally: python -m checkuvity_verify"""

from . import create_app

if __name__ == "__main__":
    print("Checkuvity-Verify on http://127.0.0.1:8000  (health: /api/verification/health)")
    create_app().run(host="0.0.0.0", port=8000, debug=True)
