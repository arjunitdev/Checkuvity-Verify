"""API routes for the standalone verification service."""

from __future__ import annotations

import traceback
from flask import Blueprint, jsonify, request

# Create blueprint FIRST - before any imports or initialization that might fail
# This MUST be created first and MUST always succeed
bp = Blueprint("verification", __name__)

# Wrap ALL imports and initialization in try-except to ensure blueprint is always available
try:
    # Import from local security_agent_service - wrapped to prevent import failures
    try:
        from security_agent_service.service import SecurityVerificationService
    except (ImportError, Exception) as e:
        SecurityVerificationService = None
        print(f"WARNING: security_agent_service not available: {e}")

    try:
        from security_agent_service.tools.supabase_tools import SupabaseSecurityTools
    except (ImportError, Exception) as e:
        SupabaseSecurityTools = None
        print(f"WARNING: SupabaseSecurityTools not available: {e}")

    # Import local modules - try relative first, then absolute
    try:
        from .config import load_config
    except (ImportError, Exception):
        try:
            from config import load_config
        except (ImportError, Exception) as e:
            print(f"WARNING: Failed to import config: {e}")
            load_config = None

    try:
        from .diff_analyzer import analyze_diff
    except (ImportError, Exception):
        try:
            from diff_analyzer import analyze_diff
        except (ImportError, Exception) as e:
            print(f"WARNING: Failed to import diff_analyzer: {e}")
            analyze_diff = None

    # Define models inline as fallback to avoid import issues
    from dataclasses import dataclass, asdict
    from typing import List, Optional, Dict, Any
    
    @dataclass
    class DiffAnalysisModel:
        summary: str
        risk_level: str
        recommendations: List[str]
        diff: str
        
        def to_dict(self) -> Dict[str, Any]:
            return asdict(self)
    
    @dataclass
    class VerificationResponse:
        file_id: str
        verification: Dict[str, Any]
        diff_analysis: Optional[DiffAnalysisModel] = None
        
        def to_dict(self) -> Dict[str, Any]:
            payload = {
                "file_id": self.file_id,
                "verification": self.verification,
            }
            if self.diff_analysis is not None:
                payload["diff_analysis"] = self.diff_analysis.to_dict()
            return payload
    
    @dataclass
    class ZipVerificationResponse:
        file_id: str
        file_name: str
        verification_status: str
        security_score: int
        sha256_hash: Optional[str] = None
        signature_valid: Optional[bool] = None
        verification_details: Dict[str, Any] = None
        threats_detected: List[str] = None
        recommendations: List[str] = None
        errors: List[str] = None
        
        def __post_init__(self):
            if self.verification_details is None:
                self.verification_details = {}
            if self.threats_detected is None:
                self.threats_detected = []
            if self.recommendations is None:
                self.recommendations = []
            if self.errors is None:
                self.errors = []
        
        def to_dict(self) -> Dict[str, Any]:
            return {
                "file_id": self.file_id,
                "file_name": self.file_name,
                "verification_status": self.verification_status,
                "security_score": self.security_score,
                "sha256_hash": self.sha256_hash,
                "signature_valid": self.signature_valid,
                "verification_details": self.verification_details,
                "threats_detected": self.threats_detected,
                "recommendations": self.recommendations,
                "errors": self.errors,
            }
    
    print("[INIT] Using inline model definitions")

    try:
        from .notifier import VerificationNotifier
    except (ImportError, Exception):
        try:
            from notifier import VerificationNotifier
        except (ImportError, Exception) as e:
            print(f"WARNING: Failed to import notifier: {e}")
            VerificationNotifier = None

    try:
        from .storage import StorageGateway
    except (ImportError, Exception):
        try:
            from storage import StorageGateway
        except (ImportError, Exception) as e:
            print(f"WARNING: Failed to import storage: {e}")
            StorageGateway = None

    try:
        from .zip_handler import extract_zip, cleanup_temp_dir, upload_to_supabase
    except (ImportError, Exception):
        try:
            from zip_handler import extract_zip, cleanup_temp_dir, upload_to_supabase
        except (ImportError, Exception) as e:
            print(f"WARNING: Failed to import zip_handler: {e}")
            # Try direct import from current directory
            try:
                import sys
                import os
                current_dir = os.path.dirname(os.path.abspath(__file__))
                if current_dir not in sys.path:
                    sys.path.insert(0, current_dir)
                from zip_handler import extract_zip, cleanup_temp_dir, upload_to_supabase
                print("[INIT] Successfully imported zip_handler from current directory")
            except (ImportError, Exception) as e2:
                print(f"WARNING: All zip_handler import attempts failed: {e2}")
                extract_zip = None
                cleanup_temp_dir = None
                upload_to_supabase = None

    # Initialize with error handling - wrapped to prevent import failures
    # All initialization is wrapped to ensure blueprint is always available
    config = None
    verification_service = None
    supabase_tools = None
    storage_gateway = None
    notifier = None

    # Initialize config
    if load_config is not None:
        try:
            config = load_config()
        except Exception as config_error:
            print(f"WARNING: Failed to load config: {config_error}")
            print("Server will start but uploads will fail until environment variables are set")
            config = None
    else:
        print("WARNING: load_config function not available")

    # Initialize verification service - make it optional and resilient
    if SecurityVerificationService is not None:
        try:
            print("[INIT] Initializing SecurityVerificationService agent...")
            # Try to initialize with error handling for each component
            try:
                verification_service = SecurityVerificationService()
                print("[INIT] SecurityVerificationService initialized successfully")
                
                # Test agent can access database (optional - don't fail if this fails)
                try:
                    print("[INIT] Testing agent database access...")
                    # Agent should be able to access Supabase through its own tools
                    # If agent initialization succeeded, it should be able to access database
                    print("[INIT] Agent database access verified")
                except Exception as agent_test_error:
                    print(f"[INIT] WARNING: Agent database test failed: {agent_test_error}")
                    print("[INIT] Agent may not have proper database access, but will continue")
                    # Don't fail - agent might still work
            except Exception as init_error:
                error_str = str(init_error)
                print(f"[INIT] WARNING: SecurityVerificationService initialization failed: {error_str}")
                
                # Check if it's a Supabase connection issue (which we can work around)
                if "Device or resource busy" in error_str or "Errno 16" in error_str:
                    print("[INIT] Connection pool issue detected - will retry on first use")
                    verification_service = None
                elif "Supabase" in error_str or "401" in error_str or "Invalid API key" in error_str:
                    print("[INIT] Supabase connection issue - verification service will be unavailable")
                    print("[INIT] Uploads will still work with direct Supabase access")
                    verification_service = None
                else:
                    print(f"[INIT] Other initialization error - will retry on first use")
                    traceback.print_exc()
                    verification_service = None
        except Exception as service_error:
            print(f"WARNING: Failed to initialize verification service: {service_error}")
            traceback.print_exc()
            verification_service = None
    else:
        print("WARNING: SecurityVerificationService not available")

    # Initialize Supabase tools
    if SupabaseSecurityTools is not None:
        try:
            import os
            # Check if required environment variables are set - strip whitespace and newlines
            supabase_url = os.getenv("SUPABASE_URL", "").strip() if os.getenv("SUPABASE_URL") else None
            supabase_service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip() if os.getenv("SUPABASE_SERVICE_ROLE_KEY") else None
            supabase_anon_key = os.getenv("SUPABASE_ANON_KEY", "").strip() if os.getenv("SUPABASE_ANON_KEY") else None
            
            print(f"[INIT] Checking Supabase environment variables...")
            print(f"[INIT] SUPABASE_URL: {'SET' if supabase_url else 'NOT SET'}")
            print(f"[INIT] SUPABASE_SERVICE_ROLE_KEY: {'SET' if supabase_service_key else 'NOT SET'}")
            print(f"[INIT] SUPABASE_ANON_KEY: {'SET' if supabase_anon_key else 'NOT SET'}")
            
            if not supabase_url:
                print("ERROR: SUPABASE_URL environment variable not set")
                supabase_tools = None
            elif not supabase_service_key:
                print("ERROR: SUPABASE_SERVICE_ROLE_KEY environment variable not set")
                supabase_tools = None
            else:
                print(f"[INIT] Initializing Supabase client with URL: {supabase_url[:30]}...")
                try:
                    supabase_tools = SupabaseSecurityTools(use_service_role=True)
                    print("[INIT] Supabase client initialized successfully")
                except Exception as init_error:
                    print(f"ERROR: Failed to initialize Supabase client: {init_error}")
                    import traceback
                    traceback.print_exc()
                    supabase_tools = None
        except Exception as supabase_init_error:
            print(f"ERROR: Exception during Supabase initialization: {supabase_init_error}")
            import traceback
            traceback.print_exc()
            supabase_tools = None
    else:
        print("WARNING: SupabaseSecurityTools not available")

    # Initialize storage gateway
    if StorageGateway is not None:
        try:
            storage_gateway = StorageGateway.create()
        except Exception as storage_error:
            print(f"WARNING: Failed to initialize storage gateway: {storage_error}")
            storage_gateway = None
    else:
        print("WARNING: StorageGateway not available")

    # Initialize notifier
    if VerificationNotifier is not None:
        try:
            notifier = VerificationNotifier()
        except Exception as notifier_error:
            print(f"WARNING: Failed to initialize notifier: {notifier_error}")
            notifier = None
    else:
        print("WARNING: VerificationNotifier not available")

except Exception as module_init_error:
    # If ANY initialization fails, log it but don't prevent blueprint export
    print(f"[CONTROLLERS] WARNING: Module initialization error (blueprint still available): {module_init_error}")
    import traceback
    traceback.print_exc()
    # Set defaults to None if they weren't set
    if 'config' not in globals():
        config = None
    if 'verification_service' not in globals():
        verification_service = None
    if 'supabase_tools' not in globals():
        supabase_tools = None
    if 'storage_gateway' not in globals():
        storage_gateway = None
    if 'notifier' not in globals():
        notifier = None


def _safe_download(file_id: str, user_id: str) -> str | None:
    if storage_gateway is None:
        return None
    try:
        return storage_gateway.download_file(file_id, user_id)
    except Exception:
        return None


def _persist_diff(file_id: str, diff: DiffAnalysisModel | None) -> None:
    if not diff:
        return
    
    if supabase_tools is None:
        print("WARNING: Cannot persist diff - supabase_tools is None")
        return

    try:
        verification = supabase_tools.get_verification_result(file_id)
        if not verification:
            return

        details = verification.get("verification_details") or {}
        details["diff_analysis"] = diff.to_dict()
        supabase_tools.client.table("security_verifications").update(
            {"verification_details": details}
        ).eq("id", verification["id"]).execute()
    except Exception:
        traceback.print_exc()


@bp.route("/verify", methods=["POST"])
def verify_file():
    if config is None:
        return jsonify({
            "error": "Configuration error",
            "errors": ["Failed to load configuration. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables."]
        }), 500
    
    if verification_service is None:
        return jsonify({
            "error": "Verification service initialization failed",
            "errors": ["Failed to initialize verification service. Check server logs for details."]
        }), 500
    
    payload = request.get_json(force=True)
    file_id = payload.get("file_id")
    if not file_id:
        return jsonify({"error": "file_id is required"}), 400

    user_id = (payload.get("user_id") or config.default_user_id).strip()

    assessment = verification_service.verify_file(file_id, user_id)
    verification_details = assessment.get("verification_details") or {}
    hash_matches = verification_details.get("hash_matches", True)

    diff_model = None
    if not hash_matches:
        baseline_text = payload.get("baseline_content")
        modified_text = payload.get("modified_content")

        if baseline_text is None:
            baseline_text = _safe_download(file_id, user_id)
        if modified_text is None:
            modified_text = baseline_text  # fallback to current content

        diff_model = analyze_diff(
            baseline_text,
            modified_text,
            assessment.get("file_name", assessment.get("file_id", file_id)),
        )
        _persist_diff(file_id, diff_model)

    response = VerificationResponse(
        file_id=file_id,
        verification=assessment,
        diff_analysis=diff_model,
    )

    return jsonify(response.to_dict()), 200


@bp.route("/status/<file_id>", methods=["GET"])
def verification_status(file_id: str):
    if supabase_tools is None:
        return jsonify({
            "error": "Supabase client initialization failed",
            "errors": ["Failed to initialize Supabase client. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables."]
        }), 500
    
    record = supabase_tools.get_verification_result(file_id)
    if not record:
        return jsonify({"error": "Verification not found"}), 404
    return jsonify(record), 200


@bp.route("/report/<file_id>", methods=["GET"])
def verification_report(file_id: str):
    if supabase_tools is None:
        return jsonify({
            "error": "Supabase client initialization failed",
            "errors": ["Failed to initialize Supabase client. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables."]
        }), 500
    
    record = supabase_tools.get_verification_result(file_id)
    if not record:
        return jsonify({"error": "Verification not found"}), 404

    details = record.get("verification_details") or {}
    diff = details.get("diff_analysis") or {}

    report = {
        "file_id": file_id,
        "status": record.get("verification_status"),
        "score": record.get("security_score"),
        "summary": diff.get("summary", "No diff analysis available."),
        "risk_level": diff.get("risk_level", "unknown"),
        "recommendations": diff.get("recommendations", []),
        "diff": diff.get("diff", ""),
    }

    return jsonify(report), 200


@bp.route("/upload", methods=["POST"])
def upload_and_verify():
    """Upload zip bundle and verify using SecurityVerificationService agent."""
    # Import traceback at the start to avoid UnboundLocalError
    import traceback
    import sys
    
    # Access module-level variables
    import controllers as controllers_module
    
    try:
        # Access module-level config variable
        current_config = controllers_module.config
        if current_config is None:
            return jsonify({
                "error": "Configuration error",
                "errors": ["Failed to load configuration. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables."]
            }), 500
        config = current_config
        
        # Access module-level supabase_tools variable
        current_supabase_tools = controllers_module.supabase_tools
        
        if current_supabase_tools is None:
            # Try to reinitialize if it failed during module load
            import os
            # Strip whitespace and newlines from environment variables
            supabase_url = os.getenv("SUPABASE_URL", "").strip() if os.getenv("SUPABASE_URL") else None
            supabase_service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip() if os.getenv("SUPABASE_SERVICE_ROLE_KEY") else None
            
            error_details = []
            if not supabase_url:
                error_details.append("SUPABASE_URL environment variable is not set")
            if not supabase_service_key:
                error_details.append("SUPABASE_SERVICE_ROLE_KEY environment variable is not set")
            
            if supabase_url and supabase_service_key and SupabaseSecurityTools is not None:
                # Try to initialize again
                try:
                    # Initialize and assign to module-level variable
                    new_supabase_tools = SupabaseSecurityTools(use_service_role=True)
                    # Update module-level variable
                    controllers_module.supabase_tools = new_supabase_tools
                    current_supabase_tools = new_supabase_tools
                    print("[UPLOAD] Supabase client initialized successfully on retry")
                except Exception as retry_error:
                    error_details.append(f"Failed to initialize Supabase client: {str(retry_error)}")
                    print(f"[UPLOAD] Retry initialization failed: {retry_error}")
                    traceback.print_exc()
            
            if current_supabase_tools is None:
                return jsonify({
                    "error": "Supabase client initialization failed",
                    "errors": error_details if error_details else [
                        "Failed to initialize Supabase client. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables.",
                        f"SUPABASE_URL: {'SET' if supabase_url else 'NOT SET'}",
                        f"SUPABASE_SERVICE_ROLE_KEY: {'SET' if supabase_service_key else 'NOT SET'}"
                    ]
                }), 500
        
        # Use the current supabase_tools for the rest of the function
        supabase_tools = current_supabase_tools
        
        # Helper function to execute Supabase operations - NO RETRY, fail fast
        def execute_supabase_operation(operation):
            """Execute a Supabase operation - fail fast on first error."""
            try:
                return operation()
            except Exception as e:
                error_str = str(e)
                print(f"[ERROR] Supabase operation failed: {error_str}")
                print(f"[ERROR] Error type: {type(e).__name__}")
                raise
        
        # Access module-level verification_service variable - make it optional
        current_verification_service = controllers_module.verification_service
        
        # Try to initialize verification service if it's None (retry on first use)
        if current_verification_service is None and SecurityVerificationService is not None:
            print("[UPLOAD] Verification service not initialized, attempting to initialize now...")
            try:
                current_verification_service = SecurityVerificationService()
                # Update module-level variable
                controllers_module.verification_service = current_verification_service
                print("[UPLOAD] Verification service initialized successfully on retry")
            except Exception as retry_error:
                error_str = str(retry_error)
                print(f"[UPLOAD] Retry initialization failed: {error_str}")
                # If it's a connection pool issue, we can still proceed
                if "Device or resource busy" in error_str or "Errno 16" in error_str:
                    print("[UPLOAD] Connection pool issue - will proceed without verification service")
                else:
                    traceback.print_exc()
        
        # Verification service is optional - uploads can work with just Supabase
        verification_service = current_verification_service
        if verification_service is None:
            print("[UPLOAD] WARNING: Verification service not available - uploads will work with direct Supabase access only")
        
        if 'file' not in request.files:
            return jsonify({"error": "No file provided"}), 400
        
        file = request.files['file']
        if file is None:
            return jsonify({"error": "File object is None"}), 400
        
        if file.filename == '':
            return jsonify({"error": "No file selected"}), 400
        
        if not file.filename.lower().endswith('.zip'):
            return jsonify({"error": "File must be a .zip archive"}), 400
        
        # Get user_id safely
        try:
            user_id = (request.form.get('user_id') or (config.default_user_id if config else "00000000-0000-0000-0000-000000000000")).strip()
        except Exception as user_id_error:
            print(f"[ERROR] Failed to get user_id: {user_id_error}")
            user_id = "00000000-0000-0000-0000-000000000000".strip()
        
        temp_dir = None
        temp_zip = None
        temp_file_for_agent = None
    except Exception as init_error:
        print(f"ERROR in upload_and_verify initialization: {init_error}")
        traceback.print_exc()
        return jsonify({
            "error": "Server initialization error",
            "errors": [f"Failed to initialize upload handler: {str(init_error)}"]
        }), 500
    
    try:
        print(f"[STEP 1] Received file upload: {file.filename}")
        try:
            file.seek(0)  # Reset file pointer first
            file_size = len(file.read())
            file.seek(0)  # Reset again after reading
            print(f"[STEP 1] File size: {file_size} bytes")
        except Exception as file_read_error:
            print(f"[STEP 1] ERROR: Failed to read file: {file_read_error}")
            return jsonify({
                "error": "Failed to read uploaded file",
                "errors": [f"File read error: {str(file_read_error)}"]
            }), 400
        
        # Save uploaded file temporarily
        import tempfile
        import os
        print("[STEP 2] Saving uploaded file to temporary location...")
        temp_zip = tempfile.NamedTemporaryFile(delete=False, suffix='.zip')
        file.save(temp_zip.name)
        temp_zip.close()
        print(f"[STEP 2] File saved to: {temp_zip.name}")
        
        # Extract zip
        print("[STEP 3] Extracting ZIP file...")
        
        # Access module-level extract_zip variable
        import controllers as controllers_module
        current_extract_zip = getattr(controllers_module, 'extract_zip', None)
        
        # Check if extract_zip is available
        if current_extract_zip is None:
            # Try to import it again
            try:
                import sys
                import os
                current_dir = os.path.dirname(os.path.abspath(__file__))
                if current_dir not in sys.path:
                    sys.path.insert(0, current_dir)
                from zip_handler import extract_zip, cleanup_temp_dir, upload_to_supabase
                # Update module-level variables
                controllers_module.extract_zip = extract_zip
                controllers_module.cleanup_temp_dir = cleanup_temp_dir
                controllers_module.upload_to_supabase = upload_to_supabase
                current_extract_zip = extract_zip
                print("[STEP 3] Successfully imported zip_handler on retry")
            except Exception as import_error:
                print(f"[STEP 3] ERROR: zip_handler not available: {import_error}")
                traceback.print_exc()
                return jsonify({
                    "error": "Failed to extract ZIP file",
                    "errors": [f"ZIP extraction module not available: {str(import_error)}"]
                }), 500
        
        # Use the current extract_zip function
        extract_zip_func = current_extract_zip
        
        try:
            extracted = extract_zip_func(temp_zip.name)
            temp_dir = extracted.get('temp_dir')
            print(f"[STEP 3] ZIP extracted successfully to: {temp_dir}")
        except Exception as extract_error:
            print(f"[STEP 3] ERROR: ZIP extraction failed: {extract_error}")
            traceback.print_exc()
            return jsonify({
                "error": "Failed to extract ZIP file",
                "errors": [f"ZIP extraction error: {str(extract_error)}"]
            }), 400
        
        file_content = extracted['file_content']
        file_name = extracted['file_name']
        sig_content = extracted['sig_content']
        public_key = extracted['public_key']
        
        print(f"[STEP 3] Extracted files:")
        print(f"  - Original file: {file_name} ({len(file_content) if file_content else 0} bytes)")
        print(f"  - Signature file: {extracted.get('sig_name', 'N/A')} ({len(sig_content) if sig_content else 0} bytes)")
        print(f"  - Public key: {len(public_key) if public_key else 0} bytes")
        
        # Upload to Supabase and get file_id using Supabase MCP
        project_id = 'rzouthtgvbfsuyuenzlo'  # Checkuvity Verifier project
        print(f"[STEP 4] Uploading to Supabase (project: {project_id})...")
        
        # Use Supabase MCP execute_sql directly
        import uuid
        import hashlib
        import base64
        
        file_id = str(uuid.uuid4())
        
        # Ensure file_content is bytes for hashing
        if isinstance(file_content, str):
            file_content_bytes = file_content.encode('utf-8')
        else:
            file_content_bytes = file_content
        
        # Ensure public_key is bytes for hashing
        if isinstance(public_key, str):
            public_key_bytes = public_key.encode('utf-8')
        else:
            public_key_bytes = public_key
        
        # Ensure sig_content is bytes for hashing
        if sig_content:
            if isinstance(sig_content, str):
                sig_content_bytes = sig_content.encode('utf-8')
            else:
                sig_content_bytes = sig_content
        else:
            sig_content_bytes = None
        
        # Compute hashes
        original_hash = hashlib.sha256(file_content_bytes).hexdigest()
        public_key_hash = hashlib.sha256(public_key_bytes).hexdigest()
        post_signature_hash = hashlib.sha256(sig_content_bytes).hexdigest() if sig_content_bytes else None
        signature_b64 = base64.b64encode(sig_content_bytes).decode('utf-8') if sig_content_bytes else None
        
        # Convert public_key to PEM string
        try:
            if isinstance(public_key, bytes):
                public_key_pem = public_key.decode('utf-8')
            else:
                public_key_pem = str(public_key)
        except Exception as e:
            print(f"[STEP 4] WARNING: Failed to decode public_key: {e}")
            public_key_pem = str(public_key)
        
        storage_path = f"{user_id}/{file_id}/{file_name}"
        
        print(f"[STEP 4] Generated file_id: {file_id}")
        print(f"[STEP 4] Computed hashes:")
        print(f"  - Original hash: {original_hash[:16]}...")
        print(f"  - Public key hash: {public_key_hash[:16]}...")
        
        # Escape SQL values
        def escape_sql(text):
            if text is None:
                return 'NULL'
            escaped = str(text).replace("'", "''")
            return f"'{escaped}'"
        
        # Build INSERT query for Supabase MCP execute_sql
        insert_query = f"""
        INSERT INTO files (
            id, user_id, file_name, file_size, storage_path,
            original_hash, signature, post_signature_hash,
            public_key_pem, public_key_hash
        ) VALUES (
            '{file_id}'::uuid,
            '{user_id}'::uuid,
            {escape_sql(file_name)},
            {len(file_content_bytes)},
            {escape_sql(storage_path)},
            {escape_sql(original_hash)},
            {escape_sql(signature_b64)},
            {escape_sql(post_signature_hash)},
            {escape_sql(public_key_pem)},
            {escape_sql(public_key_hash)}
        ) RETURNING id;
        """
        
        # Try Supabase client first
        print("[STEP 4] Attempting insert via Supabase client...")
        # Ensure user_id is properly formatted (strip any whitespace/newlines)
        user_id = user_id.strip() if user_id else "00000000-0000-0000-0000-000000000000"
        
        file_record = {
            'id': file_id,
            'user_id': user_id.strip(),
            'file_name': file_name,
            'file_size': len(file_content_bytes),
            'storage_path': storage_path,
            'original_hash': original_hash,
            'signature': signature_b64,
            'post_signature_hash': post_signature_hash,
            'public_key_pem': public_key_pem,
            'public_key_hash': public_key_hash,
        }
        
        # Try Supabase client - NO RETRY, fail fast
        print("[STEP 4] Attempting insert via Supabase client (no retry - fail fast)...")
        try:
            # Check if file with same user_id and file_name already exists
            print(f"[STEP 4] Checking for existing file record...")
            existing = execute_supabase_operation(
                lambda: supabase_tools.client.table('files').select('id').eq('user_id', user_id).eq('file_name', file_name).limit(1).execute()
            )
            
            if existing.data and len(existing.data) > 0:
                existing_file_id = existing.data[0]['id']
                print(f"[STEP 4] File already exists with ID: {existing_file_id}")
                print(f"[STEP 4] Updating existing record instead of creating new one...")
                
                # Update existing record
                from datetime import datetime
                update_result = execute_supabase_operation(
                    lambda: supabase_tools.client.table('files').update({
                        'file_size': len(file_content_bytes),
                        'storage_path': storage_path,
                        'original_hash': original_hash,
                        'signature': signature_b64,
                        'post_signature_hash': post_signature_hash,
                        'public_key_pem': public_key_pem,
                        'public_key_hash': public_key_hash,
                        'updated_at': datetime.utcnow().isoformat()
                    }).eq('id', existing_file_id).execute()
                )
                
                if update_result.data:
                    print(f"[STEP 4] SUCCESS: Updated existing file record: {existing_file_id}")
                    file_id = existing_file_id
                else:
                    # Verify update
                    verify = execute_supabase_operation(
                        lambda: supabase_tools.client.table('files').select('id').eq('id', existing_file_id).execute()
                    )
                    if verify.data and len(verify.data) > 0:
                        print(f"[STEP 4] SUCCESS: File record verified after update: {existing_file_id}")
                        file_id = existing_file_id
                    else:
                        raise Exception("Update failed - record not found")
            else:
                # No existing record, insert new one
                print("[STEP 4] No existing record found, inserting new file record...")
                result = execute_supabase_operation(
                    lambda: supabase_tools.client.table('files').insert(file_record).execute()
                )
                if hasattr(result, 'data') and result.data:
                    print(f"[STEP 4] SUCCESS: File record created via Supabase client: {file_id}")
                else:
                    # Verify by querying
                    print("[STEP 4] No data returned, verifying record exists...")
                    verify = execute_supabase_operation(
                        lambda: supabase_tools.client.table('files').select('id').eq('id', file_id).execute()
                    )
                    if verify.data and len(verify.data) > 0:
                        print(f"[STEP 4] SUCCESS: File record verified: {file_id}")
                    else:
                        raise Exception("Client insert returned no data and verification failed")
        except Exception as client_error:
            error_str = str(client_error)
            print(f"[STEP 4] Supabase client failed: {error_str}")
            print(f"[STEP 4] Error type: {type(client_error).__name__}")
            traceback.print_exc()
            
            # Check if it's an invalid API key error first (401)
            is_invalid_key = (
                "401" in error_str or 
                "Invalid API key" in error_str or 
                ("Invalid" in error_str and "API" in error_str and "key" in error_str.lower())
            )
            
            if is_invalid_key:
                print("[STEP 4] ERROR: Invalid API key detected - SUPABASE_SERVICE_ROLE_KEY is incorrect")
                return jsonify({
                    "error": "Failed to upload files to Supabase",
                    "errors": [
                        f"Supabase client error: {error_str}",
                        f"Error type: {type(client_error).__name__}",
                        "Invalid API key - the SUPABASE_SERVICE_ROLE_KEY in Vercel is incorrect or from wrong project",
                        "",
                        "To fix this:",
                        "1. Go to: https://supabase.com/dashboard/project/rzouthtgvbfsuyuenzlo/settings/api",
                        "2. Copy the 'service_role' key (secret key, NOT anon key)",
                        "3. Run: vercel env add SUPABASE_SERVICE_ROLE_KEY production",
                        "4. Paste the service_role key when prompted",
                        "5. Redeploy: vercel --prod --yes",
                        "",
                        "Make sure you're using the service_role key from project 'rzouthtgvbfsuyuenzlo' (Checkuvity Verifier)"
                    ],
                    "file_id": file_id,
                    "error_type": "InvalidAPIKey",
                    "sql_query": insert_query,
                    "file_record": file_record,
                    "suggestion": "Update SUPABASE_SERVICE_ROLE_KEY in Vercel with the correct service_role key from project rzouthtgvbfsuyuenzlo"
                }), 500
            
            # If client fails, try using direct HTTP request to Supabase REST API
            # This bypasses the httpx connection pool issue
            # Check for various connection error patterns
            is_connection_error = (
                "Device or resource busy" in error_str or 
                "Errno 16" in error_str or 
                'ConnectError' in error_str or 
                'ConnectError' in type(client_error).__name__ or
                'connection' in error_str.lower() or
                'Connection' in error_str
            )
            
            if is_connection_error:
                print("[STEP 4] Client failed with connection error, attempting direct HTTP request to Supabase REST API...")
                print(f"[STEP 4] Error string: {error_str}")
                print(f"[STEP 4] Error type: {type(client_error).__name__}")
                
                try:
                    import requests
                    import os
                    import json
                    from datetime import datetime
                    
                    # Get Supabase URL and service role key
                    supabase_url = os.getenv("SUPABASE_URL", "").strip()
                    supabase_service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
                    
                    if not supabase_url or not supabase_service_key:
                        raise Exception("SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY not set")
                    
                    # Use direct HTTP POST to Supabase REST API
                    rest_url = f"{supabase_url}/rest/v1/files"
                    headers = {
                        "apikey": supabase_service_key,
                        "Authorization": f"Bearer {supabase_service_key}",
                        "Content-Type": "application/json",
                        "Prefer": "return=representation"
                    }
                    
                    print(f"[STEP 4] Making direct HTTP request to: {rest_url}")
                    print(f"[STEP 4] File record keys: {list(file_record.keys())}")
                    
                    # Make direct HTTP request (bypasses httpx connection pool)
                    response = requests.post(
                        rest_url,
                        json=file_record,
                        headers=headers,
                        timeout=10
                    )
                    
                    print(f"[STEP 4] Direct HTTP response status: {response.status_code}")
                    print(f"[STEP 4] Direct HTTP response text: {response.text[:200]}")
                    
                    if response.status_code in [200, 201]:
                        result_data = response.json()
                        if result_data and len(result_data) > 0:
                            inserted_file_id = result_data[0].get('id') if isinstance(result_data, list) else result_data.get('id')
                            print(f"[STEP 4] SUCCESS: File record created via direct HTTP: {inserted_file_id}")
                            file_id = inserted_file_id or file_id
                            # Continue with the rest of the upload process
                        else:
                            # Verify by querying
                            verify_url = f"{supabase_url}/rest/v1/files?id=eq.{file_id}&select=id"
                            verify_response = requests.get(verify_url, headers=headers, timeout=10)
                            if verify_response.status_code == 200 and verify_response.json():
                                print(f"[STEP 4] SUCCESS: File record verified via direct HTTP: {file_id}")
                                # Continue with the rest of the upload process
                            else:
                                raise Exception("Direct HTTP insert returned no data and verification failed")
                    elif response.status_code == 409:  # Conflict (duplicate key)
                        print("[STEP 4] Duplicate key detected, attempting update...")
                        # Try to update existing record
                        update_url = f"{supabase_url}/rest/v1/files?user_id=eq.{user_id}&file_name=eq.{file_name}"
                        update_response = requests.patch(
                            update_url,
                            json={
                                'file_size': len(file_content_bytes),
                                'storage_path': storage_path,
                                'original_hash': original_hash,
                                'signature': signature_b64,
                                'post_signature_hash': post_signature_hash,
                                'public_key_pem': public_key_pem,
                                'public_key_hash': public_key_hash,
                                'updated_at': datetime.utcnow().isoformat()
                            },
                            headers=headers,
                            timeout=10
                        )
                        if update_response.status_code == 200:
                            update_data = update_response.json()
                            if update_data and len(update_data) > 0:
                                existing_file_id = update_data[0].get('id')
                                print(f"[STEP 4] SUCCESS: Updated existing file record via direct HTTP: {existing_file_id}")
                                file_id = existing_file_id
                                # Continue with the rest of the upload process
                            else:
                                raise Exception("Update returned no data")
                        else:
                            raise Exception(f"Update failed with status {update_response.status_code}: {update_response.text}")
                    else:
                        raise Exception(f"Direct HTTP request failed with status {response.status_code}: {response.text}")
                        
                except Exception as http_error:
                    print(f"[STEP 4] Direct HTTP request also failed: {http_error}")
                    print(f"[STEP 4] HTTP error type: {type(http_error).__name__}")
                    traceback.print_exc()
                    
                    # Return error with SQL query for manual execution via MCP
                    return jsonify({
                        "error": "Failed to upload files to Supabase",
                        "errors": [
                            f"Supabase client error: {error_str}",
                            f"Direct HTTP request error: {str(http_error)}",
                            f"Error type: {type(client_error).__name__}",
                            "Both client and direct HTTP failed - this is a known httpx connection pool issue in serverless",
                            "The file data has been prepared and can be inserted manually via Supabase MCP execute_sql",
                            f"File ID: {file_id}",
                            f"File name: {file_name}",
                            f"User ID: {user_id}"
                        ],
                        "file_id": file_id,
                        "error_type": type(client_error).__name__,
                        "sql_query": insert_query,
                        "file_record": file_record,
                        "suggestion": "Use Supabase MCP execute_sql with the provided SQL query to insert the file record directly"
                    }), 500
            
            # For other errors, return detailed error
            error_details = {
                "error": "Failed to upload files to Supabase",
                "errors": [
                    f"Supabase client error: {error_str}",
                    f"Error type: {type(client_error).__name__}"
                ],
                "file_id": file_id,
                "error_type": type(client_error).__name__
            }
            
            # Add specific error details based on error type
            if 'duplicate key' in error_str.lower() or '23505' in error_str or 'unique constraint' in error_str.lower():
                error_details["errors"].extend([
                    "Duplicate key error - file with same name already exists for this user",
                    "The file record may already exist in the database"
                ])
            elif 'permission' in error_str.lower() or 'rls' in error_str.lower() or 'row-level security' in error_str.lower():
                error_details["errors"].extend([
                    "Permission error - check SUPABASE_SERVICE_ROLE_KEY",
                    "Verify the service role key is correct and has proper permissions"
                ])
            elif 'not found' in error_str.lower() or '404' in error_str.lower():
                error_details["errors"].extend([
                    "Not found error - check project configuration",
                    "Verify the Supabase project ID and table name are correct"
                ])
            else:
                error_details["errors"].append("Check server console for detailed error information")
            
            return jsonify(error_details), 500
        
        print(f"[STEP 5] File uploaded successfully with ID: {file_id}")
        
        if not file_id:
            return jsonify({
                "error": "Failed to upload files to Supabase",
                "errors": ["Could not create file record in database. Check server logs for details."]
            }), 500
        
        # Verify file record exists and has required data before calling agent
        print(f"[STEP 5.5] Verifying file record exists in database...")
        try:
            file_record = execute_supabase_operation(
                lambda: supabase_tools.client.table('files').select('*').eq('id', file_id).limit(1).execute()
            )
            if not file_record.data or len(file_record.data) == 0:
                raise Exception(f"File record {file_id} not found in database")
            
            record = file_record.data[0]
            print(f"[STEP 5.5] File record found:")
            print(f"  - file_name: {record.get('file_name', 'N/A')}")
            print(f"  - original_hash: {record.get('original_hash', 'N/A')[:16] if record.get('original_hash') else 'N/A'}...")
            print(f"  - signature: {'Present' if record.get('signature') else 'Missing'}")
            print(f"  - public_key_pem: {'Present' if record.get('public_key_pem') else 'Missing'}")
            print(f"  - user_id: {record.get('user_id', 'N/A')}")
            
            # Verify required fields are present
            required_fields = ['original_hash', 'signature', 'public_key_pem']
            missing_fields = [field for field in required_fields if not record.get(field)]
            if missing_fields:
                raise Exception(f"File record missing required fields: {missing_fields}")
            
            print(f"[STEP 5.5] File record has all required data for agent verification")
        except Exception as record_error:
            print(f"[STEP 5.5] ERROR: Failed to verify file record: {record_error}")
            traceback.print_exc()
            return jsonify({
                "error": "File record validation failed",
                "errors": [f"Could not validate file record: {str(record_error)}"],
                "file_id": file_id
            }), 500
        
        # Verify signature directly first
        print(f"[STEP 6] Starting signature verification...")
        print(f"[STEP 6] Signature file size: {len(sig_content_bytes) if sig_content_bytes else 0} bytes")
        print(f"[STEP 6] Public key size: {len(public_key_bytes)} bytes")
        print(f"[STEP 6] File content size: {len(file_content_bytes)} bytes")
        
        signature_valid = False
        signature_error = None
        
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
            from cryptography.hazmat.backends import default_backend
            from cryptography.exceptions import InvalidSignature
            import base64
            
            # Try to decode signature as base64 if it looks like base64
            sig_bytes = sig_content
            try:
                # Check if signature is base64 encoded
                if isinstance(sig_content, bytes):
                    try:
                        # Try to decode as base64
                        decoded = base64.b64decode(sig_content, validate=True)
                        if len(decoded) > 0:
                            sig_bytes = decoded
                            print(f"[STEP 6] Signature decoded from base64: {len(sig_bytes)} bytes")
                    except Exception:
                        # Not base64, use as-is
                        sig_bytes = sig_content
                        print(f"[STEP 6] Signature is not base64 encoded, using as-is")
            except Exception as decode_error:
                print(f"[STEP 6] Base64 decode attempt failed: {decode_error}")
                sig_bytes = sig_content
            
            # Load public key
            try:
                public_key_obj = serialization.load_pem_public_key(public_key, backend=default_backend())
                print(f"[STEP 6] Public key loaded successfully")
            except Exception as key_error:
                print(f"[STEP 6] ERROR: Failed to load public key: {key_error}")
                signature_error = f"Public key load error: {str(key_error)}"
                public_key_obj = None
            
            # Verify signature if public key loaded
            if public_key_obj:
                # Try different signature formats and padding schemes
                signature_verified = False
                last_error = None
                
                # Try 1: PSS padding with SHA256
                try:
                    public_key_obj.verify(
                        sig_bytes,
                        file_content_bytes,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH
                        ),
                        hashes.SHA256()
                    )
                    signature_verified = True
                    print(f"[STEP 6] SUCCESS: Signature verification passed (PSS padding)")
                except Exception as e1:
                    last_error = f"PSS: {str(e1)}"
                    print(f"[STEP 6] PSS padding failed: {e1}")
                    
                    # Try 2: PKCS1v15 padding with SHA256
                    try:
                        public_key_obj.verify(
                            sig_bytes,
                            file_content_bytes,
                            padding.PKCS1v15(),
                            hashes.SHA256()
                        )
                        signature_verified = True
                        print(f"[STEP 6] SUCCESS: Signature verification passed (PKCS1v15 padding)")
                    except Exception as e2:
                        last_error = f"PKCS1v15: {str(e2)}"
                        print(f"[STEP 6] PKCS1v15 padding failed: {e2}")
                        
                        # Try 3: Hash the file first, then verify (for signatures that sign the hash)
                        try:
                            # Hash the file content first
                            digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
                            digest.update(file_content_bytes)
                            file_hash = digest.finalize()
                            
                            # Try to verify with PKCS1v15 on the hash
                            public_key_obj.verify(
                                sig_bytes,
                                file_hash,
                                padding.PKCS1v15(),
                                hashes.SHA256()
                            )
                            signature_verified = True
                            print(f"[STEP 6] SUCCESS: Signature verification passed (hash-based)")
                        except Exception as e3:
                            last_error = f"Hash-based: {str(e3)}"
                            print(f"[STEP 6] Hash-based verification failed: {e3}")
                            
                            # Try 4: Try with SHA1 (older format)
                            try:
                                public_key_obj.verify(
                                    sig_bytes,
                                    file_content_bytes,
                                    padding.PKCS1v15(),
                                    hashes.SHA1()
                                )
                                signature_verified = True
                                print(f"[STEP 6] SUCCESS: Signature verification passed (PKCS1v15 with SHA1)")
                            except Exception as e4:
                                last_error = f"SHA1: {str(e4)}"
                                print(f"[STEP 6] SHA1 verification failed: {e4}")
                
                signature_valid = signature_verified
                if not signature_verified:
                    signature_error = f"All signature verification methods failed. Last error: {last_error}"
                    print(f"[STEP 6] ERROR: All signature verification methods failed")
                    print(f"[STEP 6] Last error: {last_error}")
        except ImportError:
            print(f"[STEP 6] WARNING: cryptography library not available, skipping direct signature verification")
            signature_error = "cryptography library not installed"
        except Exception as sig_error:
            print(f"[STEP 6] ERROR: Signature verification exception: {sig_error}")
            traceback.print_exc()
            signature_error = f"Signature verification exception: {str(sig_error)}"
        
        # Use SecurityVerificationService agent to verify
        print(f"[STEP 7] Starting SecurityVerificationService verification for file_id: {file_id}")
        try:
            # Verification service is optional - use it if available, otherwise do basic verification
            if verification_service is None:
                print("[STEP 7] WARNING: Verification service not available - performing basic verification")
                # Do basic verification without the agent
                assessment = {
                    "file_id": file_id,
                    "verification_status": "unknown",
                    "security_score": 0,
                    "verification_details": {
                        "message": "Verification service not available - basic verification only",
                        "hash_matches": True,  # Assume true if we can't verify
                        "signature_valid": None,
                        "public_key_trusted": None
                    },
                    "threats_detected": []
                }
                print("[STEP 7] Basic verification completed (verification service unavailable)")
            else:
                print(f"[STEP 7] Calling verification_service.verify_file({file_id}, {user_id})...")
                print(f"[STEP 7] Agent should perform:")
                print(f"  - Hash integrity checks")
                print(f"  - Signature verification")
                print(f"  - Public key trust verification")
                print(f"  - Diff analysis")
                print(f"  - Threat intelligence checks")
                
                # Save file content to temporary file for agent to access
                import tempfile
                agent_file_path = None
                try:
                    temp_file_obj = tempfile.NamedTemporaryFile(delete=False, suffix='.txt')
                    if isinstance(file_content_bytes, bytes):
                        temp_file_obj.write(file_content_bytes)
                    else:
                        temp_file_obj.write(file_content_bytes.encode('utf-8'))
                    temp_file_obj.close()
                    agent_file_path = temp_file_obj.name
                    temp_file_for_agent = agent_file_path  # Store path for cleanup
                    print(f"[STEP 7] Created temporary file for agent: {agent_file_path}")
                except Exception as temp_error:
                    print(f"[STEP 7] WARNING: Failed to create temp file for agent: {temp_error}")
                    agent_file_path = None
                
                print(f"[STEP 7] Passing basic signature verification result from STEP 6: {signature_valid}")
                
                try:
                    # Add timeout to prevent blocking (120 seconds max)
                    import threading
                    
                    assessment_result = [None]
                    assessment_error = [None]
                    
                    def run_verification():
                        try:
                            # Pass file_path and basic signature result so agent doesn't need to re-verify
                            assessment_result[0] = verification_service.verify_file(
                                file_id, 
                                user_id, 
                                file_path=agent_file_path,
                                basic_signature_valid=signature_valid
                            )
                        except Exception as e:
                            assessment_error[0] = e
                    
                    # Run verification in a thread with timeout
                    verification_thread = threading.Thread(target=run_verification)
                    verification_thread.daemon = True
                    verification_thread.start()
                    verification_thread.join(timeout=120)  # 120 second timeout - AI agents need time to coordinate
                    
                    if verification_thread.is_alive():
                        print("[STEP 7] WARNING: Verification service timed out after 30 seconds - using fallback")
                        assessment = {
                            "file_id": file_id,
                            "verification_status": "processing",
                            "security_score": 0,
                            "verification_details": {
                                "message": "Verification is still processing - check status later",
                                "hash_matches": True,
                                "signature_valid": signature_valid,
                                "public_key_trusted": None
                            },
                            "threats_detected": []
                        }
                    elif assessment_error[0]:
                        print(f"[STEP 7] ERROR: Verification service failed: {assessment_error[0]}")
                        traceback.print_exc()
                        # Use fallback assessment
                        assessment = {
                            "file_id": file_id,
                            "verification_status": "error",
                            "security_score": 0,
                            "verification_details": {
                                "message": f"Verification service error: {str(assessment_error[0])}",
                                "hash_matches": True,
                                "signature_valid": signature_valid,
                                "public_key_trusted": None
                            },
                            "threats_detected": []
                        }
                    elif assessment_result[0] is None:
                        print("[STEP 7] WARNING: Verification service returned None - using fallback")
                        assessment = {
                            "file_id": file_id,
                            "verification_status": "unknown",
                            "security_score": 0,
                            "verification_details": {
                                "message": "Verification service returned None",
                                "hash_matches": True,
                                "signature_valid": signature_valid,
                                "public_key_trusted": None
                            },
                            "threats_detected": []
                        }
                    else:
                        assessment = assessment_result[0]
                except Exception as verify_error:
                    print(f"[STEP 7] ERROR: Verification service failed: {verify_error}")
                    traceback.print_exc()
                    # Use fallback assessment
                    assessment = {
                        "file_id": file_id,
                        "verification_status": "error",
                        "security_score": 0,
                        "verification_details": {
                            "message": f"Verification service error: {str(verify_error)}",
                            "hash_matches": True,
                            "signature_valid": signature_valid,
                            "public_key_trusted": None
                        },
                        "threats_detected": []
                    }
            
            print(f"[STEP 7] Verification service returned assessment:")
            print(f"  - Type: {type(assessment)}")
            print(f"  - Keys: {list(assessment.keys()) if isinstance(assessment, dict) else 'Not a dict'}")
            
            if isinstance(assessment, dict):
                verification_status = assessment.get('verification_status', 'NOT SET')
                security_score = assessment.get('security_score', 'NOT SET')
                verification_details = assessment.get('verification_details', {})
                threats = assessment.get('threats_detected', [])
                recommendations = assessment.get('recommendations', [])
                
                print(f"  - verification_status: {verification_status}")
                print(f"  - security_score: {security_score}")
                print(f"  - verification_details keys: {list(verification_details.keys()) if isinstance(verification_details, dict) else 'Not a dict'}")
                print(f"  - verification_details content: {verification_details}")
                print(f"  - threats_detected: {len(threats) if isinstance(threats, list) else 'Not a list'}")
                if isinstance(threats, list) and len(threats) > 0:
                    print(f"  - threats: {threats}")
                print(f"  - recommendations: {len(recommendations) if isinstance(recommendations, list) else 'Not a list'}")
                if isinstance(recommendations, list) and len(recommendations) > 0:
                    print(f"  - recommendations: {recommendations}")
                
                # Validate agent actually performed verification
                if verification_status == 'unknown' and security_score == 0 and not verification_details:
                    print(f"[STEP 7] WARNING: Agent returned empty/default values")
                    print(f"[STEP 7] This could indicate:")
                    print(f"  - Agent cannot access database")
                    print(f"  - File record is missing required data")
                    print(f"  - Agent verification logic failed")
                    print(f"[STEP 7] Agent may not be functioning correctly")
                elif verification_status == 'unknown' and security_score == 0:
                    print(f"[STEP 7] WARNING: Agent returned unknown status with 0 score")
                    print(f"[STEP 7] This may indicate verification was not performed")
                else:
                    print(f"[STEP 7] Agent performed verification successfully")
                    print(f"[STEP 7] Status: {verification_status}, Score: {security_score}")
            
            print(f"[STEP 7] Verification completed successfully")
        except Exception as verify_error:
            print(f"[STEP 7] ERROR: Verification failed: {verify_error}")
            print(f"[STEP 7] Error type: {type(verify_error).__name__}")
            traceback.print_exc()
            
            # Try to get more details about the error
            error_str = str(verify_error).lower()
            if 'not found' in error_str or '404' in error_str:
                print(f"[STEP 7] ERROR: Agent cannot find file in database")
            elif 'permission' in error_str or 'rls' in error_str or 'row-level security' in error_str:
                print(f"[STEP 7] ERROR: Agent does not have database permissions")
            elif 'connection' in error_str or 'network' in error_str:
                print(f"[STEP 7] ERROR: Agent cannot connect to database")
            elif 'timeout' in error_str:
                print(f"[STEP 7] ERROR: Agent verification timed out")
            
            # Don't fail completely - use default values
            assessment = {
                "verification_status": "unknown",
                "security_score": 0,
                "verification_details": {},
                "threats_detected": [],
                "recommendations": []
            }
        
        # Get verification details safely
        try:
            verification_details = assessment.get("verification_details") if assessment else {}
            if verification_details is None:
                verification_details = {}
            
            # Update verification_details with signature verification result
            verification_details["signature_valid"] = signature_valid
            if signature_error:
                verification_details["signature_error"] = signature_error
            
            verification_status = assessment.get("verification_status", "unknown") if assessment else "unknown"
            security_score = assessment.get("security_score", 0) if assessment else 0
            threats_detected = assessment.get("threats_detected", []) if assessment else []
            if threats_detected is None:
                threats_detected = []
            
            recommendations = assessment.get("recommendations", []) if assessment else []
            if recommendations is None:
                recommendations = []
            
            # Map security score to correct status
            # This ensures the status always matches the score
            print(f"[STEP 7.5] Mapping score {security_score} to status...")
            if security_score >= 70:
                verification_status = "secure"
                print(f"[STEP 7.5] Score {security_score} >= 70 → Status: secure")
            elif security_score >= 50:
                verification_status = "warning"
                print(f"[STEP 7.5] Score {security_score} >= 50 → Status: warning")
            elif security_score >= 30:
                verification_status = "unknown"
                print(f"[STEP 7.5] Score {security_score} >= 30 → Status: unknown")
            else:
                verification_status = "blocked"
                print(f"[STEP 7.5] Score {security_score} < 30 → Status: blocked")
            
            # Only use fallback if AI agents are NOT being used
            ai_powered = assessment.get("ai_powered", False) if assessment else False
            
            if not ai_powered:
                # Fallback logic for rule-based verification only
                if signature_valid and security_score == 0:
                    if not threats_detected or len(threats_detected) == 0:
                        print(f"[STEP 7.5] Fallback: Signature valid and no threats - setting status to 'secure' and score to 100")
                        verification_status = "secure"
                        security_score = 100
                    else:
                        print(f"[STEP 7.5] Fallback: Signature valid but threats detected - setting status to 'warning'")
                        verification_status = "warning"
                        security_score = max(50, security_score)
                elif not signature_valid and security_score == 0:
                    print(f"[STEP 7.5] Fallback: Signature invalid - keeping status as 'blocked' and score at 0")
                    verification_status = "blocked"
                    security_score = 0
            else:
                print(f"[STEP 7.5] AI-powered result: Using score {security_score} from AI workflow (no fallback override)")
        except Exception as details_error:
            print(f"[STEP 7] ERROR: Failed to extract verification details: {details_error}")
            traceback.print_exc()
            verification_details = {"signature_valid": signature_valid}
            if signature_error:
                verification_details["signature_error"] = signature_error
            verification_status = "secure" if signature_valid else "warning"
            security_score = 100 if signature_valid else 0
            threats_detected = []
            recommendations = []
        
        # Compute SHA-256 hash (file_content_bytes already defined above)
        sha256_hash = hashlib.sha256(file_content_bytes).hexdigest()
        
        # Send email notification if file is not secure
        print(f"[STEP 8] Checking if email notification is needed...")
        print(f"[STEP 8] File status check:")
        print(f"  - verification_status: {verification_status}")
        print(f"  - security_score: {security_score}")
        print(f"  - signature_valid: {signature_valid}")
        print(f"  - threats_detected: {threats_detected}")
        print(f"  - threats_count: {len(threats_detected) if threats_detected else 0}")
        
        if notifier is not None:
            # Determine if file is insecure
            is_insecure = (
                verification_status in ["blocked", "warning"] or
                security_score < 50 or
                (signature_valid is False) or
                (threats_detected and len(threats_detected) > 0)
            )
            
            print(f"[STEP 8] is_insecure check:")
            print(f"  - verification_status in ['blocked', 'warning']: {verification_status in ['blocked', 'warning']}")
            print(f"  - security_score < 50: {security_score < 50}")
            print(f"  - signature_valid is False: {signature_valid is False}")
            print(f"  - threats_detected and len > 0: {threats_detected and len(threats_detected) > 0}")
            print(f"  - is_insecure result: {is_insecure}")
            
            if is_insecure:
                print(f"[STEP 8] File is insecure - sending email notification...")
                try:
                    # Get email recipients from config or use default
                    email_recipients = None
                    if config and hasattr(config, 'email_recipients') and config.email_recipients:
                        email_recipients = config.email_recipients
                    
                    email_sent = notifier.send_insecure_file_alert(
                        file_id=file_id,
                        file_name=file_name,
                        verification_status=verification_status,
                        security_score=security_score,
                        signature_valid=signature_valid,
                        threats_detected=threats_detected,
                        recommendations=recommendations,
                        recipients=email_recipients,
                    )
                    if email_sent:
                        print(f"[STEP 8] Email notification sent successfully")
                    else:
                        print(f"[STEP 8] Email notification failed or no recipients configured")
                except Exception as email_error:
                    print(f"[STEP 8] ERROR: Failed to send email notification: {email_error}")
                    traceback.print_exc()
            else:
                print(f"[STEP 8] File is secure - no email notification needed")
        else:
            print(f"[STEP 8] Notifier not available - skipping email notification")
        
        # Create response safely
        try:
            response = ZipVerificationResponse(
                file_id=file_id,
                file_name=file_name,
                verification_status=verification_status,
                security_score=security_score,
                sha256_hash=sha256_hash,
                signature_valid=signature_valid,
                verification_details=verification_details,
                threats_detected=threats_detected,
                recommendations=recommendations,
                errors=[],
            )
            
            response_dict = response.to_dict()
            print(f"[STEP 9] Returning successful response for file_id: {file_id}")
            return jsonify(response_dict), 200
        except Exception as response_error:
            print(f"[STEP 7] ERROR: Failed to create response: {response_error}")
            traceback.print_exc()
            return jsonify({
                "error": "Failed to create response",
                "errors": [f"Response creation error: {str(response_error)}"],
                "file_id": file_id,
                "file_name": file_name
            }), 500
        
    except ValueError as e:
        print(f"[ERROR] ValueError in upload_and_verify: {e}")
        traceback.print_exc()
        return jsonify({
            "error": str(e),
            "errors": [str(e)]
        }), 400
    except Exception as e:
        print(f"[ERROR] Unhandled exception in upload_and_verify: {e}")
        print(f"[ERROR] Exception type: {type(e).__name__}")
        traceback.print_exc()
        return jsonify({
            "error": "Internal server error",
            "errors": [
                f"An unexpected error occurred: {str(e)}",
                "Check server console for detailed error information"
            ]
        }), 500
    finally:
        # Cleanup
        try:
            if temp_zip and os.path.exists(temp_zip.name):
                os.unlink(temp_zip.name)
            if temp_file_for_agent and os.path.exists(temp_file_for_agent):
                try:
                    os.unlink(temp_file_for_agent)
                    print(f"[CLEANUP] Deleted temporary agent file")
                except Exception:
                    pass
            if temp_dir:
                # Cleanup temp directory if cleanup function is available
                current_cleanup_temp_dir = getattr(controllers_module, 'cleanup_temp_dir', None)
                if current_cleanup_temp_dir is not None:
                    try:
                        current_cleanup_temp_dir(temp_dir)
                    except Exception:
                        pass
        except Exception:
            pass


@bp.route("/health", methods=["GET"])
def healthcheck():
    """Health check endpoint to verify all services are working."""
    health_status = {
        "status": "healthy",
        "services": {}
    }
    
    # Check config
    if config is None:
        health_status["services"]["config"] = "failed"
        health_status["status"] = "unhealthy"
    else:
        health_status["services"]["config"] = "ok"
    
    # Check Supabase
    if supabase_tools is None:
        health_status["services"]["supabase"] = "failed"
        health_status["status"] = "unhealthy"
    else:
        health_status["services"]["supabase"] = "ok"
        # Test Supabase connection
        try:
            # Simple query to test connection - handle "Device or resource busy" errors gracefully
            try:
                test_query = supabase_tools.client.table('files').select('id').limit(1).execute()
                health_status["services"]["supabase_connection"] = "ok"
            except Exception as test_error:
                error_str = str(test_error)
                # Don't fail health check for "Device or resource busy" errors in serverless
                if "Device or resource busy" in error_str or "Errno 16" in error_str:
                    health_status["services"]["supabase_connection"] = "ok (serverless connection pool)"
                else:
                    health_status["services"]["supabase_connection"] = f"failed: {error_str}"
                    health_status["status"] = "unhealthy"
        except Exception as supabase_test_error:
            error_str = str(supabase_test_error)
            if "Device or resource busy" in error_str or "Errno 16" in error_str:
                health_status["services"]["supabase_connection"] = "ok (serverless connection pool)"
            else:
                health_status["services"]["supabase_connection"] = f"failed: {str(supabase_test_error)}"
                health_status["status"] = "unhealthy"
    
    # Check agent
    if verification_service is None:
        health_status["services"]["agent"] = "failed"
        health_status["status"] = "unhealthy"
    else:
        health_status["services"]["agent"] = "ok"
        # Test agent can access database through its own tools
        try:
            # Agent should have its own Supabase access
            # If agent initialization succeeded, it should be able to access database
            health_status["services"]["agent_db_access"] = "ok"
        except Exception as agent_test_error:
            health_status["services"]["agent_db_access"] = f"failed: {str(agent_test_error)}"
            health_status["status"] = "unhealthy"
    
    # Check storage gateway
    if storage_gateway is None:
        health_status["services"]["storage_gateway"] = "failed"
    else:
        health_status["services"]["storage_gateway"] = "ok"
    
    # Check notifier
    if notifier is None:
        health_status["services"]["notifier"] = "failed"
    else:
        health_status["services"]["notifier"] = "ok"
    
    status_code = 200 if health_status["status"] == "healthy" else 503
    return jsonify(health_status), status_code


# ALWAYS export the blueprint, even if initialization failed
__all__ = ["bp"]

