#!/usr/bin/env python3
"""
Configuration for Security Agent Service
"""

import os
from pathlib import Path
from typing import Dict, Any

# Load environment variables
try:
    from dotenv import load_dotenv
    PROJECT_ROOT = Path(__file__).parent.parent
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        load_dotenv(env_path)
except ImportError:
    pass  # dotenv not required if env vars are set directly


# AutoGen Configuration
AUTOGEN_CONFIG = {
    "model": os.getenv("OPENAI_MODEL", "gpt-3.5-turbo"),
    "api_key": os.getenv("OPENAI_API_KEY", ""),
    "temperature": 0.1,
    "max_tokens": 2000,
    "timeout": 60,
}

# Agent Configuration (2-agent system: Analyzer + Reporter)
AGENT_CONFIG = {
    "analyzer": {
        "max_consecutive_auto_reply": 3,
        "human_input_mode": "NEVER",
        "temperature": 0.1,
    },
    "reporter": {
        "max_consecutive_auto_reply": 3,
        "human_input_mode": "NEVER",
        "temperature": 0.2,
    },
}

# Supabase Configuration
SUPABASE_CONFIG = {
    "url": os.getenv("SUPABASE_URL", ""),
    "service_role_key": os.getenv("SUPABASE_SERVICE_ROLE_KEY", ""),
    "anon_key": os.getenv("SUPABASE_ANON_KEY", ""),
}

# Security Policy: Inverse scoring (start at 100, deduct for issues)
SECURITY_POLICY = {
    "trust_levels": ["trusted", "verified", "suspicious", "blocked"],
    "min_security_score": 70,
    "auto_block_threshold": 30,
    "warning_threshold": 50,
    "score_deductions": {
        "signature_invalid": 70,
        "hash_mismatch": 100,
        "chain_invalid": 25,
        "timestamp_changed": 15,
        "untrusted_key": 20,
        "threats_detected": 30,
    },
    "status_mapping": {
        "secure": {"min_score": 70, "max_score": 100},
        "warning": {"min_score": 50, "max_score": 69},
        "blocked": {"min_score": 0, "max_score": 29},
        "unknown": {"min_score": 30, "max_score": 49},
    },
}

# Agent Version
AGENT_VERSION = "2.0.0-multi-agent"

def get_llm_config(agent_name: str = "default") -> Dict[str, Any]:
    """Get LLM configuration for an agent"""
    agent_config = AGENT_CONFIG.get(agent_name, {})
    
    return {
        "config_list": [{
            "model": AUTOGEN_CONFIG["model"],
            "api_key": AUTOGEN_CONFIG["api_key"],
            "temperature": agent_config.get("temperature", AUTOGEN_CONFIG["temperature"]),
        }],
        "timeout": AUTOGEN_CONFIG.get("timeout", 60),
        "max_tokens": AUTOGEN_CONFIG.get("max_tokens", 2000),
    }

def validate_config() -> bool:
    """Validate required configuration"""
    if not AUTOGEN_CONFIG.get("api_key"):
        print("Warning: OPENAI_API_KEY not set")
        return False
    
    if not SUPABASE_CONFIG.get("url") or not SUPABASE_CONFIG.get("service_role_key"):
        print("Warning: Supabase configuration missing")
        return False
    
    return True

