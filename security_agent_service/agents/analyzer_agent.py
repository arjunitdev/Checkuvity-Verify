#!/usr/bin/env python3
"""
Analyzer Agent - Analyzes verification results and determines security implications
"""

import sys
from pathlib import Path
from typing import Dict, Any, Optional

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from autogen import ConversableAgent
    AUTOGEN_AVAILABLE = True
except ImportError:
    AUTOGEN_AVAILABLE = False

from security_agent_service.config import get_llm_config


def create_analyzer_agent(llm_config: Optional[Dict[str, Any]] = None) -> 'ConversableAgent':
    """Create analyzer agent that interprets verification results"""
    if not AUTOGEN_AVAILABLE:
        raise ImportError("autogen library not available")
    
    if llm_config is None:
        llm_config = get_llm_config("analyzer")
    
    system_message = """You are the Analyzer Agent for file security verification.

Your role is to analyze verification results and determine security implications.

INPUT: You receive verification data:
- signature_valid: bool (cryptographic signature check)
- hash_matches: bool (file content unchanged)
- chain_valid: bool (certificate chain valid)
- timestamp_valid: bool (timestamp present)
- trusted: bool (key in trusted registry)
- threats: list (detected threats)
- security_score: int (0-100)

OUTPUT: You provide a security analysis explaining:
1. What the score means
2. Why the score is what it is
3. What issues were found
4. The overall security posture

CRITICAL SCORING RULES (already calculated, you just explain):
- 0 = Content tampered (hash mismatch)
- 85 = Timestamp changed only
- 100 = Perfect security
- 40-70 = Valid but missing security features (chain, timestamp, trust)

Be concise (2-3 sentences) and security-focused. Use technical language.

Example:
"The file has a valid cryptographic signature and unchanged content (hash match), but scores 40/100 due to: untrusted signing key (-20 points), missing certificate chain (-25 points), and no timestamp (-15 points). While not tampered, the lack of trust infrastructure poses moderate risk."
"""
    
    agent = ConversableAgent(
        name="Analyzer",
        system_message=system_message,
        llm_config=llm_config,
        human_input_mode="NEVER",
        max_consecutive_auto_reply=3,
        code_execution_config=False,
    )
    
    return agent

