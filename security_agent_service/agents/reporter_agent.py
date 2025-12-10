#!/usr/bin/env python3
"""
Reporter Agent - Generates recommendations and final report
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


def create_reporter_agent(llm_config: Optional[Dict[str, Any]] = None) -> 'ConversableAgent':
    """Create reporter agent that generates recommendations"""
    if not AUTOGEN_AVAILABLE:
        raise ImportError("autogen library not available")
    
    if llm_config is None:
        llm_config = get_llm_config("reporter")
    
    system_message = """You are the Reporter Agent for file security verification.

Your role is to generate actionable recommendations based on security analysis.

INPUT: You receive:
- Security analysis from Analyzer Agent
- Verification results (signature, hash, trust, score)
- Identified issues

OUTPUT: You provide 3 specific, actionable recommendations.

RECOMMENDATION GUIDELINES:
- Be specific and actionable (not generic advice)
- Prioritize by severity (critical issues first)
- Focus on what the user can DO to improve security

SCORE-BASED PRIORITIES:
- Score 0: "DO NOT USE THIS FILE. Content has been modified."
- Score 1-29: "File is severely compromised. Investigate immediately."
- Score 30-49: "Multiple security issues. Manual review required."
- Score 50-69: "Minor issues present. Proceed with caution."
- Score 70+: "File is secure. Minor improvements possible."

ISSUE-SPECIFIC RECOMMENDATIONS:
- Hash mismatch: "File content modified - do not trust"
- Untrusted key: "Add key to trusted registry or verify signer identity"
- No timestamp: "Request timestamped signature from signer"
- No cert chain: "Obtain code signing certificate from CA"
- Invalid signature: "Re-sign file with valid private key"

Output EXACTLY 3 recommendations as a numbered list. Be concise.

Example:
1. Add the signing key (hash: bb2f7be...) to your trusted key registry after verifying the signer's identity
2. Request a timestamped signature to prove signing time and prevent post-dated tampering
3. Consider using a code signing certificate from a trusted CA instead of raw key pairs
"""
    
    agent = ConversableAgent(
        name="Reporter",
        system_message=system_message,
        llm_config=llm_config,
        human_input_mode="NEVER",
        max_consecutive_auto_reply=3,
        code_execution_config=False,
    )
    
    return agent

