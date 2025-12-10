#!/usr/bin/env python3
"""
Multi-Agent Workflow - 2-agent system for file verification analysis
"""

import os
import sys
from pathlib import Path
from typing import Dict, Any, Optional
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from tools.verification_tools import VerificationTools
from tools.supabase_tools import SupabaseSecurityTools
from tools.public_key_store import PublicKeyStore
from tools.threat_intel_tools import ThreatIntelligenceTools
from security_agent_service.config import SECURITY_POLICY, get_llm_config

try:
    from autogen import ConversableAgent
    AUTOGEN_AVAILABLE = True
except ImportError:
    AUTOGEN_AVAILABLE = False

from agents.analyzer_agent import create_analyzer_agent
from agents.reporter_agent import create_reporter_agent


class MultiAgentVerificationWorkflow:
    """2-agent workflow: Analyzer + Reporter"""
    
    def __init__(self, verification_tools, public_key_store, threat_intel, supabase):
        """Initialize workflow with tools and agents"""
        self.verification_tools = verification_tools
        self.public_key_store = public_key_store
        self.threat_intel = threat_intel
        self.supabase = supabase
        
        if not AUTOGEN_AVAILABLE:
            raise ImportError("autogen not available")
        
        # Create the 2 agents
        try:
            self.analyzer_agent = create_analyzer_agent()
            self.reporter_agent = create_reporter_agent()
            print("[MULTI-AGENT] ✓ Initialized 2 agents: Analyzer + Reporter")
            print(f"[MULTI-AGENT] Using {os.getenv('OPENAI_MODEL', 'gpt-3.5-turbo')} for agents")
        except Exception as e:
            print(f"[MULTI-AGENT] Failed to initialize agents: {e}")
            raise
    
    def verify_file(
        self, 
        file_id: str, 
        file_path: str, 
        user_id: str, 
        file_record: Dict[str, Any], 
        basic_signature_valid: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Verify file using Python tools + 2 AI agents for analysis
        
        Args:
            file_id: File ID
            file_path: Path to file
            user_id: User ID
            file_record: File metadata from database
            basic_signature_valid: Signature validation result from basic verification
            
        Returns:
            Security assessment dictionary
        """
        print(f"[MULTI-AGENT] Starting 2-agent verification for {file_id}")
        
        try:
            # STEP 1: Python tools do the verification work
            print("[MULTI-AGENT] STEP 1: Running Python verification tools...")
            
            # Use basic signature result if provided
            if basic_signature_valid is not None:
                print(f"[MULTI-AGENT] Using basic signature result: {basic_signature_valid}")
                signature_result = {
                    "verified": basic_signature_valid,
                    "signature_valid": basic_signature_valid,
                }
            else:
                signature_result = {
                    "verified": False,
                    "signature_valid": False,
                }
            
            # Get hashes
            hash_result = self.verification_tools.get_file_hashes(file_path)
            
            # Check hash integrity
            stored_hash = file_record.get("original_hash", "").strip().lower()
            current_hash = hash_result.get("pre_signature_hash", "").strip().lower() if hash_result else ""
            hash_matches = stored_hash == current_hash if stored_hash and current_hash else False
            
            print(f"[MULTI-AGENT] Hash check: stored={stored_hash[:16]}..., current={current_hash[:16]}..., match={hash_matches}")
            
            # Check public key trust
            public_key_hash = file_record.get("public_key_hash")
            trusted = False
            if public_key_hash:
                trusted = self.public_key_store.is_trusted(public_key_hash)
            
            # Check for threats
            threats = []
            if public_key_hash:
                threat_check = self.threat_intel.check_public_key(public_key_hash)
                if threat_check.get("is_malicious"):
                    threats.append("Malicious public key detected")
            
            # STEP 2: Calculate score (same logic as before)
            print("[MULTI-AGENT] STEP 2: Calculating security score...")
            score = self._calculate_score(
                signature_valid=signature_result.get("verified", False),
                hash_matches=hash_matches,
                chain_valid=signature_result.get("chain_valid", False),
                timestamp_valid=bool(signature_result.get("timestamp")),
                trusted=trusted,
                threats=threats,
            )
            
            print(f"[MULTI-AGENT] Calculated score: {score}/100")
            
            # Determine status from score
            if score >= 70:
                status = "secure"
            elif score >= 50:
                status = "warning"
            elif score >= 30:
                status = "unknown"
            else:
                status = "blocked"
            
            # STEP 3: Agent 1 (Analyzer) analyzes the results
            print("[MULTI-AGENT] STEP 3: Analyzer Agent analyzing results...")
            analysis = self._run_analyzer_agent(
                signature_valid=signature_result.get("verified", False),
                hash_matches=hash_matches,
                chain_valid=signature_result.get("chain_valid", False),
                timestamp_valid=bool(signature_result.get("timestamp")),
                trusted=trusted,
                threats=threats,
                score=score,
                status=status,
            )
            
            # STEP 4: Agent 2 (Reporter) generates recommendations
            print("[MULTI-AGENT] STEP 4: Reporter Agent generating recommendations...")
            recommendations = self._run_reporter_agent(
                analysis=analysis,
                score=score,
                status=status,
                hash_matches=hash_matches,
                signature_valid=signature_result.get("verified", False),
                trusted=trusted,
            )
            
            # Build response (same format as before)
            verification_details = {
                "signature_verified": signature_result.get("verified", False),
                "chain_valid": signature_result.get("chain_valid", False),
                "timestamp_valid": bool(signature_result.get("timestamp")),
                "hash_matches": hash_matches,
                "hash_mismatch_reasons": [] if hash_matches else ["File content has been modified"],
            }
            
            # Include additional signature details if available
            if signature_result:
                for key in ["cert_subject", "cert_thumbprint", "pre_signature_hash", "post_signature_hash", "signed_hash", "public_key_pem", "errors"]:
                    if key in signature_result:
                        verification_details[key] = signature_result[key]
            
            return {
                "file_id": file_id,
                "security_status": status,
                "security_score": score,
                "public_key_hash": public_key_hash,
                "trusted": trusted,
                "verification_details": verification_details,
                "threats_detected": threats,
                "recommendations": recommendations,
                "ai_analysis": analysis,
                "verified_at": datetime.now().isoformat(),
                "ai_powered": True,
                "agent_count": 2,  # NEW: Shows multi-agent system
            }
            
        except Exception as e:
            print(f"[MULTI-AGENT] Error: {e}")
            import traceback
            traceback.print_exc()
            return self._error_response(file_id, str(e))
    
    def _calculate_score(
        self,
        signature_valid: bool,
        hash_matches: bool,
        chain_valid: bool,
        timestamp_valid: bool,
        trusted: bool,
        threats: list,
    ) -> int:
        """
        Calculate security score using inverse logic (same as before)
        
        Score rules:
        - Content changed (hash mismatch) = 0 points
        - Timestamp only changed = 85 points (100 - 15)
        """
        score = 100  # Start perfect
        
        deductions = SECURITY_POLICY.get("score_deductions", {})
        
        # CRITICAL: Hash mismatch means content changed = ZERO score
        if not hash_matches:
            print("[MULTI-AGENT] Hash mismatch - setting score to 0")
            return 0
        
        # Deduct for issues
        if hash_matches and not timestamp_valid:
            score -= deductions.get("timestamp_changed", 15)
            print(f"[MULTI-AGENT] Timestamp changed - deducting 15 points (score now {score})")
        
        if not signature_valid:
            score -= deductions.get("signature_invalid", 70)
            print(f"[MULTI-AGENT] Invalid signature - deducting 70 points (score now {score})")
        
        if not chain_valid:
            score -= deductions.get("chain_invalid", 25)
            print(f"[MULTI-AGENT] Invalid chain - deducting 25 points (score now {score})")
        
        if not trusted:
            score -= deductions.get("untrusted_key", 20)
            print(f"[MULTI-AGENT] Untrusted key - deducting 20 points (score now {score})")
        
        if threats:
            score -= deductions.get("threats_detected", 30)
            print(f"[MULTI-AGENT] Threats detected - deducting 30 points (score now {score})")
        
        # Clamp to 0-100
        final_score = max(0, min(100, score))
        print(f"[MULTI-AGENT] Final score: {final_score}")
        
        return final_score
    
    def _run_analyzer_agent(
        self,
        signature_valid: bool,
        hash_matches: bool,
        chain_valid: bool,
        timestamp_valid: bool,
        trusted: bool,
        threats: list,
        score: int,
        status: str,
    ) -> str:
        """Run Analyzer Agent to interpret results"""
        try:
            # Build verification context
            context = f"""Analyze these file verification results:

Signature Valid: {signature_valid}
Hash Matches: {hash_matches}
Certificate Chain Valid: {chain_valid}
Timestamp Valid: {timestamp_valid}
Key Trusted: {trusted}
Threats Detected: {len(threats) > 0}
Security Score: {score}/100
Status: {status}

Provide a 2-3 sentence technical analysis explaining what this score means and why."""
            
            # Agent analyzes
            response = self.analyzer_agent.generate_reply(
                messages=[{"role": "user", "content": context}]
            )
            
            analysis_text = response if isinstance(response, str) else str(response)
            print(f"[MULTI-AGENT] Analyzer Agent: {analysis_text[:100]}...")
            return analysis_text
            
        except Exception as e:
            print(f"[MULTI-AGENT] Analyzer Agent failed: {e}")
            return f"Security score: {score}/100. Status: {status}."
    
    def _run_reporter_agent(
        self,
        analysis: str,
        score: int,
        status: str,
        hash_matches: bool,
        signature_valid: bool,
        trusted: bool,
    ) -> list:
        """Run Reporter Agent to generate recommendations"""
        try:
            # Build context for reporter
            context = f"""Based on this security analysis:

{analysis}

Score: {score}/100
Status: {status}
Hash Matches: {hash_matches}
Signature Valid: {signature_valid}
Key Trusted: {trusted}

Generate exactly 3 specific, actionable recommendations for the user."""
            
            # Agent generates recommendations
            response = self.reporter_agent.generate_reply(
                messages=[{"role": "user", "content": context}]
            )
            
            response_text = response if isinstance(response, str) else str(response)
            print(f"[MULTI-AGENT] Reporter Agent: {response_text[:100]}...")
            
            # Parse recommendations from response
            recommendations = []
            for line in response_text.split('\n'):
                line = line.strip()
                # Look for numbered lists or bullet points
                if line and any(line.startswith(prefix) for prefix in ['1.', '2.', '3.', '-', '•', '*']):
                    rec = line.lstrip('123.-•*').strip()
                    if rec:
                        recommendations.append(rec)
            
            # Fallback if parsing fails
            if not recommendations:
                recommendations = [
                    response_text[:200] if response_text else "Review security score and verification details",
                    "Investigate any flagged security issues",
                    "Contact security team if score is below 70"
                ]
            
            return recommendations[:3]  # Return top 3
            
        except Exception as e:
            print(f"[MULTI-AGENT] Reporter Agent failed: {e}")
            return [
                "Review security score and details",
                "Investigate any security issues",
                "Consult security team if needed"
            ]
    
    def _error_response(self, file_id: str, error_msg: str) -> Dict[str, Any]:
        """Generate error response"""
        return {
            "file_id": file_id,
            "security_status": "unknown",
            "security_score": 0,
            "errors": [error_msg],
            "verified_at": datetime.now().isoformat(),
            "ai_powered": True,
            "agent_count": 2,
        }

