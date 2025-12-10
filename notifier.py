"""Notification helpers for verification results."""

from __future__ import annotations

from typing import Iterable, Optional
import os

# Import from local security_agent_service
try:
    from security_agent_service.tools.email_notifier import EmailNotifier
except ImportError as e:
    EmailNotifier = None
    print(f"WARNING: security_agent_service.tools.email_notifier not available: {e}")


class VerificationNotifier:
    def __init__(self) -> None:
        if EmailNotifier is None:
            raise ImportError("EmailNotifier not available - security_agent_service.tools.email_notifier not found")
        self._email = EmailNotifier()
        # Get default recipients from environment variable
        default_recipients = os.getenv("VERIFICATION_EMAIL_RECIPIENTS", "")
        self.default_recipients = [r.strip() for r in default_recipients.split(",") if r.strip()] if default_recipients else []

    def send_mismatch_alert(
        self,
        recipients: Iterable[str],
        subject: str,
        body: str,
    ) -> bool:
        return self._email.send_hash_mismatch_alert(
            recipients=recipients,
            subject=subject,
            body=body,
        )
    
    def send_insecure_file_alert(
        self,
        file_id: str,
        file_name: str,
        verification_status: str,
        security_score: int,
        signature_valid: Optional[bool],
        threats_detected: list,
        recommendations: list,
        recipients: Optional[Iterable[str]] = None,
    ) -> bool:
        """
        Send email alert when a file is not secure.
        
        Args:
            file_id: The file ID
            file_name: The file name
            verification_status: The verification status (blocked|warning|secure|unknown)
            security_score: The security score (0-100)
            signature_valid: Whether the signature is valid
            threats_detected: List of threats detected
            recommendations: List of recommendations
            recipients: Optional list of email recipients. If not provided, uses default recipients.
        
        Returns:
            True if email was sent successfully, False otherwise
        """
        # Use provided recipients or default recipients
        email_recipients = list(recipients) if recipients else self.default_recipients
        
        if not email_recipients:
            print("[NOTIFIER] No email recipients configured - skipping email notification")
            print(f"[NOTIFIER] Set VERIFICATION_EMAIL_RECIPIENTS environment variable with comma-separated email addresses")
            return False
        
        # Check if EmailNotifier is enabled (has SMTP config)
        if not self._email.enabled:
            print("[NOTIFIER] EmailNotifier is not enabled - missing SMTP configuration")
            print(f"[NOTIFIER] Required environment variables:")
            print(f"  - SMTP_HOST (e.g., smtp.gmail.com)")
            print(f"  - SMTP_PORT (e.g., 587)")
            print(f"  - SMTP_USER (your email address)")
            print(f"  - SMTP_PASSWORD (your email password or app password)")
            print(f"  - ALERT_FROM_EMAIL (sender email address)")
            return False
        
        # Determine if file is insecure
        is_insecure = (
            verification_status in ["blocked", "warning"] or
            security_score < 50 or
            (signature_valid is False) or
            (threats_detected and len(threats_detected) > 0)
        )
        
        if not is_insecure:
            print(f"[NOTIFIER] File is secure - no email notification needed")
            return False
        
        # Build email subject
        subject = f"Security Alert: Insecure File Detected - {file_name}"
        
        # Build email body
        body_lines = [
            f"Security Verification Alert",
            f"=" * 50,
            f"",
            f"File Information:",
            f"  - File ID: {file_id}",
            f"  - File Name: {file_name}",
            f"  - Verification Status: {verification_status}",
            f"  - Security Score: {security_score}/100",
            f"  - Signature Valid: {signature_valid if signature_valid is not None else 'Unknown'}",
            f"",
        ]
        
        if threats_detected and len(threats_detected) > 0:
            body_lines.extend([
                f"Threats Detected:",
                *[f"  - {threat}" for threat in threats_detected],
                f"",
            ])
        
        if recommendations and len(recommendations) > 0:
            body_lines.extend([
                f"Recommendations:",
                *[f"  - {rec}" for rec in recommendations],
                f"",
            ])
        
        body_lines.extend([
            f"Action Required:",
            f"  Please review this file and take appropriate security measures.",
            f"",
            f"This is an automated alert from the Checkuvity Verifier service.",
        ])
        
        body = "\n".join(body_lines)
        
        try:
            print(f"[NOTIFIER] Sending insecure file alert to {len(email_recipients)} recipient(s)...")
            print(f"[NOTIFIER] Recipients: {email_recipients}")
            print(f"[NOTIFIER] Subject: {subject}")
            print(f"[NOTIFIER] Body length: {len(body)} characters")
            
            # Check SMTP configuration
            smtp_host = os.getenv("SMTP_HOST", "")
            smtp_port = os.getenv("SMTP_PORT", "")
            smtp_user = os.getenv("SMTP_USER", "")
            smtp_password = os.getenv("SMTP_PASSWORD", "")
            alert_from = os.getenv("ALERT_FROM_EMAIL", "")
            
            print(f"[NOTIFIER] SMTP Configuration:")
            print(f"  - SMTP_HOST: {smtp_host if smtp_host else 'NOT SET'}")
            print(f"  - SMTP_PORT: {smtp_port if smtp_port else 'NOT SET'}")
            print(f"  - SMTP_USER: {smtp_user if smtp_user else 'NOT SET'}")
            print(f"  - SMTP_PASSWORD: {'SET' if smtp_password else 'NOT SET'}")
            print(f"  - ALERT_FROM_EMAIL: {alert_from if alert_from else 'NOT SET'}")
            
            result = self._email.send_hash_mismatch_alert(
                recipients=email_recipients,
                subject=subject,
                body=body,
            )
            if result:
                print(f"[NOTIFIER] Email alert sent successfully")
            else:
                print(f"[NOTIFIER] Failed to send email alert - send_hash_mismatch_alert returned False")
            return result
        except Exception as email_error:
            print(f"[NOTIFIER] ERROR: Failed to send email alert: {email_error}")
            print(f"[NOTIFIER] Error type: {type(email_error).__name__}")
            import traceback
            traceback.print_exc()
            return False


__all__ = ["VerificationNotifier"]

