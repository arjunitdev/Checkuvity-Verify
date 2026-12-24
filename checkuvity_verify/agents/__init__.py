"""Trust scoring for an uploaded file: Python checks first, then two AI agents explain the result.

SecurityVerificationService (service.py) is the entry point. With OPENAI_API_KEY set and
pyautogen installed it runs the two-agent workflow (workflow.py); otherwise it scores by rules.
"""
