# Checkuvity Verifier - Quick Start Script with AI Agents
# This script starts the verification service with AI agents enabled

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Checkuvity Verifier - AI Agent Mode" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check if OpenAI API key is set
if (-not $env:OPENAI_API_KEY) {
    Write-Host "WARNING: OPENAI_API_KEY not set" -ForegroundColor Yellow
    Write-Host "AI agents will be disabled. The service will use rule-based verification." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "To enable AI agents:" -ForegroundColor Yellow
    Write-Host "  1. Get your API key from https://platform.openai.com/api-keys" -ForegroundColor Yellow
    Write-Host "  2. Run: `$env:OPENAI_API_KEY='sk-your-key-here'" -ForegroundColor Yellow
    Write-Host "  3. Run this script again" -ForegroundColor Yellow
    Write-Host ""
    
    $response = Read-Host "Continue without AI agents? (y/n)"
    if ($response -ne 'y') {
        Write-Host "Exiting..." -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "✓ OpenAI API key detected" -ForegroundColor Green
    Write-Host "AI agents will be enabled" -ForegroundColor Green
    Write-Host ""
}

# Check if Supabase credentials are set
if (-not $env:SUPABASE_URL -or -not $env:SUPABASE_SERVICE_ROLE_KEY) {
    Write-Host "ERROR: Supabase credentials not set" -ForegroundColor Red
    Write-Host ""
    Write-Host "Required environment variables:" -ForegroundColor Red
    Write-Host "  - SUPABASE_URL" -ForegroundColor Red
    Write-Host "  - SUPABASE_SERVICE_ROLE_KEY" -ForegroundColor Red
    Write-Host ""
    Write-Host "Set them using:" -ForegroundColor Red
    Write-Host "  `$env:SUPABASE_URL='https://your-project.supabase.co'" -ForegroundColor Red
    Write-Host "  `$env:SUPABASE_SERVICE_ROLE_KEY='your-service-role-key'" -ForegroundColor Red
    Write-Host ""
    exit 1
}

Write-Host "✓ Supabase credentials detected" -ForegroundColor Green
Write-Host ""

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Starting Checkuvity Verifier..." -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Start the server
python -m checkuvity_verify

