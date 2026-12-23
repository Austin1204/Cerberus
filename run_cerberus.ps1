<#
.SYNOPSIS
    Starts the Cerberus SOC platform (full Docker stack or local Python/Node fallback)
    and prints all available URLs and API endpoints.
#>

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example" -ForegroundColor Yellow
}

function Show-Endpoints {
    param([bool]$FullStack)

    Write-Host "`n=== Cerberus Available Endpoints ===" -ForegroundColor Cyan
    if ($FullStack) {
        Write-Host "  Frontend UI (React) : http://localhost:5173"
        Write-Host "  Qdrant Dashboard    : http://localhost:6333/dashboard"
        Write-Host "  Neo4j Browser       : http://localhost:7474"
        Write-Host "  n8n Workflows       : http://localhost:5678"
        Write-Host "  PostgreSQL          : localhost:5432"
    }
    Write-Host "  Backend Swagger UI  : http://localhost:8000/docs"
    Write-Host "  Backend ReDoc       : http://localhost:8000/redoc"
    Write-Host "  OpenAPI JSON        : http://localhost:8000/openapi.json"
    Write-Host "  Health Check        : http://localhost:8000/health"
    Write-Host "`n=== FastAPI Routes ===" -ForegroundColor Cyan
    $env:PYTHONPATH = Join-Path $RootDir "backend"
    python -c "from app.main import app; [print(f'  {sorted(r.methods)} {r.path}') for r in app.routes if hasattr(r, 'methods')]"
}

$hasDocker = Get-Command docker -ErrorAction SilentlyContinue
$dockerRunning = $false
if ($hasDocker) {
    cmd /c "docker info >nul 2>nul"
    if ($LASTEXITCODE -eq 0) {
        $dockerRunning = $true
    }
}

if ($dockerRunning) {
    Write-Host "Starting full Cerberus stack with Docker Compose..." -ForegroundColor Green
    docker compose up --build -d
    Show-Endpoints -FullStack $true
    Write-Host "`nTo stop all services: docker compose down" -ForegroundColor DarkGray
} else {
    if ($hasDocker) {
        Write-Host "Docker is installed but Docker Desktop is not running. Falling back to local FastAPI backend..." -ForegroundColor Yellow
    } else {
        Write-Host "Docker not found. Starting local FastAPI backend..." -ForegroundColor Yellow
    }
    $hasNode = Get-Command npm -ErrorAction SilentlyContinue
    if ($hasNode -and (Test-Path (Join-Path $RootDir "frontend/package.json"))) {
        Write-Host "Starting React frontend in a new window..." -ForegroundColor Green
        Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$RootDir/frontend'; npm install; npm run dev"
    } else {
        Write-Host "Node.js/npm not found; skipping frontend dev server." -ForegroundColor DarkYellow
    }

    Show-Endpoints -FullStack ([bool]$hasNode)
    Write-Host "`nStarting Uvicorn on http://localhost:8000 ..." -ForegroundColor Green
    Set-Location (Join-Path $RootDir "backend")
    python -m uvicorn app.main:app --reload --port 8000
}
