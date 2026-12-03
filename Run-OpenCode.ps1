param(
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$Project = 'demo',
    [string]$Role = 'pentest-supervisor'
)

$ErrorActionPreference = 'Stop'
$roles = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'roles.json') -Raw | ConvertFrom-Json).PSObject.Properties.Name
if ($Role -cnotin $roles) { throw 'Unknown review role' }

$workspace = Join-Path $PSScriptRoot "projects/$Project/review-workspace"
$config = Join-Path $workspace 'opencode.json'
if (-not (Test-Path -LiteralPath $config -PathType Leaf)) { throw "OpenCode workspace is not configured for $Project" }
$settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
$ledger = if ($settings.mcp.servers) { $settings.mcp.servers.ledger } else { $settings.mcp.ledger }
if ($ledger.command.Count -lt 2 -or $ledger.command[-2] -cne '--project' -or $ledger.command[-1] -cne $Project) {
    throw 'OpenCode project binding mismatch'
}
if (-not (Test-Path -LiteralPath (Join-Path $workspace ".opencode/agents/$Role.md") -PathType Leaf)) {
    throw "OpenCode role is not configured: $Role"
}

Push-Location -LiteralPath $workspace
try {
    opencode --agent $Role
    if ($LASTEXITCODE -ne 0) { throw "OpenCode exited with code $LASTEXITCODE" }
} finally {
    Pop-Location
}
