param(
    [string]$Role = 'pentest-supervisor',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$Project = 'demo',
    [string]$HermesHome = (Join-Path $HOME '.hermes')
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Review-ProfileName.ps1')
$rolesFile = Join-Path $PSScriptRoot 'roles.json'
$roles = (Get-Content -LiteralPath $rolesFile -Raw | ConvertFrom-Json).PSObject.Properties.Name
if ($Role -cnotin $roles) { throw 'Unknown review role' }

$profileId = Get-HarnessProfileName -Project $Project -Role $Role
$profilePath = Join-Path (Join-Path $HermesHome 'profiles') $profileId
$bindingPath = Join-Path $profilePath 'harness-review.json'
if (-not (Test-Path -LiteralPath $bindingPath -PathType Leaf)) { throw "Review profile is not configured: $profileId" }
$binding = Get-Content -LiteralPath $bindingPath -Raw | ConvertFrom-Json
if ($binding.project -cne $Project -or $binding.role -cne $Role) { throw 'Review profile binding mismatch' }

$priorHermesHome = $env:HERMES_HOME
Push-Location -LiteralPath (Join-Path $PSScriptRoot "projects/$Project/review-workspace")
try {
    $env:HERMES_HOME = (Resolve-Path -LiteralPath $profilePath).Path
    hermes chat
    if ($LASTEXITCODE -ne 0) { throw "Hermes exited with code $LASTEXITCODE" }
} finally {
    $env:HERMES_HOME = $priorHermesHome
    Pop-Location
}
