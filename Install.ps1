param(
  [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$Project = 'demo',
  [ValidateSet(1,2)][int]$OpenCodeMajor,
  [switch]$Apply,
  [switch]$UpdateExisting,
  [switch]$OnlyOpenCode,
  [switch]$Live,
  [switch]$Conductor,
  [switch]$ChatApproval,
  [string]$HermesHome = (Join-Path $HOME '.hermes'),
  [string[]]$Roles = @('pentest-supervisor', 'pentest-web-recon', 'pentest-web-js', 'pentest-api',
                     'pentest-mobile', 'pentest-infra', 'pentest-code',
                     'pentest-validator', 'pentest-critic', 'pentest-risk',
                     'pentest-reporter', 'pentest-qa')
)
$ErrorActionPreference = 'Stop'
$HermesHome = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HermesHome)
Push-Location -LiteralPath $PSScriptRoot
try {
  . (Join-Path $PSScriptRoot 'Review-ProfileName.ps1')
  function CheckExit { if ($LASTEXITCODE -ne 0) { throw "Command failed with exit code $LASTEXITCODE" } }
  if (-not $PSBoundParameters.ContainsKey('OpenCodeMajor')) {
    $version = opencode --version | Out-String
    CheckExit
    if ($version -notmatch '(?m)^\s*v?([12])\.\d+\.\d+\b') {
      throw 'Could not detect OpenCode V1 or V2. Supply -OpenCodeMajor for the intended installation.'
    }
    $OpenCodeMajor = [int]$Matches[1]
  }
  Write-Host "Project: $Project; OpenCode V$OpenCodeMajor; profile root: $HermesHome"
  if (-not $OnlyOpenCode) {
    $knownRoles = (Get-Content -LiteralPath roles.json -Raw | ConvertFrom-Json).PSObject.Properties.Name
    $roles = $Roles | Select-Object -Unique
    foreach ($name in $roles) {
      if ($name -cnotin $knownRoles) { throw "Unknown review role: $name" }
      $profileId = Get-HarnessProfileName -Project $Project -Role $name
      $folder = Join-Path (Join-Path $HermesHome 'profiles') $profileId
      if (Test-Path -LiteralPath $folder) {
        if ($UpdateExisting) { Write-Host "BACKUP AND UPDATE $profileId" } else { Write-Host "SKIP existing $profileId" }
      } else { Write-Host "CREATE $profileId" }
    }
  }
  Write-Host 'Generate project-local OpenCode configuration.'
  if (-not $Apply) { Write-Host 'Dry run only. Use -Apply after reviewing files.'; return }
  Get-Command uv -ErrorAction Stop | Out-Null
  uv sync
  CheckExit
  uv run python -E -m unittest -v
  CheckExit
  $liveRoles = @('pentest-web', 'pentest-web-recon', 'pentest-web-js', 'pentest-api',
                 'pentest-mobile', 'pentest-infra', 'pentest-code', 'pentest-redteam')
  if (-not $OnlyOpenCode) {
    Get-Command hermes -ErrorAction Stop | Out-Null
    foreach ($name in $roles) {
      $profileId = Get-HarnessProfileName -Project $Project -Role $name
      $folder = Join-Path (Join-Path $HermesHome 'profiles') $profileId
      $profileArgs = @('--home', $HermesHome, '--project', $Project, '--profile', $name)
      if ($Live -and $name -in $liveRoles) { $profileArgs += @('--agent-tools', 'terminal', '--agent-tools', 'file') }
      if ($name -eq 'pentest-supervisor' -and $Conductor) { $profileArgs += '--conductor' }
      if ($name -eq 'pentest-supervisor' -and $ChatApproval) { $profileArgs += '--chat-approval' }
      if (Test-Path -LiteralPath $folder) {
        if (-not $UpdateExisting) { continue }
      } else { $profileArgs += '--create-profile' }
      uv run python -E setup.py @profileArgs
      CheckExit
    }
  }
  uv run python -E setup.py --project $Project --opencode $OpenCodeMajor
  CheckExit
  if ($Live) { Write-Host 'Live mode: domain profiles got terminal and file toolsets. They still need --apply and --allow-writes for any write.' }
  if ($Conductor) { Write-Host 'Conductor mode: the supervisor orchestrates from chat. Add -ChatApproval to allow approve/release with the operator phrase.' }
  Write-Host 'Done. Configure provider manually for each new profile. Read README.md and AGENT-LOOP.md.'
} finally {
  Pop-Location
}
