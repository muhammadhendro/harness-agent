function Get-HarnessProfileName {
    param([string]$Project, [string]$Role)

    $projectLabel = $Project.Substring(0, [Math]::Min($Project.Length, 12)).ToLowerInvariant()
    $projectBytes = [Text.Encoding]::UTF8.GetBytes($Project)
    $projectHasher = [Security.Cryptography.SHA256]::Create()
    try {
        $projectHash = [BitConverter]::ToString($projectHasher.ComputeHash($projectBytes))
    } finally {
        $projectHasher.Dispose()
    }
    $projectTag = $projectHash.Replace('-', '').Substring(0, 24).ToLowerInvariant()
    return "review-$projectLabel-$projectTag-$Role"
}
