# Requires PowerShell 7.4 or later.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SkillPath,
    [string]$Scanner = 'ai-scanner',
    [switch]$Cisco,
    [switch]$Snyk,
    [switch]$AllowSnykUpload,
    [string]$PublicCatalog,
    [switch]$Json,
    [switch]$Markdown
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($Json -and $Markdown) {
    throw 'Choose one report format.'
}
if ($Snyk -and !$AllowSnykUpload) {
    throw 'Snyk sends skill data to its analysis service. Add -AllowSnykUpload to opt in.'
}
if ($PublicCatalog -and $PublicCatalog -notmatch '^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_-]*$') {
    throw 'Use a public skills.sh identifier in the form owner/repo/skill.'
}

$skillDir = (Resolve-Path -LiteralPath $SkillPath).Path
$scannerPath = (Get-Command $Scanner -CommandType Application -ErrorAction Stop).Source
$utf8 = [Text.UTF8Encoding]::new($false)
$scanArgs = @('scan', '--skill', $skillDir)
if ($Json) { $scanArgs += '--json' }
if ($Markdown) { $scanArgs += @('--format', 'markdown') }

if (!$Cisco -and !$Snyk -and !$PublicCatalog) {
    & $scannerPath @scanArgs
    exit $LASTEXITCODE
}

$tempDir = [IO.Directory]::CreateTempSubdirectory('ai-scanner-').FullName
try {
    Push-Location -LiteralPath $tempDir
    try {
        if ($Cisco -or $Snyk) {
            $before = (& $scannerPath fingerprint --skill $skillDir | Out-String).Trim()
            if ($LASTEXITCODE -ne 0 -or $before -notmatch '^[a-f0-9]{64}$') {
                & $scannerPath @scanArgs
                exit $LASTEXITCODE
            }
        }

        foreach ($provider in @('cisco', 'snyk')) {
            if (($provider -eq 'cisco' -and !$Cisco) -or ($provider -eq 'snyk' -and !$Snyk)) { continue }
            $raw = Join-Path $tempDir "$provider.raw.json"
            $record = Join-Path $tempDir "$provider.record.json"
            $vendorExit = $null
            try {
                if ($provider -eq 'cisco') {
                    $vendor = Get-Command 'skill-scanner' -CommandType Application -ErrorAction SilentlyContinue
                    if ($vendor) {
                        $vendorOutput = & $vendor.Source scan $skillDir --format json 2>$null
                        $vendorExit = $LASTEXITCODE
                    }
                } else {
                    $vendor = Get-Command 'snyk-agent-scan' -CommandType Application -ErrorAction SilentlyContinue
                    if ($vendor) {
                        $vendorOutput = & $vendor.Source --json (Join-Path $skillDir 'SKILL.md') 2>$null
                        $vendorExit = $LASTEXITCODE
                    }
                }
            } catch {
                $vendorExit = $null
            }
            if ($null -ne $vendorExit -and $vendorExit -eq 0) {
                [IO.File]::WriteAllText($raw, ($vendorOutput -join "`n"), $utf8)
                $captured = & $scannerPath record --skill $skillDir --provider $provider --report $raw --expected-digest $before
                if ($LASTEXITCODE -eq 0) {
                    [IO.File]::WriteAllText($record, ($captured -join "`n"), $utf8)
                    $scanArgs += @('--evidence', $record)
                    continue
                }
                [Console]::Error.WriteLine("$provider audit could not be tied to the selected bundle. Its report will be imported as unverifiable.")
                $scanArgs += @("--$provider", $raw)
                continue
            }
            [Console]::Error.WriteLine("$provider audit could not be recorded. Local results will still be reported.")
            $scanArgs += @("--$provider", (Join-Path $tempDir "$provider.unavailable.json"))
        }

        if ($PublicCatalog) {
            $catalogPath = Join-Path $tempDir 'catalog.json'
            try {
                $audit = Invoke-RestMethod -Uri "https://skills.sh/api/v1/skills/audit/$PublicCatalog" -TimeoutSec 15 -MaximumRedirection 0
                [IO.File]::WriteAllText($catalogPath, (ConvertTo-Json -InputObject $audit -Depth 20), $utf8)
            } catch {
                [Console]::Error.WriteLine('The public skills.sh audit could not be downloaded.')
            }
            $scanArgs += @('--catalog', $catalogPath)
        }

        & $scannerPath @scanArgs
        $result = $LASTEXITCODE
    } finally {
        Pop-Location
    }
} finally {
    foreach ($name in @('cisco.raw.json', 'cisco.record.json', 'snyk.raw.json', 'snyk.record.json', 'catalog.json')) {
        [IO.File]::Delete((Join-Path $tempDir $name))
    }
    try { [IO.Directory]::Delete($tempDir, $false) } catch [IO.IOException] {}
}
exit $result
