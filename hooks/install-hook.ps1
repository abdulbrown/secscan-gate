<#
.SYNOPSIS
    Installs the repo-local secscan-gate pre-push hook into a target Git repository.
.DESCRIPTION
    Copies hooks/pre-push into <TargetRepo>\.git\hooks\pre-push so the user's
    existing global pre-push guard chains to it automatically.
    Never modifies core.hooksPath or the global pre-push guard.
.PARAMETER TargetRepo
    Path to the target Git repository.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$TargetRepo
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$GateRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$HookSource = Join-Path $PSScriptRoot "pre-push"

if (-not (Test-Path -LiteralPath $HookSource -PathType Leaf)) {
    throw "Source hook not found: $HookSource"
}

$ResolvedTarget = (Resolve-Path -LiteralPath $TargetRepo).Path
$GitDir = Join-Path $ResolvedTarget ".git"
if (-not (Test-Path -LiteralPath $GitDir)) {
    throw "Target path does not contain a .git directory: $ResolvedTarget"
}

$HooksDir = Join-Path $GitDir "hooks"
if (-not (Test-Path -LiteralPath $HooksDir -PathType Container)) {
    New-Item -ItemType Directory -Path $HooksDir -Force | Out-Null
}

$DestHook = Join-Path $HooksDir "pre-push"
$HomeMarker = Join-Path $HooksDir ".secscan-gate-home"

Copy-Item -LiteralPath $HookSource -Destination $DestHook -Force

# Store POSIX-style gate root path so Git Bash finds src/secscan_gate without editing global config.
$PosixGateRoot = $GateRoot -replace '\\', '/'
if ($PosixGateRoot -match '^([A-Za-z]):/(.*)$') {
    $PosixGateRoot = "/$($Matches[1].ToLower())/$($Matches[2])"
}
[System.IO.File]::WriteAllText($HomeMarker, "$PosixGateRoot`n", [System.Text.UTF8Encoding]::new($false))

Write-Host "Installed secscan-gate pre-push hook at: $DestHook"
Write-Host "Recorded SECSCAN_GATE_HOME marker at:    $HomeMarker"
Write-Host "Note: core.hooksPath was NOT modified; your global pre-push guard will chain to this hook."
