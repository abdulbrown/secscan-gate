<#
.SYNOPSIS
    Adds the WSL mcpdock self-hosted Git remote to a local repository.
.DESCRIPTION
    Configures remote `selfhosted` using Git's ext:: transport over WSL (`mcpdock`)
    and enables `protocol.ext.allow=user` strictly in the target repository's local
    git config (never globally).
.PARAMETER RepoName
    Bare repository name inside /home/mcp/git/<RepoName>.git.
.PARAMETER TargetRepo
    Path to the local Git repository (default: current directory).
.PARAMETER RemoteName
    Git remote name (default: selfhosted).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$RepoName,

    [Parameter(Mandatory = $false)]
    [string]$TargetRepo = ".",

    [Parameter(Mandatory = $false)]
    [string]$RemoteName = "selfhosted"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ResolvedTarget = (Resolve-Path -LiteralPath $TargetRepo).Path
$RemoteUrl = "ext::wsl -d mcpdock -u mcp -- %S /home/mcp/git/$RepoName.git"

# Enable ext:: protocol ONLY for this repository (never --global).
& git -C $ResolvedTarget config --local protocol.ext.allow user
if ($LASTEXITCODE -ne 0) {
    throw "Failed to set local protocol.ext.allow=user on $ResolvedTarget"
}

$existingRemotes = & git -C $ResolvedTarget remote
if ($LASTEXITCODE -ne 0) {
    throw "Failed to list git remotes in $ResolvedTarget"
}

if ($existingRemotes -contains $RemoteName) {
    & git -C $ResolvedTarget remote set-url $RemoteName $RemoteUrl
} else {
    & git -C $ResolvedTarget remote add $RemoteName $RemoteUrl
}
if ($LASTEXITCODE -ne 0) {
    throw "Failed to configure remote '$RemoteName' in $ResolvedTarget"
}

Write-Host "Configured remote '$RemoteName' in $ResolvedTarget"
Write-Host "  URL:                $RemoteUrl"
Write-Host "  protocol.ext.allow: user (repo-local only)"
