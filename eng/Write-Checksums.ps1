<#
.SYNOPSIS
    Writes SHA256SUMS.txt for every file in a release folder (default: artifacts/release).

.DESCRIPTION
    Run again whenever the files change, for example after signing replaced the zips.
#>
param(
    [string] $Directory = 'artifacts/release'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$sums = Join-Path $Directory 'SHA256SUMS.txt'
Get-ChildItem $Directory -File |
    Where-Object Name -ne 'SHA256SUMS.txt' |
    Sort-Object Name |
    ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name } |
    Set-Content $sums
