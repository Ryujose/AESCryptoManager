<#
.SYNOPSIS
    Builds, tests and packages a release into artifacts/release.

.DESCRIPTION
    Produces, all stamped with -Version:
      AESCryptoManager.App-<version>-win-x64.zip     the desktop app, unzip and run
      AESCryptoManager.App-<version>-win-arm64.zip
      AESCryptoManager-<version>-unity.zip            DLLs for a Unity project's Assets/Plugins
      AESCryptoManager.<version>.nupkg / .snupkg      the NuGet package and its symbols
      SHA256SUMS.txt                                  checksums of all of the above
    The app is published with Native AOT. The published x64 app is started, and every page opened, before
    anything is packaged. .github/workflows/release.yml runs exactly this script; it runs the same way locally,
    given Visual Studio's C++ build tools (x64, plus ARM64 for win-arm64).

.EXAMPLE
    ./eng/Build-Release.ps1 -Version 1.0.0-beta.1

.EXAMPLE
    ./eng/Build-Release.ps1 -Version 1.0.0-beta.1 -Runtimes win-x64
    Without the ARM64 C++ build tools: everything but the ARM64 app zip.
#>
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$')]
    [string] $Version,

    # Skips the test run, for quickly checking the packaging itself.
    [switch] $SkipTests,

    # The app builds to publish and zip. win-x64 is always published, since it is the one started and checked.
    [ValidateSet('win-x64', 'win-arm64')]
    [string[]] $Runtimes = @('win-x64', 'win-arm64')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Dotnet {
    & dotnet @args
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet $($args -join ' ') failed with exit code $LASTEXITCODE."
    }
}

$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $root 'artifacts/release'

Push-Location $root
try {
    Remove-Item $output -Recurse -Force -ErrorAction SilentlyContinue
    New-Item $output -ItemType Directory | Out-Null

    Write-Host "== Build and test $Version"
    Invoke-Dotnet build -c Release "-p:Version=$Version" -nologo
    if (-not $SkipTests) {
        Invoke-Dotnet test --solution AESCryptoManager.slnx -c Release --no-build
    }

    Write-Host '== Desktop app'
    $Runtimes = @('win-x64') + @($Runtimes | Where-Object { $_ -ne 'win-x64' })
    foreach ($runtime in $Runtimes) {
        Invoke-Dotnet publish src/AESCryptoManager.App/AESCryptoManager.App.csproj -c Release -r $runtime --self-contained "-p:Version=$Version" -nologo
    }
    & (Join-Path $PSScriptRoot 'Test-PublishedApp.ps1') -AppPath 'artifacts/publish/AESCryptoManager.App/release_win-x64/AESCryptoManager.App.exe' -ExpectedVersion $Version
    foreach ($runtime in $Runtimes) {
        Compress-Archive -Path "artifacts/publish/AESCryptoManager.App/release_$runtime/*" -DestinationPath "$output/AESCryptoManager.App-$Version-$runtime.zip"
    }

    Write-Host '== Unity DLLs'
    Invoke-Dotnet publish src/AESCryptoManager/AESCryptoManager.csproj -f netstandard2.1 -c Release "-p:Version=$Version" -nologo
    $unity = 'artifacts/publish/AESCryptoManager/release_netstandard2.1'
    Compress-Archive -Path "$unity/AESCryptoManager.dll", "$unity/AESCryptoManager.xml", "$unity/BouncyCastle.Cryptography.dll", 'LICENSE', 'THIRD-PARTY-NOTICES.md' -DestinationPath "$output/AESCryptoManager-$Version-unity.zip"

    Write-Host '== NuGet package'
    Invoke-Dotnet pack src/AESCryptoManager/AESCryptoManager.csproj -c Release "-p:Version=$Version" -o $output -nologo

    Write-Host '== Checksums'
    & (Join-Path $PSScriptRoot 'Write-Checksums.ps1') -Directory $output

    Get-ChildItem $output -File | ForEach-Object { '{0,-48} {1,8:N1} MB' -f $_.Name, ($_.Length / 1MB) }
}
finally {
    Pop-Location
}
