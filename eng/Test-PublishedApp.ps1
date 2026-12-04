<#
.SYNOPSIS
    Starts a published AESCryptoManager.App, checks its window appears, and closes it again.

.DESCRIPTION
    Catches publish-only problems that debug builds and unit tests can't see, such as a missing
    resource index (.pri) that makes the published app crash on start. Used by CI and by
    eng/Build-Release.ps1; a window opens for a moment.
#>
param(
    [Parameter(Mandatory)]
    [string] $AppPath,

    [int] $TimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path $AppPath)) {
    throw "Published app not found: $AppPath"
}

$process = Start-Process -FilePath $AppPath -PassThru
try {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($process.MainWindowHandle -eq 0 -and -not $process.HasExited -and $clock.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        Start-Sleep -Milliseconds 200
        $process.Refresh()
    }

    if ($process.HasExited) {
        throw ('The app exited during startup with code 0x{0:X8}.' -f $process.ExitCode)
    }
    if ($process.MainWindowHandle -eq 0) {
        throw "No window appeared within $TimeoutSeconds seconds."
    }
    if ($process.MainWindowTitle -ne 'AESCryptoManager') {
        throw "Unexpected window title: '$($process.MainWindowTitle)'."
    }

    $startup = [int]$clock.Elapsed.TotalMilliseconds
    [void]$process.CloseMainWindow()
    if (-not $process.WaitForExit(15000)) {
        throw 'The app did not close when asked.'
    }
    if ($process.ExitCode -ne 0) {
        throw "The app exited with code $($process.ExitCode)."
    }

    "Published app OK: window appeared after $startup ms and closed cleanly."
}
finally {
    if (-not $process.HasExited) {
        $process.Kill()
    }
}
