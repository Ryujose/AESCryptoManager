<#
.SYNOPSIS
    Starts a published AESCryptoManager.App, opens every page, and closes it again.

.DESCRIPTION
    Catches publish-only problems that debug builds and unit tests can't see: a missing resource index (.pri)
    that makes the app crash on start, or a page that crashes only in the Native AOT build (as the Values page
    did when a list it shows was declared as an interface). Also checks that AESCryptoManager.App.exe carries
    the product metadata SignPath requires, since with Native AOT it is the only file of ours in the app.
    Used by CI and by eng/Build-Release.ps1; a window opens for a few seconds.
#>
param(
    [Parameter(Mandatory)]
    [string] $AppPath,

    # When given, the exe's product version must be exactly this (the release version).
    [string] $ExpectedVersion,

    # The menu items to open, each of which must show a page with that title.
    [string[]] $Pages = @('Text', 'Values', 'Files', 'Batch', 'Log', 'Inspect', 'Keys'),

    [int] $TimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path $AppPath)) {
    throw "Published app not found: $AppPath"
}

$info = (Get-Item $AppPath).VersionInfo
if ($info.ProductName -ne 'AESCryptoManager' -or $info.CompanyName -ne 'Jose Luis Guerra Infante') {
    throw "The exe's metadata doesn't name the product: '$($info.ProductName)' by '$($info.CompanyName)'."
}
if ($ExpectedVersion -and $info.ProductVersion -ne $ExpectedVersion) {
    throw "The exe's product version is '$($info.ProductVersion)', expected '$ExpectedVersion'."
}

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$automation = [Windows.Automation.AutomationElement]

function Find-Element([Windows.Automation.AutomationElement] $Root, [string] $Name, [Windows.Automation.ControlType] $Type) {
    $condition = [Windows.Automation.AndCondition]::new([Windows.Automation.Condition[]]@(
        [Windows.Automation.PropertyCondition]::new($automation::NameProperty, $Name),
        [Windows.Automation.PropertyCondition]::new($automation::ControlTypeProperty, $Type)))
    return , @($Root.FindAll([Windows.Automation.TreeScope]::Descendants, $condition))
}

# The page's title: a text named like the page that isn't the menu item's own label.
function Test-PageTitle([Windows.Automation.AutomationElement] $Window, [string] $Name) {
    $walker = [Windows.Automation.TreeWalker]::ControlViewWalker
    foreach ($text in (Find-Element $Window $Name ([Windows.Automation.ControlType]::Text))) {
        $inMenu = $false
        $parent = $walker.GetParent($text)
        while ($null -ne $parent -and $parent.Current.ControlType -ne [Windows.Automation.ControlType]::Window) {
            if ($parent.Current.ControlType -eq [Windows.Automation.ControlType]::ListItem) {
                $inMenu = $true
                break
            }
            $parent = $walker.GetParent($parent)
        }
        if (-not $inMenu) {
            return $true
        }
    }
    return $false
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

    $window = $automation::FromHandle($process.MainWindowHandle)
    foreach ($page in $Pages) {
        $items = Find-Element $window $page ([Windows.Automation.ControlType]::ListItem)
        if ($items.Count -eq 0) {
            throw "The menu has no '$page' item."
        }
        $items[0].GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()

        $shown = [Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-PageTitle $window $page)) {
            $process.Refresh()
            if ($process.HasExited) {
                throw ('The app crashed opening the {0} page, with code 0x{1:X8}.' -f $page, $process.ExitCode)
            }
            if ($shown.Elapsed.TotalSeconds -gt 10) {
                throw "The $page page didn't appear."
            }
            Start-Sleep -Milliseconds 200
        }
    }

    [void]$process.CloseMainWindow()
    if (-not $process.WaitForExit(15000)) {
        throw 'The app did not close when asked.'
    }
    if ($process.ExitCode -ne 0) {
        throw "The app exited with code $($process.ExitCode)."
    }

    "Published app OK: window appeared after $startup ms, $($Pages.Count) pages opened, closed cleanly."
}
finally {
    if (-not $process.HasExited) {
        $process.Kill()
    }
}
