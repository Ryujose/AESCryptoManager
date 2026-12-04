<#
.SYNOPSIS
    Checks that the named files inside a zip carry a valid Authenticode signature from the expected signer.

.EXAMPLE
    ./eng/Test-Signatures.ps1 -ZipPath artifacts/release/AESCryptoManager-1.0.0-unity.zip -FileNames AESCryptoManager.dll
#>
param(
    [Parameter(Mandatory)]
    [string] $ZipPath,

    [Parameter(Mandatory)]
    [string[]] $FileNames,

    # Part of the signing certificate's subject. SignPath Foundation signs our releases.
    [string] $ExpectedSigner = 'SignPath Foundation'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$folder = Join-Path ([IO.Path]::GetTempPath()) ('AESCryptoManager-signatures-' + [Guid]::NewGuid().ToString('N'))
try {
    Expand-Archive -Path $ZipPath -DestinationPath $folder
    $failures = foreach ($name in $FileNames) {
        $file = Join-Path $folder $name
        if (-not (Test-Path $file)) {
            "$name is missing"
            continue
        }

        $signature = Get-AuthenticodeSignature -FilePath $file
        if ($signature.Status -ne 'Valid') {
            "$name is not validly signed ($($signature.Status))"
        }
        elseif ($signature.SignerCertificate.Subject -notlike "*$ExpectedSigner*") {
            "$name is signed by '$($signature.SignerCertificate.Subject)', not '$ExpectedSigner'"
        }
    }

    if ($failures) {
        throw "Signature check failed for $(Split-Path $ZipPath -Leaf): $($failures -join '; ')."
    }

    "Signatures OK in $(Split-Path $ZipPath -Leaf): $($FileNames -join ', ') signed by '$ExpectedSigner'."
}
finally {
    Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue
}
