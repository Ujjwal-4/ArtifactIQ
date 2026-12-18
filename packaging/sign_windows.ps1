param(
    [Parameter(Mandatory)][string]$FilePath,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$Thumbprint,
    [switch]$TestCertificate
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
$cert = Get-ChildItem Cert:\CurrentUser\My,Cert:\LocalMachine\My |
    Where-Object { $_.Thumbprint -eq $Thumbprint -and $_.HasPrivateKey -and ($_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.3') } |
    Select-Object -First 1
$now = Get-Date
if (!$cert -or $cert.NotBefore -gt $now -or $cert.NotAfter -le $now) {
    throw 'A current code-signing certificate with a private key is required.'
}
if ($TestCertificate -and $cert.Subject -ne $cert.Issuer) {
    throw 'Test mode requires a self-issued development certificate.'
}
if (!$TestCertificate -and !$cert.Verify()) {
    throw 'The signing certificate must have a trusted chain.'
}
Set-AuthenticodeSignature -LiteralPath $FilePath -Certificate $cert -HashAlgorithm SHA256 | Out-Null
$sig = Get-AuthenticodeSignature -LiteralPath $FilePath
if ($sig.SignerCertificate.Thumbprint -ne $Thumbprint) {
    throw "Missing or unexpected signer for $FilePath."
}
if ($sig.Status -ne 'Valid') {
    if (!$TestCertificate -or $sig.Status -notin @('NotTrusted','UnknownError')) {
        throw $sig.StatusMessage
    }
    Write-Warning "Development signature only. Windows reports $($sig.StatusMessage)"
}
Write-Output "Signed $FilePath with $Thumbprint"
