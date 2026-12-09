# Creates a self-signed TLS certificate for local HTTPS + certificate pinning.
# Output: certs/server.p12 (PKCS#12 keystore) and certs/server.p12.pass (its random password).
# The server enables HTTPS on 8443 when these exist and prints the SHA-256 fingerprint to pin.
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$certDir = Join-Path $root 'certs'
$store = Join-Path $certDir 'server.p12'
$passFile = Join-Path $certDir 'server.p12.pass'

if (Test-Path $store) {
    Write-Host "certs\server.p12 already exists. Delete certs\ to create a new certificate."
    exit 0
}
New-Item -ItemType Directory -Force -Path $certDir | Out-Null

$keytool = 'keytool'
if ($env:JAVA_HOME) { $keytool = Join-Path $env:JAVA_HOME 'bin\keytool.exe' }

# Random keystore password.
$bytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$pass = [Convert]::ToBase64String($bytes) -replace '[+/=]', ''

# Valid for localhost, the Android emulator's host alias and this PC's LAN addresses.
$san = 'SAN=dns:localhost,ip:127.0.0.1,ip:10.0.2.2'
$lan = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
    ForEach-Object { $_.IPAddress }
foreach ($ip in $lan) { $san += ",ip:$ip" }

# keytool prints progress on stderr; Windows PowerShell 5.1 would treat that as a fatal error under 'Stop'.
$ErrorActionPreference = 'Continue'
& $keytool -genkeypair -alias finshield -keyalg RSA -keysize 2048 -sigalg SHA256withRSA `
    -validity 825 -storetype PKCS12 -keystore $store -storepass $pass -keypass $pass `
    -dname 'CN=FinShield Dev' -ext $san 2>&1 | ForEach-Object { "$_" }
$ErrorActionPreference = 'Stop'
if ($LASTEXITCODE -ne 0) { throw 'keytool failed. Is a JDK installed and JAVA_HOME set?' }

Set-Content -Path $passFile -Value $pass -NoNewline -Encoding ascii

# Owner-only access to both files.
foreach ($f in @($store, $passFile)) {
    icacls $f /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
}

Write-Host 'Created certs\server.p12. Start the server: it prints the SHA-256 fingerprint to pin in the app.'
