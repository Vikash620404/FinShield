# One-time PostgreSQL setup for FinShield.
# Creates the login role "finshield" (random password) and the database "finshield" it owns,
# then writes the password to config/db.properties (owner-only, git-ignored), which the server reads.
# Asks for the "postgres" superuser password in this terminal; it is not saved anywhere.
# Safe to run again: it only resets the finshield password and rewrites the config file.
param(
    [string]$PgHost = 'localhost',
    [int]$Port = 5432,
    [string]$SuperUser = 'postgres',
    [string]$Database = 'finshield',
    [string]$Role = 'finshield'
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$configDir = Join-Path $root 'config'
$configFile = Join-Path $configDir 'db.properties'

# psql from PATH, else the newest version under Program Files.
$psql = (Get-Command psql -ErrorAction SilentlyContinue).Source
if (-not $psql) {
    $psql = Get-ChildItem 'C:\Program Files\PostgreSQL\*\bin\psql.exe' -ErrorAction SilentlyContinue |
        Sort-Object { [int]$_.Directory.Parent.Name } -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $psql) { throw 'psql not found. Install PostgreSQL or add its bin folder to PATH.' }

$secure = Read-Host "Password for PostgreSQL user '$SuperUser' on ${PgHost}:$Port" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $env:PGPASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

# Random 32-character password for the application role (letters and digits only, so no SQL quoting issues).
$bytes = New-Object byte[] 48
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$appPassword = ([Convert]::ToBase64String($bytes) -replace '[+/=]', '').Substring(0, 32)

# Sent on stdin, so the password never appears in a process command line.
$sql = @"
SELECT format('CREATE ROLE %I LOGIN', '$Role') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$Role')\gexec
ALTER ROLE "$Role" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '$appPassword';
SELECT format('CREATE DATABASE %I OWNER %I', '$Database', '$Role') WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '$Database')\gexec
REVOKE ALL ON DATABASE "$Database" FROM PUBLIC;
GRANT ALL ON DATABASE "$Database" TO "$Role";
"@
try {
    $sql | & $psql -h $PgHost -p $Port -U $SuperUser -d postgres -v ON_ERROR_STOP=1 -q -X
    if ($LASTEXITCODE -ne 0) { throw "psql failed (exit $LASTEXITCODE). Check the password and that PostgreSQL is running on port $Port." }
} finally {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
}

New-Item -ItemType Directory -Force -Path $configDir | Out-Null
$content = @"
# Written by scripts/setup-db.ps1. Never commit this file.
spring.datasource.url=jdbc:postgresql://${PgHost}:$Port/$Database
spring.datasource.username=$Role
spring.datasource.password=$appPassword
"@
Set-Content -Path $configFile -Value $content -Encoding ascii
& icacls $configFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null

Write-Host "Database '$Database' and role '$Role' are ready on ${PgHost}:$Port."
Write-Host "Credentials saved to config\db.properties (only you can read it)."
Write-Host 'Start the server with: .\mvnw.cmd spring-boot:run'
