# Rotates the card data-encryption key (PCI DSS 3.6 / 3.7).
# Creates keys/dek-(N+1).key and re-encrypts every stored card number with it, without starting
# the web server. A server that is already running picks up the new key automatically.
# Old keys stay in keys/ so any card added during the rotation can still be read; run the script
# again later to move those too.
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    & .\mvnw.cmd -q spring-boot:run `
        "-Dspring-boot.run.arguments=--spring.main.web-application-type=none --finshield.rotate-dek=true --logging.level.root=WARN --logging.level.com.finshield=INFO"
    if ($LASTEXITCODE -ne 0) { throw "Rotation failed (exit $LASTEXITCODE)." }
} finally {
    Pop-Location
}
