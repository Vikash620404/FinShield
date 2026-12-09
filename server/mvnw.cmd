@echo off
rem Minimal Maven wrapper for Windows.
rem On first use it downloads the Maven version named in
rem .mvn\wrapper\maven-wrapper.properties into %USERPROFILE%\.m2\wrapper\dists,
rem then runs it. Needs a JDK (JAVA_HOME set, or java on PATH).
setlocal

set "BASEDIR=%~dp0"
set "PROPS=%BASEDIR%.mvn\wrapper\maven-wrapper.properties"
set "DIST_URL="
for /f "usebackq tokens=1,* delims==" %%a in ("%PROPS%") do (
  if "%%a"=="distributionUrl" set "DIST_URL=%%b"
)
if "%DIST_URL%"=="" (
  echo Error: distributionUrl is missing from %PROPS% 1>&2
  exit /b 1
)

for %%f in ("%DIST_URL%") do set "DIST_NAME=%%~nf"
set "DIST_DIR=%USERPROFILE%\.m2\wrapper\dists\%DIST_NAME%"
set "MAVEN_HOME="
for /d %%d in ("%DIST_DIR%\apache-maven-*") do set "MAVEN_HOME=%%d"
if defined MAVEN_HOME if exist "%MAVEN_HOME%\bin\mvn.cmd" goto run

echo Downloading %DIST_URL%
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $zip=Join-Path $env:TEMP ('maven-' + [guid]::NewGuid().ToString() + '.zip'); Invoke-WebRequest -UseBasicParsing -Uri $env:DIST_URL -OutFile $zip; New-Item -ItemType Directory -Force -Path $env:DIST_DIR | Out-Null; Expand-Archive -Path $zip -DestinationPath $env:DIST_DIR -Force; Remove-Item $zip"
if errorlevel 1 (
  echo Error: could not download Maven 1>&2
  exit /b 1
)
for /d %%d in ("%DIST_DIR%\apache-maven-*") do set "MAVEN_HOME=%%d"

:run
"%MAVEN_HOME%\bin\mvn.cmd" %*
exit /b %ERRORLEVEL%
