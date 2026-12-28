# Builds the Windows x64 binaries and release packages on Windows.
#
#   .\build.ps1            -> dist\winflowd.exe, dist\winflowd-setup.exe
#   .\build.ps1 release    -> also release\ with setup, portable zip, SHA256SUMS.txt
#
# Needs only Go. Run "go mod tidy" once before the first build.
param([string]$Target = "")
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$Version = if ($env:VERSION) { $env:VERSION } else { (Get-Content VERSION -Raw).Trim() }
$Version = $Version.TrimStart("v")
$env:CGO_ENABLED = "0"; $env:GOARCH = "amd64"; $env:GOOS = "windows"
$ldflags = "-s -w -X main.version=$Version"
if ($env:PROJECT_URL) { $ldflags += " -X main.projectURL=$($env:PROJECT_URL)" }
$wd = "third_party\windivert"
$payload = "cmd\winflowd-setup\payload"

$copy = "Copyright (c) 2026 The winflowd authors. MIT License."
function MkSyso { go run .\tools\mksyso -version $Version -product winflowd -company "winflowd project" -copyright $copy @args; if ($LASTEXITCODE) { exit 1 } }

New-Item -ItemType Directory -Force dist, $payload | Out-Null
$env:GOOS = ""; $env:GOARCH = ""
MkSyso -description "winflowd NetFlow/IPFIX exporter" -filename winflowd.exe -o cmd\winflowd\rsrc_windows_amd64.syso
MkSyso -description "winflowd setup" -filename winflowd-setup.exe -manifest cmd\winflowd-setup\winflowd-setup.manifest -o cmd\winflowd-setup\rsrc_windows_amd64.syso
$env:GOOS = "windows"; $env:GOARCH = "amd64"
go build -trimpath -ldflags="$ldflags" -o dist\winflowd.exe .\cmd\winflowd
if ($LASTEXITCODE) { exit 1 }
Copy-Item dist\winflowd.exe $payload -Force
Copy-Item README.md, LICENSE, THIRD_PARTY_NOTICES.md $payload -Force
Copy-Item "$wd\WinDivert.dll", "$wd\WinDivert64.sys", "$wd\LICENSE-WinDivert.txt" $payload -Force
Copy-Item "$wd\WinDivert.dll", "$wd\WinDivert64.sys" dist -Force

go build -trimpath -ldflags="$ldflags" -o dist\winflowd-setup.exe .\cmd\winflowd-setup
if ($LASTEXITCODE) { exit 1 }
Write-Host "built winflowd $Version"

if ($Target -eq "release") {
    Remove-Item -Recurse -Force release -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force release\portable | Out-Null
    Copy-Item dist\winflowd-setup.exe "release\winflowd-$Version-setup.exe"
    Copy-Item dist\winflowd.exe, "$wd\WinDivert.dll", "$wd\WinDivert64.sys", "$wd\LICENSE-WinDivert.txt",
        winflowd.ini, README.md, README.hr.md, LICENSE, THIRD_PARTY_NOTICES.md, CODE_SIGNING.md release\portable
    Compress-Archive -Path release\portable\* -DestinationPath "release\winflowd-$Version-portable.zip"
    Remove-Item -Recurse -Force release\portable
    Get-ChildItem release\winflowd-* | ForEach-Object {
        "{0}  {1}" -f (Get-FileHash $_ -Algorithm SHA256).Hash.ToLower(), $_.Name
    } | Set-Content release\SHA256SUMS.txt -Encoding ascii
    Get-ChildItem release
}
