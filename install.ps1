# RTAM one-line installer for Windows PowerShell (SHA-256 verified).
# Usage: irm https://raw.githubusercontent.com/VrajeshShah/RTAM/main/install.ps1 | iex
# Optional env vars: $env:RTAM_VERSION (default: "latest"), $env:RTAM_INSTALL_DIR (default: "$env:LOCALAPPDATA\rtam\bin")
$ErrorActionPreference = "Stop"

$Repo = "VrajeshShah/RTAM"
$Version = if ($env:RTAM_VERSION) { $env:RTAM_VERSION } else { "latest" }
$Asset = "rtam_windows_amd64.exe"

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rtam-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $BinPath = Join-Path $TmpDir $Asset
    $SumPath = Join-Path $TmpDir "checksums.txt"

    Write-Host "Downloading $Asset ($Version)..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Asset" -OutFile $BinPath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/checksums.txt" -OutFile $SumPath

    $Match = Select-String -Path $SumPath -Pattern "\s+\*?$([regex]::Escape($Asset))$" | Select-Object -First 1
    if (-not $Match) {
        throw "Checksum entry not found for $Asset"
    }
    $Expected = ($Match.Line.Trim() -split "\s+")[0].ToLower()
    $Actual = (Get-FileHash -Path $BinPath -Algorithm SHA256).Hash.ToLower()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Asset (expected $Expected, got $Actual)"
    }

    $InstallDir = if ($env:RTAM_INSTALL_DIR) { $env:RTAM_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "rtam\bin" }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $Dest = Join-Path $InstallDir "rtam.exe"
    $OldDest = "$Dest.old"
    if (Test-Path $OldDest) {
        Remove-Item -Force -Path $OldDest -ErrorAction SilentlyContinue
    }
    $MovedOld = $false
    if (Test-Path $Dest) {
        Move-Item -Force -Path $Dest -Destination $OldDest
        $MovedOld = $true
    }
    try {
        Move-Item -Force -Path $BinPath -Destination $Dest
    } catch {
        if ($MovedOld -and (Test-Path $OldDest)) {
            Move-Item -Force -Path $OldDest -Destination $Dest
        }
        throw
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = if ($UserPath) { $UserPath.Split(";") | Where-Object { $_ -ne "" } } else { @() }
    if ($PathEntries -notcontains $InstallDir) {
        $NewPath = (($PathEntries + $InstallDir) -join ";")
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH."
    }

    Write-Host "Installed rtam to $Dest"
    Write-Host "Next step: run 'rtam setup' (open a new terminal if 'rtam' is not found)."
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force -Path $TmpDir -ErrorAction SilentlyContinue
    }
}
