# Verified Windows installer for Tattle (PowerShell 5.1+ and 7+).
$ErrorActionPreference = "Stop"

$Repo = "DTA563/Tattle"
$Target = "x86_64-pc-windows-msvc"
$InstallDir = if ($env:TATTLE_INSTALL_DIR) { $env:TATTLE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "tattle" }

if ($env:TATTLE_VERSION) {
    $Tag = $env:TATTLE_VERSION
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "tattle-installer" }
    $Tag = $Release.tag_name
}

if (-not $Tag) {
    throw "tattle install: failed to determine latest release tag"
}

$Archive = "tattle-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path $env:TEMP ("tattle-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Archive..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $Expected = $null
    foreach ($Line in Get-Content -Path $SumsPath) {
        $Parts = $Line.Trim() -split "\s+", 2
        if ($Parts.Length -eq 2 -and $Parts[1] -eq $Archive) {
            $Expected = $Parts[0].ToLowerInvariant()
            break
        }
    }

    if (-not $Expected) {
        throw "tattle install: checksum for $Archive not found in SHA256SUMS.txt"
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Expected -ne $Actual) {
        throw "tattle install: SHA-256 mismatch for $Archive (expected $Expected, got $Actual)"
    }

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $ExtractDir "tattle.exe") -Destination (Join-Path $InstallDir "tattle.exe") -Force
    Copy-Item -Path (Join-Path $ExtractDir "tattle_win_hook.dll") -Destination (Join-Path $InstallDir "tattle_win_hook.dll") -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Entries = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
    if ($Entries -notcontains $InstallDir) {
        $NewPath = (@($Entries) + $InstallDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to your User PATH (restart your terminal to pick it up)."
    }

    Write-Host "Installed Tattle $Tag (verified SHA-256) to $InstallDir"
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force $TmpDir
    }
}
