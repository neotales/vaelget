#!/usr/bin/env pwsh
#Requires -Version 5.1
<#
.SYNOPSIS
  Install vget and vpm from GitHub Releases.
.DESCRIPTION
  Supports Windows (PowerShell 5.1+ and 7+) as well as Linux and macOS (PowerShell 7+).
  Downloads over HTTPS (TLS 1.2+), verifies SHA256SUMS.txt before extraction, rejects
  zip-slip paths and symlinks, installs vget and vpm to the shared user bin directory
  (default: %LOCALAPPDATA%\Programs\bin on Windows, ~/.local/bin on Unix; respects
  VAELGET_INSTALL_DIR and XDG_BIN_HOME), and optionally updates the Windows User Path
  without expanding %VAR% entries.
#>
[CmdletBinding()]
param(
  [string]$Version,
  [string]$InstallDir,
  [ValidateSet('', 'glibc', 'musl')]
  [string]$Libc = '',
  [string]$ReleaseBase,
  [string]$LatestUrl,
  [switch]$NoModifyPath,
  [switch]$Check,
  [switch]$SelfTest,
  [switch]$Help
)

# Save caller's preferences so `irm ... | iex` never permanently mutates the
# interactive shell; restored in the top-level finally block below.
$script:SavedErrorActionPreference = $ErrorActionPreference
$script:SavedProgressPreference = $ProgressPreference
$script:SavedPSNativeCommandUseErrorActionPreference = $null
$script:HasPSNativeCommandUseErrorActionPreference = $false
$nativePrefVar = Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue
if ($null -ne $nativePrefVar) {
  $script:HasPSNativeCommandUseErrorActionPreference = $true
  $script:SavedPSNativeCommandUseErrorActionPreference = $nativePrefVar.Value
}
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($script:HasPSNativeCommandUseErrorActionPreference) {
  $PSNativeCommandUseErrorActionPreference = $true
}

$DefaultReleaseBase = 'https://github.com/vaelworks/vaelget/releases/download'
$DefaultLatestUrl = 'https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/latest.txt'
$BinNames = @('vget', 'vpm')
$MaxTagLen = 80
$MaxArchiveBytes = 104857600
$MaxExtractedBytes = 134217728
$MaxEntries = 256
$SupportedSlugs = @(
  'linux-amd64-glibc', 'linux-amd64-musl', 'linux-amd32-glibc',
  'linux-arm32-glibc', 'linux-arm64-glibc', 'linux-arm64-musl',
  'macos-amd64', 'macos-arm64', 'windows-amd64', 'windows-arm64'
)

function Write-Usage {
  Write-Host @'
Usage: install.ps1 [options]

Install vget and vpm from GitHub Releases into your bin directory.
Windows: PowerShell 5.1+ and 7+. Linux / macOS: PowerShell 7+.
Downloads use HTTPS (TLS 1.2+) and verify SHA256SUMS.txt before extraction.

Options:
  -Version <tag>         Release tag (e.g. v0.1.0 or 0.1.0).
                         Default: latest.txt
  -InstallDir <dir>      Direct bin directory (default: XDG_BIN_HOME,
                         %LOCALAPPDATA%\Programs\bin on Windows,
                         ~/.local/bin on Unix)
  -Libc <glibc|musl>     Linux libc flavor (default: auto-detect)
  -ReleaseBase <url>     Override release download base URL
  -LatestUrl <url>       Override latest.txt URL
  -Check                 Print "<slug> <asset>" and exit. No download.
  -SelfTest              Run offline checksum and archive safety tests.
  -NoModifyPath          Do not modify User Path (Windows) or print PATH hint (Unix)
  -Help                  Show this help and exit

Environment overrides:
  VAELGET_VERSION           Same as -Version. Beats latest.txt.
  VAELGET_INSTALL_DIR       Same as -InstallDir (direct bin directory)
  XDG_BIN_HOME              Fallback bin directory when VAELGET_INSTALL_DIR
                            is unset
  ARCH                      CPU selection. Beats VAELGET_ARCH.
  VAELGET_ARCH              CPU selection when ARCH is unset
  VAELGET_LIBC              Same as -Libc (glibc or musl)
  VAELGET_RELEASE_BASE      Same as -ReleaseBase
  VAELGET_LATEST_URL        Same as -LatestUrl
  VAELGET_NO_MODIFY_PATH=1  Same as -NoModifyPath

Examples:
  irm https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.ps1 | iex
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.ps1))) -Version v0.1.0
'@
}

function Test-OnWindows {
  if ($env:OS -eq 'Windows_NT') { return $true }
  if ($PSVersionTable.PSEdition -eq 'Desktop') { return $true }
  $isWin = Get-Variable -Name IsWindows -ErrorAction SilentlyContinue
  return ($null -ne $isWin -and [bool]$isWin.Value)
}

function Enable-Tls12 {
  # PS 5.1 path: ServicePointManager is honoured. PS 7+ HttpClient ignores it,
  # so Invoke-DownloadFile additionally passes -SslProtocol when available.
  $protocols = [Net.SecurityProtocolType]::Tls12
  foreach ($name in [enum]::GetNames([Net.SecurityProtocolType])) {
    if ($name -eq 'Tls13') {
      $protocols = $protocols -bor [Net.SecurityProtocolType]::Tls13
    }
  }
  try { [Net.ServicePointManager]::SecurityProtocol = $protocols } catch {}
}

function Assert-SafeUrl([string]$Url) {
  $uri = $null
  if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri) -or -not ($uri.Scheme -eq 'https')) {
    throw "vaelget: refusing non-HTTPS URL: $Url"
  }
}

function Invoke-DownloadFile([string]$Url, [string]$OutFile, [int64]$MaxBytes) {
  Assert-SafeUrl $Url
  # Bounded manual redirect loop (max 5 hops): automatic redirection is
  # disabled (HttpWebRequest AllowAutoRedirect=$false -- the HttpWebRequest
  # equivalent of Invoke-WebRequest -MaximumRedirection 0), so every hop is
  # inspected here. Works identically on Windows PowerShell 5.1 (.NET
  # Framework HttpWebRequest) and PowerShell 7 (.NET HttpWebRequest shim);
  # TLS 1.2+ is enforced by Enable-Tls12 on 5.1 and is the default minimum
  # protocol on modern .NET for PS 7+. Each Location is resolved against
  # the current URI and the download fails closed unless the resolved
  # scheme is https -- a redirect to http:// is never followed.
  $currentUrl = $Url
  $downloaded = $false
  for ($hop = 0; $hop -le 5; $hop++) {
    $currentUri = New-Object System.Uri($currentUrl)
    if (-not ($currentUri.Scheme -eq 'https')) {
      throw "vaelget: refusing non-HTTPS URL: $currentUrl"
    }
    $request = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($currentUrl)
    $request.AllowAutoRedirect = $false
    $request.Method = 'GET'
    $response = $null
    try {
      $response = $request.GetResponse()
    } catch [System.Net.WebException] {
      $response = $_.Exception.Response
      if ($null -eq $response) { throw }
    }
    try {
      $statusCode = [int]$response.StatusCode
      if ($statusCode -in @(301, 302, 303, 307, 308)) {
        $location = $response.Headers['Location']
        if ([string]::IsNullOrWhiteSpace($location)) {
          throw "vaelget: redirect from $currentUrl has no Location header"
        }
        if ($hop -ge 5) {
          throw "vaelget: too many redirects (max 5 hops) downloading $Url"
        }
        $nextUri = New-Object System.Uri($currentUri, $location)
        if (-not ($nextUri.Scheme -eq 'https')) {
          throw "vaelget: refusing redirect from $currentUrl to non-HTTPS URL: $($nextUri.AbsoluteUri)"
        }
        $currentUrl = $nextUri.AbsoluteUri
        continue
      }
      if ($statusCode -lt 200 -or $statusCode -ge 300) {
        throw "vaelget: download from $currentUrl failed with HTTP $statusCode"
      }
      $inStream = $response.GetResponseStream()
      try {
        $outStream = [System.IO.File]::Create($OutFile)
        try {
          $buffer = New-Object byte[] 65536
          [int64]$totalBytes = 0
          while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $totalBytes += $read
            if ($totalBytes -gt $MaxBytes) {
              throw "vaelget: downloaded file from $Url exceeds size limit ($MaxBytes bytes)"
            }
            $outStream.Write($buffer, 0, $read)
          }
        } finally {
          if ($null -ne $outStream) { $outStream.Dispose() }
        }
      } finally {
        if ($null -ne $inStream) { $inStream.Dispose() }
      }
      $downloaded = $true
      break
    } finally {
      if ($null -ne $response) { $response.Dispose() }
    }
  }
  if (-not $downloaded) {
    throw "vaelget: too many redirects (max 5 hops) downloading $Url"
  }
  $len = (Get-Item -LiteralPath $OutFile).Length
  if ($len -gt $MaxBytes) {
    throw "vaelget: downloaded file from $Url exceeds size limit ($MaxBytes bytes)"
  }
}

function Resolve-Tag([string]$Raw) {
  $trimmed = $Raw.Trim()
  if ([string]::IsNullOrWhiteSpace($trimmed)) {
    throw 'vaelget: release version is empty'
  }
  if ($trimmed.Length -gt $MaxTagLen) {
    throw 'vaelget: release version is too long'
  }
  if (-not $trimmed.StartsWith('v')) {
    $trimmed = "v$trimmed"
  }
  if ($trimmed -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
    throw "vaelget: invalid release version: $trimmed"
  }
  return $trimmed
}

function ConvertTo-NormalizedArch([string]$Raw) {
  $normalized = switch -Regex ($Raw.ToLowerInvariant()) {
    '^(x64|amd64|x86_64)$' { 'amd64' }
    '^(x86|i686|i386|amd32)$' { 'amd32' }
    '^(arm64|aarch64)$' { 'arm64' }
    '^(arm32|arm|armv7.*|armhf)$' { 'arm32' }
    default { throw "vaelget: unsupported architecture: $Raw" }
  }
  return $normalized
}

function Assert-SupportedSlug([string]$Slug) {
  if ($SupportedSlugs -contains $Slug) { return }
  if ($Slug -eq 'windows-amd32') {
    throw 'vaelget: unsupported target: windows-amd32 (windows-amd32 is not shipped)'
  }
  if ($Slug -eq 'linux-amd32-musl') {
    throw 'vaelget: unsupported target: linux-amd32-musl (linux-amd32-musl is not shipped; use linux-amd32-glibc)'
  }
  if ($Slug -eq 'linux-arm32-musl') {
    throw 'vaelget: unsupported target: linux-arm32-musl (linux-arm32-musl is not shipped; use linux-arm32-glibc)'
  }
  throw "vaelget: unsupported target: $Slug"
}

function Get-TargetInfo([bool]$OnWindows, [string]$LibcChoice) {
  $os = ''
  $ext = 'tar.gz'
  $binSuffix = ''
  $isMacOSVar = Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue
  $isMacOSPlatform = ($null -ne $isMacOSVar -and [bool]$isMacOSVar.Value)
  if ($OnWindows) {
    $os = 'windows'
    $ext = 'zip'
    $binSuffix = '.exe'
  } elseif ($isMacOSPlatform) {
    $os = 'macos'
  } else {
    $os = 'linux'
  }

  # ARCH > VAELGET_ARCH > host detection. A full slug such as
  # linux-amd64-musl in either variable wins over host detection for
  # os, arch, and libc.
  $archOverride = ''
  if (-not [string]::IsNullOrWhiteSpace($env:ARCH)) {
    $archOverride = $env:ARCH
  } elseif (-not [string]::IsNullOrWhiteSpace($env:VAELGET_ARCH)) {
    $archOverride = $env:VAELGET_ARCH
  }

  $slugLibc = ''
  if (-not [string]::IsNullOrWhiteSpace($archOverride)) {
    if ($archOverride -match '^[A-Za-z]+-') {
      $parts = $archOverride.ToLowerInvariant() -split '-'
      if ($parts.Count -lt 2 -or @('linux', 'macos', 'windows') -notcontains $parts[0]) {
        throw "vaelget: unsupported architecture: $archOverride"
      }
      $os = $parts[0]
      $arch = ConvertTo-NormalizedArch $parts[1]
      if ($parts.Count -ge 3) {
        if ($parts[2] -notin @('glibc', 'musl')) {
          throw "vaelget: unsupported architecture: $archOverride"
        }
        $slugLibc = $parts[2]
      }
      if ($os -eq 'windows') {
        $ext = 'zip'
        $binSuffix = '.exe'
      } else {
        $ext = 'tar.gz'
        $binSuffix = ''
      }
    } else {
      $arch = ConvertTo-NormalizedArch $archOverride
    }
  } else {
    $rawArch = ''
    try {
      $rawArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
      $rawArch = $env:PROCESSOR_ARCHITECTURE
    }
    $arch = ConvertTo-NormalizedArch $rawArch
  }

  $libcSuffix = ''
  if ($os -eq 'linux') {
    $resolvedLibc = $LibcChoice
    if ([string]::IsNullOrWhiteSpace($resolvedLibc)) { $resolvedLibc = $env:VAELGET_LIBC }
    if ([string]::IsNullOrWhiteSpace($resolvedLibc)) { $resolvedLibc = $slugLibc }
    if ([string]::IsNullOrWhiteSpace($resolvedLibc)) {
      $resolvedLibc = 'glibc'
      if (Test-Path -LiteralPath '/etc/alpine-release') {
        $resolvedLibc = 'musl'
      }
      if ($resolvedLibc -eq 'glibc') {
        try {
          $lddOut = & ldd --version 2>$null | Out-String
          if ($lddOut -match 'musl') { $resolvedLibc = 'musl' }
        } catch {}
      }
    }
    if ($resolvedLibc -notin @('glibc', 'musl')) {
      throw "vaelget: unsupported VAELGET_LIBC '$resolvedLibc' (expected glibc or musl)"
    }
    $libcSuffix = "-$resolvedLibc"
  }

  $slug = "$os-$arch$libcSuffix"
  Assert-SupportedSlug $slug

  return @{
    Os         = $os
    Arch       = $arch
    LibcSuffix = $libcSuffix
    Slug       = $slug
    Ext        = $ext
    BinSuffix  = $binSuffix
  }
}

function Assert-Checksum([string]$SumsPath, [string]$ArchivePath, [string]$AssetName) {
  $expected = $null
  foreach ($line in Get-Content -LiteralPath $SumsPath) {
    if ($line -match '^\s*([0-9A-Fa-f]{64})\s+\*?(.+?)\s*$') {
      if ($Matches[2] -eq $AssetName) {
        $expected = $Matches[1].ToLowerInvariant()
        break
      }
    }
  }
  if (-not $expected) {
    throw "vaelget: checksum for $AssetName not found in SHA256SUMS.txt"
  }
  $actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $expected) {
    throw "vaelget: SHA-256 mismatch for $AssetName (expected $expected, got $actual)"
  }
}

function Import-ZipAssemblies {
  foreach ($assemblyName in @('System.IO.Compression', 'System.IO.Compression.FileSystem')) {
    try {
      Add-Type -AssemblyName $assemblyName -ErrorAction Stop
    } catch {}
  }
  $hasZipFile = $null -ne ([System.Management.Automation.PSTypeName]'System.IO.Compression.ZipFile').Type
  $hasZipMode = $null -ne ([System.Management.Automation.PSTypeName]'System.IO.Compression.ZipArchiveMode').Type
  if (-not ($hasZipFile -and $hasZipMode)) {
    throw 'vaelget: failed to load System.IO.Compression ZIP assemblies'
  }
}

function Expand-SafeZip([string]$ZipPath, [string]$DestDir) {
  Import-ZipAssemblies
  $destFull = [System.IO.Path]::GetFullPath($DestDir)
  if (-not $destFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
    $destFull += [System.IO.Path]::DirectorySeparatorChar
  }

  $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    if ($zip.Entries.Count -gt $MaxEntries) {
      throw "vaelget: zip contains too many entries (>$MaxEntries)"
    }
    # Pass 1: validate ALL entries before writing a single byte. Reject
    # leading / or \, drive prefixes, '..' segments across both / and \,
    # resolved paths outside the target directory, symlink entries, and
    # archives whose declared size exceeds the cap. Directory entries
    # (empty Name) are validated too, just never extracted as files.
    [int64]$declaredBytes = 0
    foreach ($entry in $zip.Entries) {
      $entryPath = $entry.FullName
      # Refuse absolute, drive-qualified, or traversal paths (zip-slip).
      if ($entryPath -match '^[/\\]' -or $entryPath -match '^[A-Za-z]:' -or $entryPath -match '(^|[/\\])\.\.([/\\]|$)') {
        throw "vaelget: refusing unsafe zip path: $($entry.FullName)"
      }
      # Refuse Unix symlink entries (file type 0xA000 in external attributes).
      $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000
      if ($unixMode -eq 0xA000) {
        throw "vaelget: refusing zip symlink entry: $($entry.FullName)"
      }
      $targetPath = [System.IO.Path]::GetFullPath((Join-Path $DestDir $entry.FullName))
      if (-not $targetPath.StartsWith($destFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "vaelget: refusing unsafe zip path: $($entry.FullName)"
      }
      $declaredBytes += $entry.Length
      if ($declaredBytes -gt $MaxExtractedBytes) {
        throw "vaelget: extracted zip size exceeds cap ($MaxExtractedBytes bytes)"
      }
    }
    # Pass 2: extract only after every entry above passed validation.
    [int64]$totalBytes = 0
    $buffer = New-Object byte[] 65536
    foreach ($entry in $zip.Entries) {
      if ([string]::IsNullOrEmpty($entry.Name)) { continue }
      $targetPath = [System.IO.Path]::GetFullPath((Join-Path $DestDir $entry.FullName))
      $parent = [System.IO.Path]::GetDirectoryName($targetPath)
      if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
      }
      if ((Get-Item -LiteralPath $parent).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "vaelget: refusing zip entry under reparse point: $($entry.FullName)"
      }
      if (Test-Path -LiteralPath $targetPath) {
        if ((Get-Item -LiteralPath $targetPath).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
          throw "vaelget: refusing zip entry overwriting reparse point: $($entry.FullName)"
        }
      }
      $inStream = $entry.Open()
      try {
        $outStream = [System.IO.File]::Open($targetPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        try {
          # Enforce the cap on ACTUAL bytes copied, not only declared Length.
          while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $totalBytes += $read
            if ($totalBytes -gt $MaxExtractedBytes) {
              throw "vaelget: extracted zip size exceeds cap ($MaxExtractedBytes bytes)"
            }
            $outStream.Write($buffer, 0, $read)
          }
        } finally {
          $outStream.Dispose()
        }
      } finally {
        $inStream.Dispose()
      }
    }
  } finally {
    $zip.Dispose()
  }
}

function Assert-SafeTar([string]$ArchivePath) {
  $names = @(& tar -tzf $ArchivePath)
  if ($LASTEXITCODE -ne 0) { throw 'vaelget: tar listing failed' }
  if ($names.Count -gt $MaxEntries) {
    throw "vaelget: tar contains too many entries (>$MaxEntries)"
  }
  foreach ($name in $names) {
    if ([string]::IsNullOrWhiteSpace($name)) { continue }
    if ($name -match '^[/\\]' -or $name -match '^[A-Za-z]:' -or $name -match '(^|[/\\])\.\.([/\\]|$)') {
      throw "vaelget: refusing unsafe tar path: $name"
    }
  }
  $verbose = @(& tar -tvzf $ArchivePath)
  if ($LASTEXITCODE -ne 0) { throw 'vaelget: tar listing failed' }
  foreach ($line in $verbose) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $first = $line.Substring(0, 1)
    if ($first -ne '-' -and $first -ne 'd') {
      throw "vaelget: refusing tar containing non-regular entry: $line"
    }
  }
}

function New-TestZipArchive([string]$Path, [string[]]$Entries) {
  Import-ZipAssemblies
  if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
  $zip = [System.IO.Compression.ZipFile]::Open($Path, [System.IO.Compression.ZipArchiveMode]::Create)
  try {
    foreach ($entryName in $Entries) {
      $entry = $zip.CreateEntry($entryName)
      $stream = $entry.Open()
      try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("dummy`n")
        $stream.Write($bytes, 0, $bytes.Length)
      } finally {
        $stream.Dispose()
      }
    }
  } finally {
    $zip.Dispose()
  }
}

function Invoke-SelfTest {
  # Offline only: local checksum and archive traversal checks, no network.
  if ((ConvertTo-NormalizedArch 'x64') -ne 'amd64') { throw 'vaelget: self-test failed: x64 did not normalize to amd64' }
  if ((ConvertTo-NormalizedArch 'i686') -ne 'amd32') { throw 'vaelget: self-test failed: i686 did not normalize to amd32' }
  if ((ConvertTo-NormalizedArch 'aarch64') -ne 'arm64') { throw 'vaelget: self-test failed: aarch64 did not normalize to arm64' }
  if ((ConvertTo-NormalizedArch 'armv7l') -ne 'arm32') { throw 'vaelget: self-test failed: armv7l did not normalize to arm32' }

  $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vaelget-self-test-" + [System.Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
  try {
    $goodZip = Join-Path $tmpDir 'good.zip'
    New-TestZipArchive -Path $goodZip -Entries @('vget', 'vpm')

    $goodHash = (Get-FileHash -LiteralPath $goodZip -Algorithm SHA256).Hash.ToLowerInvariant()
    $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'
    Set-Content -LiteralPath $sumsPath -Value "$goodHash  good.zip"
    Assert-Checksum -SumsPath $sumsPath -ArchivePath $goodZip -AssetName 'good.zip'

    $tamperedZip = Join-Path $tmpDir 'tampered.zip'
    Copy-Item -LiteralPath $goodZip -Destination $tamperedZip
    [System.IO.File]::AppendAllText($tamperedZip, 'tamper')
    $tamperRejected = $false
    try {
      Assert-Checksum -SumsPath $sumsPath -ArchivePath $tamperedZip -AssetName 'good.zip'
    } catch {
      $tamperRejected = $true
    }
    if (-not $tamperRejected) {
      throw 'vaelget: self-test failed: tampered archive passed checksum verification'
    }

    $extractDir = Join-Path $tmpDir 'extract'
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    Expand-SafeZip -ZipPath $goodZip -DestDir $extractDir
    if (-not (Test-Path -LiteralPath (Join-Path $extractDir 'vget'))) {
      throw 'vaelget: self-test failed: safe zip did not extract vget'
    }

    $badZip = Join-Path $tmpDir 'bad.zip'
    New-TestZipArchive -Path $badZip -Entries @('../evil')
    $badExtractDir = Join-Path $tmpDir 'bad-extract'
    New-Item -ItemType Directory -Path $badExtractDir -Force | Out-Null
    $traversalRejected = $false
    try {
      Expand-SafeZip -ZipPath $badZip -DestDir $badExtractDir
    } catch {
      $traversalRejected = $true
    }
    if (-not $traversalRejected) {
      throw 'vaelget: self-test failed: zip with ../ entry was not rejected'
    }

    # Two-pass extraction: a safe file BEFORE a traversal entry must not be
    # extracted -- validation of all entries precedes writing any file.
    $mixedZip = Join-Path $tmpDir 'mixed.zip'
    New-TestZipArchive -Path $mixedZip -Entries @('safe.txt', '../evil')
    $mixedExtractDir = Join-Path $tmpDir 'mixed-extract'
    New-Item -ItemType Directory -Path $mixedExtractDir -Force | Out-Null
    $mixedRejected = $false
    try {
      Expand-SafeZip -ZipPath $mixedZip -DestDir $mixedExtractDir
    } catch {
      $mixedRejected = $true
    }
    if (-not $mixedRejected) {
      throw 'vaelget: self-test failed: zip with safe entry before ../ entry was not rejected'
    }
    $mixedExtracted = @(Get-ChildItem -LiteralPath $mixedExtractDir -Recurse -File -Force -ErrorAction SilentlyContinue)
    if ($mixedExtracted.Count -ne 0) {
      throw 'vaelget: self-test failed: zip with safe entry before ../ entry extracted files before rejection'
    }
  } finally {
    if (Test-Path -LiteralPath $tmpDir) {
      Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

function Get-LocalLatestVersion {
  $candidates = @()
  if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $candidates += (Join-Path $PSScriptRoot 'latest.txt')
  }
  $candidates += (Join-Path (Get-Location) 'latest.txt')
  foreach ($candidate in $candidates) {
    if (Test-Path -LiteralPath $candidate) {
      return (Get-Content -LiteralPath $candidate -Raw)
    }
  }
  return $null
}

function Add-WindowsUserPath([string]$BinDir) {
  $normalizedTarget = $BinDir.TrimEnd('\')
  $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
  if ($null -ne $regKey) {
    try {
      # DoNotExpandEnvironmentNames preserves literal %VAR% entries.
      $current = $regKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
      $parts = @($current -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
      $inRegistry = $false
      foreach ($p in $parts) {
        if ($p.TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
          $inRegistry = $true
          break
        }
      }
      if (-not $inRegistry) {
        $updated = if ([string]::IsNullOrEmpty($current)) { $BinDir } else { "$current;$BinDir" }
        $regKey.SetValue('Path', $updated, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        Write-Host "vaelget: added $BinDir to User Path (restart terminal to pick it up)"
      }
    } finally {
      $regKey.Dispose()
    }
  }
  # Update the current process too, so the binary is usable immediately.
  $inProcess = $false
  foreach ($p in @($env:Path -split ';')) {
    if (-not [string]::IsNullOrWhiteSpace($p) -and $p.TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
      $inProcess = $true
      break
    }
  }
  if (-not $inProcess) {
    $env:Path = if ([string]::IsNullOrEmpty($env:Path)) { $BinDir } else { "$($env:Path);$BinDir" }
  }
  # Broadcast WM_SETTINGCHANGE so new shells pick up the User Path. Best-effort:
  # a broadcast failure must never fail the install.
  try {
    if ($null -eq ([System.Management.Automation.PSTypeName]'Vaelget.NativeMethods').Type) {
      Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Vaelget {
  public static class NativeMethods {
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
  }
}
'@
    }
    $result = [UIntPtr]::Zero
    [void][Vaelget.NativeMethods]::SendMessageTimeout([IntPtr]0xFFFF, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
  } catch {}
}

try {
if ($Help) {
  Write-Usage
  return
}

if ($SelfTest) {
  Invoke-SelfTest
  Write-Output 'vaelget: self-test passed'
  return
}

$onWindows = Test-OnWindows
Enable-Tls12

if ([string]::IsNullOrWhiteSpace($Version)) { $Version = $env:VAELGET_VERSION }
if ([string]::IsNullOrWhiteSpace($InstallDir)) { $InstallDir = $env:VAELGET_INSTALL_DIR }
if ([string]::IsNullOrWhiteSpace($Libc)) { $Libc = $env:VAELGET_LIBC }
if ([string]::IsNullOrWhiteSpace($ReleaseBase)) {
  $ReleaseBase = if (-not [string]::IsNullOrWhiteSpace($env:VAELGET_RELEASE_BASE)) { $env:VAELGET_RELEASE_BASE } else { $DefaultReleaseBase }
}
if ([string]::IsNullOrWhiteSpace($LatestUrl)) {
  $LatestUrl = if (-not [string]::IsNullOrWhiteSpace($env:VAELGET_LATEST_URL)) { $env:VAELGET_LATEST_URL } else { $DefaultLatestUrl }
}
if (-not $NoModifyPath -and ($env:VAELGET_NO_MODIFY_PATH -eq '1' -or $env:VAELGET_NO_MODIFY_PATH -eq 'true')) {
  $NoModifyPath = $true
}

if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
  $resolvedBinDir = $InstallDir
} elseif (-not [string]::IsNullOrWhiteSpace($env:XDG_BIN_HOME)) {
  $resolvedBinDir = $env:XDG_BIN_HOME
} elseif ($onWindows) {
  $localAppData = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData\Local' }
  $resolvedBinDir = Join-Path $localAppData 'Programs\bin'
} else {
  $resolvedBinDir = Join-Path (Join-Path $HOME '.local') 'bin'
}

$tmpDir = $null
try {
  if ([string]::IsNullOrWhiteSpace($Version)) {
    $localVersion = Get-LocalLatestVersion
    if (-not [string]::IsNullOrWhiteSpace($localVersion)) {
      $Version = $localVersion
    } elseif ($Check) {
      throw 'vaelget: no version available offline: set VAELGET_VERSION or provide a local latest.txt'
    } else {
      $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vaelget-install-" + [System.Guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
      $latestFile = Join-Path $tmpDir 'latest.txt'
      Invoke-DownloadFile -Url $LatestUrl -OutFile $latestFile -MaxBytes 128
      $Version = Get-Content -LiteralPath $latestFile -Raw
    }
  }

  $tag = Resolve-Tag $Version
  $bareVersion = $tag.Substring(1)
  $target = Get-TargetInfo -OnWindows $onWindows -LibcChoice $Libc

  $assetName = "vaelget-$bareVersion-$($target.Slug).$($target.Ext)"

  if ($Check) {
    Write-Output "$($target.Slug) $assetName"
    return
  }

  if ($null -eq $tmpDir) {
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vaelget-install-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
  }

  $baseTrimmed = $ReleaseBase.TrimEnd('/')
  $archiveUrl = "$baseTrimmed/$tag/$assetName"
  $sumsUrl = "$baseTrimmed/$tag/SHA256SUMS.txt"

  $sumsFile = Join-Path $tmpDir 'SHA256SUMS.txt'
  $archiveFile = Join-Path $tmpDir $assetName
  $extractDir = Join-Path $tmpDir 'extract'
  New-Item -ItemType Directory -Path $extractDir -Force | Out-Null

  Write-Host "vaelget: downloading $assetName ($tag)"
  Invoke-DownloadFile -Url $sumsUrl -OutFile $sumsFile -MaxBytes 1048576
  Invoke-DownloadFile -Url $archiveUrl -OutFile $archiveFile -MaxBytes $MaxArchiveBytes

  Write-Host 'vaelget: verifying SHA-256 checksum'
  Assert-Checksum -SumsPath $sumsFile -ArchivePath $archiveFile -AssetName $assetName

  # Unblock only after the checksum passes. Never unblock an unverified download.
  if ($onWindows -and (Get-Command Unblock-File -ErrorAction SilentlyContinue)) {
    Unblock-File -LiteralPath $archiveFile -ErrorAction SilentlyContinue
  }

  if ($target.Ext -eq 'zip') {
    Expand-SafeZip -ZipPath $archiveFile -DestDir $extractDir
  } else {
    Assert-SafeTar -ArchivePath $archiveFile
    & tar -xzf $archiveFile -C $extractDir
    if ($LASTEXITCODE -ne 0) { throw "vaelget: tar extraction failed ($LASTEXITCODE)" }
  }

  New-Item -ItemType Directory -Path $resolvedBinDir -Force | Out-Null
  foreach ($binName in $BinNames) {
    $binFileName = "$binName$($target.BinSuffix)"
    $found = Get-ChildItem -LiteralPath $extractDir -Recurse -File -Filter $binFileName | Select-Object -First 1
    if ($null -eq $found) {
      throw "vaelget: expected binary '$binFileName' not found in archive"
    }

    if ($found.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      throw "vaelget: refusing to install reparse-point binary: $($found.FullName)"
    }

    $destBin = Join-Path $resolvedBinDir $binFileName
    Copy-Item -LiteralPath $found.FullName -Destination $destBin -Force

    if ($onWindows -and (Get-Command Unblock-File -ErrorAction SilentlyContinue)) {
      Unblock-File -LiteralPath $destBin -ErrorAction SilentlyContinue
    }

    Write-Host "vaelget: installed $destBin ($tag)"
  }

  if (-not $NoModifyPath) {
    if ($onWindows) {
      Add-WindowsUserPath -BinDir $resolvedBinDir
    } else {
      Write-Host "Add $resolvedBinDir to your PATH: export PATH=`"${resolvedBinDir}:`$PATH`""
    }
  }
} finally {
  if (-not [string]::IsNullOrWhiteSpace($tmpDir) -and (Test-Path -LiteralPath $tmpDir)) {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
} finally {
  # Restore caller's preferences (never permanently mutate an irm|iex shell).
  if ($null -ne $script:SavedErrorActionPreference) {
    $ErrorActionPreference = $script:SavedErrorActionPreference
  }
  if ($null -ne $script:SavedProgressPreference) {
    $ProgressPreference = $script:SavedProgressPreference
  }
  if ($script:HasPSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $script:SavedPSNativeCommandUseErrorActionPreference
  }
}
