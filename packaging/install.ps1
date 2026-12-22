# Install repx on Windows:
#
#   irm https://github.com/saintbelow/repX/releases/latest/download/install.ps1 | iex
#
# Puts repx.exe in %LOCALAPPDATA%\repx and adds that folder to your PATH.
# $env:REPX_VERSION = 'v0.2.0' picks a release. The download is checked against
# its published SHA-256 before use.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  $from = if ($env:REPX_FROM) { $env:REPX_FROM } else { 'https://github.com/saintbelow/repX/releases' }
  $bin = if ($env:REPX_BIN) { $env:REPX_BIN } else { Join-Path $env:LOCALAPPDATA 'repx' }
  $work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
  New-Item -ItemType Directory $work | Out-Null
  try {
    $tag = $env:REPX_VERSION
    if (-not $tag) {
      Invoke-WebRequest -UseBasicParsing "$from/latest/download/VERSION" -OutFile "$work\VERSION"
      $tag = (Get-Content "$work\VERSION" -Raw).Trim()
    }
    if ($tag -notmatch '^v[0-9]') { throw "unexpected version '$tag'" }
    # Windows on ARM runs x64 programs.
    $name = "repx-$tag-x86_64-pc-windows-msvc"
    Write-Host "Downloading $name"
    Invoke-WebRequest -UseBasicParsing "$from/download/$tag/$name.zip" -OutFile "$work\repx.zip"
    Invoke-WebRequest -UseBasicParsing "$from/download/$tag/$name.sha256" -OutFile "$work\sum"
    $want = ((Get-Content "$work\sum" -Raw).Trim() -split '\s+')[0]
    $got = (Get-FileHash "$work\repx.zip" -Algorithm SHA256).Hash
    if (-not $want -or $want -ne $got) { throw "the download doesn't match its checksum; nothing was installed" }
    Expand-Archive "$work\repx.zip" "$work\out"
    New-Item -ItemType Directory -Force $bin | Out-Null
    Copy-Item -Force "$work\out\repx.exe" "$bin\repx.exe"
    Write-Host "Installed $(& "$bin\repx.exe" version) to $bin"
    $path = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($path -split ';') -notcontains $bin) {
      [Environment]::SetEnvironmentVariable('Path', "$path;$bin", 'User')
      $env:Path += ";$bin"
      Write-Host "Added $bin to your PATH; new terminals will find repx."
    }
  } finally { Remove-Item -Recurse -Force $work }
}
