# Builds oni.sys with the installed WDK and MSVC, no Visual Studio project needed.
#
#   powershell -ExecutionPolicy Bypass -File build.ps1
#
# Requires the Windows Driver Kit (`km` headers and the kernel import
# libraries). Pass -KitVersion 10.0.22621.0 to pin a specific one when several
# are installed.

param(
  [string]$KitVersion = "",
  [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"

$kitRoot = "C:\Program Files (x86)\Windows Kits\10"
if (-not (Test-Path $kitRoot)) { throw "Windows Kits not found at $kitRoot" }

if (-not $KitVersion) {
  $KitVersion = Get-ChildItem "$kitRoot\Include" -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName "km\ntddk.h") } |
    Sort-Object Name -Descending |
    Select-Object -First 1 -ExpandProperty Name
}
if (-not $KitVersion) { throw "no WDK headers (km\ntddk.h) under $kitRoot\Include" }

$kmInclude = "$kitRoot\Include\$KitVersion\km"
$sharedInclude = "$kitRoot\Include\$KitVersion\shared"
$ucrtInclude = "$kitRoot\Include\$KitVersion\ucrt"
$kmLib = "$kitRoot\Lib\$KitVersion\km\x64"

foreach ($path in @($kmInclude, $sharedInclude, $kmLib)) {
  if (-not (Test-Path $path)) { throw "missing WDK component: $path" }
}

$vcvars = Get-ChildItem "C:\Program Files (x86)\Microsoft Visual Studio" -Recurse -Filter vcvars64.bat -ErrorAction SilentlyContinue |
  Select-Object -First 1 -ExpandProperty FullName
if (-not $vcvars) { throw "vcvars64.bat not found" }

$root = $PSScriptRoot
$objDir = Join-Path $root "build"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

Write-Host "WDK    $KitVersion"
Write-Host "MSVC   $vcvars"
Write-Host "Config $Configuration"

$defines = @(
  "/D_WIN64", "/DAMD64", "/D_AMD64_", "/DUNICODE", "/D_UNICODE",
  "/DWIN32_LEAN_AND_MEAN=1",
  "/DNTDDI_VERSION=0x0A00000B", "/D_WIN32_WINNT=0x0A00",
  "/DPOOL_NX_OPTIN=1"
)

$cflags = @(
  "/nologo", "/c", "/W4", "/GS-", "/Oi", "/O2", "/Gy", "/EHa",
  "/std:c11", "/utf-8", "/Zc:wchar_t", "/Zc:inline",
  "/I`"$kmInclude`"", "/I`"$sharedInclude`"", "/I`"$ucrtInclude`"", "/I`"$root\src`""
) + $defines

$sourceFiles = @(Get-ChildItem "$root\src" -Filter *.c)
if ($sourceFiles.Count -eq 0) { throw "no sources in $root\src" }
$sources = ($sourceFiles | ForEach-Object { '"' + $_.FullName + '"' }) -join ' '

# one command line per step, built as a single string so quoting survives cmd
$compileLine = 'call "' + $vcvars + '" >nul && cd /d "' + $root + '" && cl ' +
  ($cflags -join ' ') + ' /Fo:"' + $objDir + '\\" ' + $sources

Write-Host "`n== compiling"
cmd /c $compileLine
if ($LASTEXITCODE -ne 0) { throw "compile failed with $LASTEXITCODE" }

$objectFiles = @(Get-ChildItem $objDir -Filter *.obj)
if ($objectFiles.Count -eq 0) { throw "no object files produced" }
$objects = ($objectFiles | ForEach-Object { '"' + $_.FullName + '"' }) -join ' '

$linkLine = 'call "' + $vcvars + '" >nul && cd /d "' + $root + '" && link /nologo ' +
  '/DRIVER /SUBSYSTEM:NATIVE /MACHINE:X64 /ENTRY:DriverEntry ' +
  '/OUT:"' + $root + '\oni.sys" /LIBPATH:"' + $kmLib + '" ' +
  '/DEBUG /OPT:REF /OPT:ICF /INCREMENTAL:NO ' +
  $objects + ' ntoskrnl.lib BufferOverflowK.lib'

Write-Host "`n== linking"
cmd /c $linkLine
if ($LASTEXITCODE -ne 0) { throw "link failed with $LASTEXITCODE" }

$sys = Get-Item "$root\oni.sys"
Write-Host ("`nbuilt {0} ({1:N0} bytes)" -f $sys.FullName, $sys.Length)

# ── user-mode client ──────────────────────────────────────────
Write-Host "`n== compiling onictl"
$clientLine = 'call "' + $vcvars + '" >nul && cd /d "' + $root + '" && cl /nologo /W4 /std:c++17 /TP ' +
  '/EHsc /utf-8 /I"' + $root + '\src" /Fo:"' + $objDir + '\\" ' +
  '"' + $root + '\tools\onictl.c" /Fe:"' + $root + '\onictl.exe"'

cmd /c $clientLine
if ($LASTEXITCODE -ne 0) { throw "onictl build failed with $LASTEXITCODE" }

$client = Get-Item "$root\onictl.exe"
Write-Host ("built {0} ({1:N0} bytes)" -f $client.FullName, $client.Length)
