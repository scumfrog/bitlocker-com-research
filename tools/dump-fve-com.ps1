param(
  [Parameter(Mandatory = $true)]
  [string]$Clsid,

  [switch]$ListDllhost
)

$ErrorActionPreference = "Stop"

function Read-RegKey([string]$Path) {
  try {
    return Get-ItemProperty -Path $Path -ErrorAction Stop
  } catch {
    return $null
  }
}

function Read-RegValue([string]$Path, [string]$Name) {
  $k = Read-RegKey $Path
  if ($null -eq $k) { return $null }
  try {
    return $k.$Name
  } catch {
    return $null
  }
}

function Dump-Key([string]$Path, [string[]]$Names) {
  Write-Host ("== " + $Path)
  $k = Read-RegKey $Path
  if ($null -eq $k) {
    Write-Host "  (missing)"
    return
  }

  foreach ($n in $Names) {
    $v = Read-RegValue $Path $n
    if ($null -ne $v -and $v -ne "") {
      Write-Host ("  " + $n + ": " + $v)
    }
  }
}

if ($Clsid -notmatch "^\{[0-9A-Fa-f-]{36}\}$") {
  throw "Expected -Clsid in the form `{GUID}` (example: `{A7A63E5C-3877-4840-8727-C1EA9D7A4D50}`)"
}

$clsidKey = "Registry::HKEY_CLASSES_ROOT\CLSID\$Clsid"
Dump-Key $clsidKey @("(default)", "AppID")

Dump-Key ($clsidKey + "\LocalServer32") @("(default)")
Dump-Key ($clsidKey + "\LocalService")  @("(default)")
Dump-Key ($clsidKey + "\InprocServer32") @("(default)", "ThreadingModel")
Dump-Key ($clsidKey + "\TreatAs") @("(default)")

$appId = Read-RegValue $clsidKey "AppID"
if ($null -ne $appId -and $appId -ne "") {
  $appIdKey = "Registry::HKEY_CLASSES_ROOT\AppID\$appId"
  Dump-Key $appIdKey @("(default)", "DllSurrogate", "LocalService", "RunAs")

  # These are binary security descriptors; we just show that they exist.
  $lp = Read-RegValue $appIdKey "LaunchPermission"
  if ($null -ne $lp) { Write-Host "  LaunchPermission: (present)" }
  $ap = Read-RegValue $appIdKey "AccessPermission"
  if ($null -ne $ap) { Write-Host "  AccessPermission: (present)" }
}

if ($ListDllhost) {
  Write-Host "== dllhost.exe instances (command line contains /Processid)"
  try {
    $dllhosts = Get-CimInstance Win32_Process -Filter "Name='dllhost.exe'"
  } catch {
    # Older PowerShell builds may not have CIM; fallback.
    $dllhosts = Get-WmiObject Win32_Process -Filter "Name='dllhost.exe'"
  }

  foreach ($p in $dllhosts) {
    if ($p.CommandLine -and $p.CommandLine -match "/Processid:\{") {
      Write-Host ("  PID " + $p.ProcessId + ": " + $p.CommandLine)
    }
  }
}

