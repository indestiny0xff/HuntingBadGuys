@echo off
rem Hunting Bad Guys - complete uninstall for Windows. Double-click to run.
rem Removes, after asking: the local server and its data (Docker), the desktop
rem app (shortcuts and PATH entry included) and the app's settings folder.
rem Set HBG_ASSUME=yes or HBG_ASSUME=no to answer every question in advance,
rem and HBG_DRY_RUN=1 to only print what would be removed.
setlocal
set "HBG_SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t = Get-Content -Raw -LiteralPath $env:HBG_SELF; $i = $t.IndexOf('#PS1' + '-BEGIN'); Invoke-Expression $t.Substring($i)"
set "HBG_CODE=%ERRORLEVEL%"
if not defined HBG_ASSUME pause
exit /b %HBG_CODE%

#PS1-BEGIN
$ErrorActionPreference = 'Continue'
$Project = 'huntingbadguys-desktop'     # the Docker project the desktop app creates
$Image = 'ghcr.io/indestiny0xff/huntingbadguys'
$Name = 'Hunting Bad Guys'

function Ask([string]$question) {
  if ($env:HBG_ASSUME -eq 'yes') { Write-Host "$question yes"; return $true }
  if ($env:HBG_ASSUME -eq 'no') { Write-Host "$question no"; return $false }
  return (Read-Host "$question [y/N]") -match '^(y|yes)$'
}

$Dry = $env:HBG_DRY_RUN -eq '1'
function Step([string]$what, [scriptblock]$action) {
  if ($Dry) { Write-Host "  (preview) would $what" } else { & $action }
}

Write-Host ''
Write-Host "$Name - uninstall$(if ($Dry) { ' (preview, nothing is changed)' })"
Write-Host ''

# 1. The server this computer runs, if any.
$serverGone = $true
if (Get-Command docker -ErrorAction SilentlyContinue) {
  $found = @(docker ps -a --filter "label=com.docker.compose.project=$Project" --format '{{.Names}}' 2>$null)
  $volumes = @(docker volume ls --filter "label=com.docker.compose.project=$Project" --format '{{.Name}}' 2>$null)
  if ($found.Count -or $volumes.Count) {
    Write-Host "A server installed by the app was found ($($found.Count) containers, $($volumes.Count) data volumes)."
    Write-Host 'Removing it erases every case, scan, report and account it holds.'
    if (Ask 'Delete the server and all its data?') {
      Step 'stop and delete the server containers and data volumes' { docker compose -p $Project down --volumes --remove-orphans }
      Write-Host 'Server removed.'
    } else {
      $serverGone = $false
      Write-Host 'Server kept. It keeps running in Docker.'
    }
  }
  $images = @(docker images $Image --format '{{.Repository}}:{{.Tag}}' 2>$null)
  if ($serverGone -and $images.Count -and (Ask "Delete the downloaded server image ($($images.Count) found, several GB)?")) {
    foreach ($one in $images) { Step "delete the image $one" { docker rmi $one | Out-Null } }
    Write-Host 'Image removed.'
  }
} else {
  Write-Host 'Docker was not found: no server to remove from here.'
}

# 2. The desktop app, through the uninstaller it registered.
$entries = foreach ($root in 'HKCU:', 'HKLM:') {
  Get-ItemProperty "$root\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq $Name -or $_.DisplayName -like "$Name *" } |
    ForEach-Object { [pscustomobject]@{ Root = $root; Command = $_.UninstallString } }
}
if (-not $Dry) { Get-Process -Name $Name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
if (-not $entries) {
  Write-Host 'The desktop app is not installed.'
} else {
  foreach ($entry in $entries) {
    if ($entry.Command -notmatch '^"([^"]+)"(.*)$') { continue }
    $exe = $Matches[1]
    $scope = if ($entry.Root -eq 'HKLM:') { '/allusers' } else { '/currentuser' }
    if (Test-Path -LiteralPath $exe) {
      Write-Host 'Uninstalling the desktop app...'
      Step "run $exe /S $scope" { Start-Process -FilePath $exe -ArgumentList '/S', $scope -Wait }
    }
  }
  if (-not $Dry) { Start-Sleep -Seconds 3 }
  Write-Host 'Desktop app removed.'
}

# 3. Settings (saved servers, and the configuration of a server that was kept).
$settings = Join-Path $env:APPDATA $Name
if (Test-Path -LiteralPath $settings) {
  if (-not $serverGone) {
    Write-Host "Settings kept in $settings : they hold the configuration of the server you kept."
  } elseif (Ask "Delete the app's settings folder ($settings)?") {
    Step "delete $settings" { Remove-Item -LiteralPath $settings -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host 'Settings removed.'
  }
}

Write-Host ''
Write-Host 'Done.'
exit 0
