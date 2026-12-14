# Adds or removes one folder in the PATH of the current user or of the machine.
# Used by the Windows installer. Works on the registry value directly so that
# entries such as %USERPROFILE%\bin keep their unexpanded form.
param(
  [Parameter(Mandatory = $true)][ValidateSet('add', 'remove')][string]$Action,
  [Parameter(Mandatory = $true)][ValidateSet('user', 'machine')][string]$Scope,
  [Parameter(Mandatory = $true)][string]$Dir
)

$ErrorActionPreference = 'Stop'
$Dir = $Dir.TrimEnd('\')
if (-not $Dir -or $Dir.Contains(';')) { exit 2 }

if ($Scope -eq 'machine') {
  $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
} else {
  $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
}
if ($null -eq $key) { exit 3 }

try {
  $current = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
  $entries = @($current.Split(';') | Where-Object { $_ -ne '' })
  $others = @($entries | Where-Object { $_.TrimEnd('\') -ine $Dir })
  if ($Action -eq 'add') {
    if ($others.Count -ne $entries.Count) { exit 0 }  # already there
    $others += $Dir
  } elseif ($others.Count -eq $entries.Count) {
    exit 0  # nothing to remove
  }
  $key.SetValue('Path', ($others -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
} finally {
  $key.Close()
}
exit 0
