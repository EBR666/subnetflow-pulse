#Requires -Version 7.4
<#
.SYNOPSIS
  Quita SubNetFlow Pulse de un servidor Windows: la tarea programada y el programa. Con -Purge, también la configuración
  (el token de la sede), el estado y el registro.
#>
[CmdletBinding()]
param([switch]$Purge)

$ErrorActionPreference = 'Stop'
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) { Write-Host '✗ Ejecútalo como administrador.' -ForegroundColor Red; exit 1 }

$task = Get-ScheduledTask -TaskPath '\SubNetFlow\' -TaskName 'SubNetFlow Pulse' -ErrorAction SilentlyContinue
if ($task) {
  Unregister-ScheduledTask -TaskPath '\SubNetFlow\' -TaskName 'SubNetFlow Pulse' -Confirm:$false
  Write-Host '✓ Tarea programada eliminada.' -ForegroundColor Green
}
$prog = Join-Path $env:ProgramFiles 'SubNetFlowPulse'
if (Test-Path $prog) {
  Remove-Item -Path $prog -Recurse -Force
  Write-Host "✓ $prog eliminado." -ForegroundColor Green
}
$data = Join-Path $env:ProgramData 'SubNetFlowPulse'
if ($Purge -and (Test-Path $data)) {
  Remove-Item -Path $data -Recurse -Force
  Write-Host "✓ $data eliminado (configuración, token, estado y registro)." -ForegroundColor Green
} elseif (Test-Path $data) {
  Write-Host "La configuración sigue en $data (con -Purge se borra). Revoca o rota el token en SubNetFlow si el servidor deja la sede."
}
