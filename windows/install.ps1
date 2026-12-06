#Requires -Version 7.4
<#
.SYNOPSIS
  Instala o actualiza SubNetFlow Pulse en un servidor Windows con Hyper-V.

.DESCRIPTION
  - Copia pulse.ps1 a %ProgramFiles%\SubNetFlowPulse.
  - Guarda la configuración en %ProgramData%\SubNetFlowPulse\agent.json, legible solo por SYSTEM y Administradores.
  - Pide el token de la sede sin mostrarlo (no queda en el historial de la consola).
  - Hace un reporte de prueba y registra la tarea programada "\SubNetFlow\SubNetFlow Pulse" cada 5 minutos con la cuenta
    SYSTEM.

  Ejecútalo en PowerShell 7.4 o superior, como administrador, desde la carpeta windows del repositorio.

.EXAMPLE
  .\install.ps1 -Url https://subnetflow.ejemplo.com
  .\install.ps1 -SetToken        # aplica un token nuevo (tras rotarlo en SubNetFlow)
  .\install.ps1 -CfAccess        # guarda el token de servicio de Cloudflare Access
  .\install.ps1 -Upgrade         # copia la versión nueva de pulse.ps1 y conserva la configuración
#>
[CmdletBinding()]
param(
  [string]$Url,
  [switch]$SetToken,
  [switch]$CfAccess,
  [switch]$Upgrade,
  [switch]$AllowHttp
)

$ErrorActionPreference = 'Stop'
$TaskPath = '\SubNetFlow\'
$TaskName = 'SubNetFlow Pulse'
$ProgDir = Join-Path $env:ProgramFiles 'SubNetFlowPulse'
$DataDir = Join-Path $env:ProgramData 'SubNetFlowPulse'
$ConfPath = Join-Path $DataDir 'agent.json'
$TokenRe = '^snfp_[0-9A-HJKMNP-TV-Z]{16}_[0-9A-HJKMNP-TV-Z]{52}$'

function Stop-Install([string]$Message) {
  Write-Host "✗ $Message" -ForegroundColor Red
  exit 1
}

# --- Requisitos
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) { Stop-Install 'Ejecuta el instalador en PowerShell como administrador.' }
if ($PSVersionTable.PSVersion -lt [version]'7.4') { Stop-Install 'Hace falta PowerShell 7.4 o superior (winget install Microsoft.PowerShell). Windows PowerShell 5.1 no trae AES-GCM.' }
$src = Join-Path $PSScriptRoot 'pulse.ps1'
if (-not (Test-Path $src)) { Stop-Install "No encuentro pulse.ps1 junto al instalador ($PSScriptRoot)." }
if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) { Write-Host '⚠ El módulo Hyper-V no está disponible: el agente reportará solo el hardware del servidor.' -ForegroundColor Yellow }

# --- Carpeta de datos: solo SYSTEM y Administradores (por SID, sin depender del idioma de Windows)
function Set-PrivateAcl([string]$Path, [bool]$Container) {
  $acl = if ($Container) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
  $acl.SetAccessRuleProtection($true, $false)
  $inherit = if ($Container) { [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' } else { [Security.AccessControl.InheritanceFlags]::None }
  foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', $inherit, 'None', 'Allow')
    $acl.AddAccessRule($rule)
  }
  Set-Acl -Path $Path -AclObject $acl
}

New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
Set-PrivateAcl $DataDir $true

function Read-Conf {
  if (Test-Path $ConfPath) { return Get-Content $ConfPath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable }
  return @{ url = ''; token = ''; allow_http = $false; cf_access_client_id = ''; cf_access_client_secret = '' }
}

function Save-Conf([hashtable]$Conf) {
  if (-not (Test-Path $ConfPath)) { New-Item -ItemType File -Path $ConfPath | Out-Null }
  Set-PrivateAcl $ConfPath $false
  $Conf | ConvertTo-Json | Set-Content -Path $ConfPath -Encoding utf8
}

function Read-Secret([string]$Prompt) {
  $s = Read-Host -Prompt $Prompt -AsSecureString
  return (ConvertFrom-SecureString -SecureString $s -AsPlainText).Trim()
}

function Read-Token {
  for ($i = 1; $i -le 3; $i++) {
    $t = Read-Secret 'Pega el token de la sede (snfp_…; no se muestra)'
    if ($t -match $TokenRe) { return $t }
    Write-Host '✗ Ese no es un token de SubNetFlow Pulse (snfp_<id>_<secreto>). Cópialo de nuevo desde Virtualización → SubNetFlow Pulse.' -ForegroundColor Red
  }
  Stop-Install 'Tres intentos sin un token válido.'
}

$conf = Read-Conf

if ($CfAccess) {
  $conf.cf_access_client_id = Read-Secret 'Client ID del token de servicio de Cloudflare Access'
  $conf.cf_access_client_secret = Read-Secret 'Client Secret del token de servicio de Cloudflare Access'
  Save-Conf $conf
  Write-Host '✓ Token de servicio de Cloudflare Access guardado.' -ForegroundColor Green
  # Solo termina aquí si el agente ya está instalado (tarea registrada) y no se pidió nada más. Si la instalación anterior
  # no terminó (por ejemplo, Cloudflare respondió 403 sin este token), sigue: copia el agente, prueba y registra la tarea.
  $installed = [bool](Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue)
  if ($installed -and -not $SetToken -and -not $Url -and -not $Upgrade) { exit 0 }
}

if ($Url) {
  $u = $Url.TrimEnd('/')
  if (-not $u.StartsWith('https://') -and -not ($u.StartsWith('http://') -and $AllowHttp)) { Stop-Install 'La URL debe empezar por https:// (por HTTP, solo con -AllowHttp y en una red de pruebas).' }
  $conf.url = $u
  $conf.allow_http = [bool]$AllowHttp
}
if (-not $conf.url) { Stop-Install 'Indica la dirección de SubNetFlow: .\install.ps1 -Url https://subnetflow.ejemplo.com' }
if ($SetToken -or -not $conf.token) { $conf.token = Read-Token }
Save-Conf $conf

# --- Programa
New-Item -ItemType Directory -Path $ProgDir -Force | Out-Null
Copy-Item -Path $src -Destination (Join-Path $ProgDir 'pulse.ps1') -Force
Write-Host "✓ Agente copiado en $ProgDir" -ForegroundColor Green

# --- Reporte de prueba (si falla, la tarea no se registra)
$pwsh = Join-Path $PSHOME 'pwsh.exe'
& $pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ProgDir 'pulse.ps1') test
if ($LASTEXITCODE -ne 0) { Stop-Install 'El reporte de prueba falló: corrige lo que dice arriba y vuelve a correr el instalador.' }

# --- Tarea programada: cada 5 min, como SYSTEM. Una sola instancia a la vez; corta a los 4 min.
$action = New-ScheduledTaskAction -Execute $pwsh -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $ProgDir 'pulse.ps1')`" once"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5) -RandomDelay (New-TimeSpan -Seconds 30)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Host "✓ Tarea programada $TaskPath$TaskName registrada (cada 5 min, cuenta SYSTEM)." -ForegroundColor Green
Write-Host "  Registro del agente: $(Join-Path $DataDir 'pulse.log')"
if ($Upgrade) { Write-Host '✓ Actualización terminada: la configuración se conservó.' -ForegroundColor Green }
