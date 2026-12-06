#Requires -Version 7.4
<#
.SYNOPSIS
  SubNetFlow Pulse para Windows Server con Hyper-V: reporta el hardware, el uso y las VM del servidor a SubNetFlow.

.DESCRIPTION
  Mismo protocolo que el agente de Proxmox (PROTOCOL.md, snf-pulse-v1): llave HKDF-SHA256 del token de la sede, sobre
  AES-256-GCM sobre el JSON comprimido con zlib, y respuesta del servidor también cifrada. El reporte usa el formato del
  comando de extracción de la pestaña Virtualización ("schema": "subnetflow-node-1", "platform": "hyperv").

  Lo corre una tarea programada cada 5 minutos con la cuenta SYSTEM (install.ps1). Cada ejecución hace un reporte y
  termina; el intervalo que pide SubNetFlow y las esperas tras un error quedan en state.json.

  Necesita PowerShell 7.4 o superior (.NET 8: HKDF, AesGcm y ZLibStream). Windows PowerShell 5.1 no trae AES-GCM.

.PARAMETER Command
  once     un reporte, respetando el intervalo y las esperas (lo usa la tarea programada)
  test     un reporte ya, con el detalle en la consola
  dry-run  muestra el JSON que se enviaría, sin enviarlo
  version  versión del agente y del protocolo

.PARAMETER Config
  Archivo de configuración (por defecto %ProgramData%\SubNetFlowPulse\agent.json).
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [ValidateSet('once', 'test', 'dry-run', 'version', 'lib')]
  [string]$Command = 'once',
  [string]$Config = (Join-Path $env:ProgramData 'SubNetFlowPulse\agent.json')
)

Set-StrictMode -Version 1.0
$script:Interactive = $false
$script:Name = 'subnetflow-pulse-win'
$script:Version = '1.1.1'
$script:Proto = 'snf-pulse-v1'
$script:ReportPath = '/api/pulse/v1/report'
$script:MaxSkew = 300
$script:TokenRe = '^snfp_([0-9A-HJKMNP-TV-Z]{16})_([0-9A-HJKMNP-TV-Z]{52})$'
$script:DataDir = Split-Path -Parent $Config

# --------------------------------------------------------------------------------------------------------------------
# Protocolo
# --------------------------------------------------------------------------------------------------------------------
function ConvertFrom-PulseToken([string]$Token) {
  $m = [regex]::Match(([string]$Token).Trim(), $script:TokenRe)
  if (-not $m.Success) { throw [ArgumentException]::new('token mal formado') }
  return @{ Id = $m.Groups[1].Value; Secret = $m.Groups[2].Value }
}

function Get-PulseKey([string]$AgentId, [string]$Secret) {
  $utf8 = [Text.Encoding]::UTF8
  return [Security.Cryptography.HKDF]::DeriveKey(
    [Security.Cryptography.HashAlgorithmName]::SHA256,
    $utf8.GetBytes($Secret), 32, $utf8.GetBytes("snf-pulse:$AgentId"), $utf8.GetBytes($script:Proto))
}

function Get-PulseAad([string]$Direction, [string]$AgentId, [long]$Ts) {
  return [Text.Encoding]::UTF8.GetBytes("$($script:Proto)|$Direction|$AgentId|$Ts")
}

function Compress-Zlib([byte[]]$Data) {
  $ms = [IO.MemoryStream]::new()
  $z = [IO.Compression.ZLibStream]::new($ms, [IO.Compression.CompressionLevel]::Optimal, $true)
  $z.Write($Data, 0, $Data.Length)
  $z.Dispose()
  return $ms.ToArray()
}

function Expand-Zlib([byte[]]$Data, [int]$Max = 8MB) {
  $in = [IO.MemoryStream]::new($Data)
  $z = [IO.Compression.ZLibStream]::new($in, [IO.Compression.CompressionMode]::Decompress)
  $out = [IO.MemoryStream]::new()
  $buf = [byte[]]::new(65536)
  while (($n = $z.Read($buf, 0, $buf.Length)) -gt 0) {
    $out.Write($buf, 0, $n)
    if ($out.Length -gt $Max) { throw 'respuesta demasiado grande' }
  }
  $z.Dispose()
  return $out.ToArray()
}

<#
  Cifra $Object para $Direction ('req' o 'res'). $Ts y $Nonce solo se fijan en las pruebas.
#>
function New-PulseEnvelope([byte[]]$Key, [string]$Direction, [string]$AgentId, $Object, [long]$Ts = 0, [byte[]]$Nonce = $null) {
  if (-not $Ts) { $Ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
  if (-not $Nonce) { $Nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(12) }
  $json = $Object | ConvertTo-Json -Depth 10 -Compress
  $plain = Compress-Zlib ([Text.Encoding]::UTF8.GetBytes($json))
  $ct = [byte[]]::new($plain.Length)
  $tag = [byte[]]::new(16)
  $gcm = [Security.Cryptography.AesGcm]::new($Key, 16)
  try { $gcm.Encrypt($Nonce, $plain, $ct, $tag, (Get-PulseAad $Direction $AgentId $Ts)) } finally { $gcm.Dispose() }
  $all = [byte[]]::new($ct.Length + 16)
  [Array]::Copy($ct, 0, $all, 0, $ct.Length)
  [Array]::Copy($tag, 0, $all, $ct.Length, 16)
  return [ordered]@{ v = 1; id = $AgentId; ts = $Ts; z = 1; n = [Convert]::ToBase64String($Nonce); c = [Convert]::ToBase64String($all) }
}

<#
  Descifra un sobre. Lanza un error si no es del agente, está fuera de la ventana de ±5 min (con $CheckTime) o la
  etiqueta GCM no coincide.
#>
function Open-PulseEnvelope([byte[]]$Key, [string]$Direction, [string]$AgentId, $Envelope, [switch]$NoTimeCheck) {
  if ($null -eq $Envelope -or $Envelope.v -ne 1 -or $Envelope.id -ne $AgentId) { throw 'sobre de otro agente o versión' }
  $ts = [long]$Envelope.ts
  if (-not $NoTimeCheck -and [Math]::Abs([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $ts) -gt $script:MaxSkew) { throw 'marca de tiempo fuera de la ventana de 5 min' }
  $raw = [Convert]::FromBase64String([string]$Envelope.c)
  if ($raw.Length -lt 17) { throw 'sobre demasiado corto' }
  $ct = [byte[]]::new($raw.Length - 16)
  $tag = [byte[]]::new(16)
  [Array]::Copy($raw, 0, $ct, 0, $ct.Length)
  [Array]::Copy($raw, $ct.Length, $tag, 0, 16)
  $plain = [byte[]]::new($ct.Length)
  $gcm = [Security.Cryptography.AesGcm]::new($Key, 16)
  try { $gcm.Decrypt([Convert]::FromBase64String([string]$Envelope.n), $ct, $tag, $plain, (Get-PulseAad $Direction $AgentId $ts)) } finally { $gcm.Dispose() }
  if ($Envelope.z -eq 1) { $plain = Expand-Zlib $plain }
  return [Text.Encoding]::UTF8.GetString($plain) | ConvertFrom-Json
}

# --------------------------------------------------------------------------------------------------------------------
# Lectura del servidor (solo lectura; ningún comando cambia nada)
# --------------------------------------------------------------------------------------------------------------------
function Get-GuestOsName($Vm) {
  try {
    $cs = Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_ComputerSystem -Filter "Name='$($Vm.Id)'" -ErrorAction Stop
    $kvp = $cs | Get-CimAssociatedInstance -ResultClassName Msvm_KvpExchangeComponent -ErrorAction Stop
    foreach ($item in @($kvp.GuestIntrinsicExchangeItems)) {
      $x = [xml]$item
      if ($x.SelectSingleNode("/INSTANCE/PROPERTY[@NAME='Name']/VALUE").InnerText -eq 'OSName') {
        return $x.SelectSingleNode("/INSTANCE/PROPERTY[@NAME='Data']/VALUE").InnerText
      }
    }
  } catch { }
  return ''
}

function Get-HyperVInventory {
  $out = @{ vswitches = @(); vms = @() }
  if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
    Write-PulseLog 'WARN' 'el módulo Hyper-V no está disponible: se reporta solo el hardware'
    return $out
  }
  $out.vswitches = @(Get-VMSwitch -ErrorAction SilentlyContinue | ForEach-Object {
      @{ name = $_.Name; type = [string]$_.SwitchType; uplink = [string]$_.NetAdapterInterfaceDescription; mgmt = [bool]$_.AllowManagementOS }
    })
  $out.vms = @(Get-VM -ErrorAction SilentlyContinue | ForEach-Object {
      $v = $_
      $disk = 0
      foreach ($d in @($v | Get-VMHardDiskDrive -ErrorAction SilentlyContinue)) {
        if ($d.Path) { try { $disk += [int64](Get-VHD -Path $d.Path -ErrorAction Stop).Size } catch { } }
      }
      $nics = @($v | Get-VMNetworkAdapter -ErrorAction SilentlyContinue | ForEach-Object {
          $vl = $_ | Get-VMNetworkAdapterVlan -ErrorAction SilentlyContinue
          @{
            switch = [string]$_.SwitchName
            mac    = [string]$_.MacAddress
            vlan   = $(if ($vl -and [string]$vl.OperationMode -eq 'Access') { [int]$vl.AccessVlanId } else { 0 })
            ips    = @($_.IPAddresses | ForEach-Object { [string]$_ })
          }
        })
      @{
        id = [string]$v.Id; name = $v.Name; state = [string]$v.State; generation = [int]$v.Generation; vcpus = [int]$v.ProcessorCount
        mem_startup = [int64]$v.MemoryStartup; mem_assigned = [int64]$v.MemoryAssigned; mem_max = [int64]$v.MemoryMaximum
        dynamic = [bool]$v.DynamicMemoryEnabled; cpu_pct = [int]$v.CPUUsage; uptime_s = [int]$v.Uptime.TotalSeconds
        disk_bytes = $disk; os = (Get-GuestOsName $v); nics = $nics
      }
    })
  return $out
}

function Get-PulseReport {
  $os = Get-CimInstance Win32_OperatingSystem
  $cs = Get-CimInstance Win32_ComputerSystem
  $cpu = @(Get-CimInstance Win32_Processor)
  $ram = Get-CimInstance Win32_PhysicalMemory | Select-Object -First 1
  $ma = Get-CimInstance Win32_PhysicalMemoryArray | Select-Object -First 1
  $gw = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric)
  $hv = Get-HyperVInventory
  $total = [int64]$cs.TotalPhysicalMemory
  return [ordered]@{
    schema   = 'subnetflow-node-1'
    platform = 'hyperv'
    node     = $env:COMPUTERNAME
    agent    = @{ name = $script:Name; version = $script:Version }
    os       = @{ caption = [string]$os.Caption; version = [string]$os.Version }
    status   = @{
      cpuinfo = @{
        model   = ([string]$cpu[0].Name -replace '\s+', ' ').Trim()
        sockets = $cpu.Count
        cores   = [int]($cpu | Measure-Object NumberOfCores -Sum).Sum
        cpus    = [int]($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum
      }
      memory  = @{ total = $total; used = $total - [int64]$os.FreePhysicalMemory * 1KB }
      uptime  = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    }
    ext      = @{
      cpu_pct = [double]($cpu | Measure-Object LoadPercentage -Average).Average
      dmi     = @{
        vendor       = [string]$cs.Manufacturer
        product      = [string]$cs.Model
        chassis_type = [string](@((Get-CimInstance Win32_SystemEnclosure).ChassisTypes) | Select-Object -First 1)
      }
      memory  = @{ smbios_type = [int]$ram.SMBIOSMemoryType; ecc_code = [int]$ma.MemoryErrorCorrection }
      nics    = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object {
          $up = $_.Status -eq 'Up'
          @{ name = $_.Name; desc = $_.InterfaceDescription; speed_mbps = $(if ($up) { [int64]($_.Speed / 1e6) } else { -1 }); state = $(if ($up) { 'up' } else { 'down' }); mac = $_.MacAddress }
        })
    }
    network  = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } | ForEach-Object {
        $a = $_
        @{ iface = $a.InterfaceAlias; address = $a.IPAddress; prefix = [int]$a.PrefixLength; gateway = [string]($gw | Where-Object InterfaceIndex -EQ $a.InterfaceIndex | Select-Object -First 1).NextHop }
      })
    vswitches = $hv.vswitches
    disks    = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
        @{ model = $_.FriendlyName; serial = ([string]$_.SerialNumber).Trim(); size = [int64]$_.Size; media = [string]$_.MediaType; bus = [string]$_.BusType }
      })
    storage  = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and [string]$_.DriveType -eq 'Fixed' } | ForEach-Object {
        @{ storage = "$($_.DriveLetter):"; label = $_.FileSystemLabel; total = [int64]$_.Size; avail = [int64]$_.SizeRemaining; fs = $_.FileSystem }
      })
    vms      = $hv.vms
  }
}

# --------------------------------------------------------------------------------------------------------------------
# Configuración, estado y registro
# --------------------------------------------------------------------------------------------------------------------
function Write-PulseLog([string]$Level, [string]$Message) {
  $line = '{0} {1} {2}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK'), $Level, $Message
  if ($script:Interactive) { Write-Host $line }
  try {
    $log = Join-Path $script:DataDir 'pulse.log'
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 1MB) { Move-Item $log "$log.1" -Force }
    Add-Content -Path $log -Value $line -Encoding utf8
  } catch { }
}

# Grupos que no pueden leer el archivo con el token: Todos, Usuarios y Usuarios autenticados (por SID, sin depender del
# idioma de Windows).
$script:OpenSids = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11')

function Test-PulseConfigAcl([string]$Path) {
  foreach ($rule in (Get-Acl -Path $Path).Access) {
    if ($rule.AccessControlType -ne 'Allow') { continue }
    try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }
    if ($script:OpenSids -contains $sid) { return $false }
  }
  return $true
}

function Read-PulseConfig([string]$Path) {
  if (-not (Test-Path $Path)) { throw "No existe $Path. Instala el agente con install.ps1." }
  if (-not (Test-PulseConfigAcl $Path)) { throw "$Path lo pueden leer otros usuarios: vuelve a correr install.ps1 -SetToken para dejarlo solo a SYSTEM y Administradores." }
  $c = Get-Content -Path $Path -Raw -Encoding utf8 | ConvertFrom-Json
  $url = ([string]$c.url).TrimEnd('/')
  if (-not $url.StartsWith('https://') -and -not ($url.StartsWith('http://') -and $c.allow_http -eq $true)) {
    throw 'url debe empezar por https:// (por HTTP, solo con allow_http y en una red de pruebas).'
  }
  try { $t = ConvertFrom-PulseToken ([string]$c.token) } catch { throw "El token de $Path está vacío o incompleto. Cámbialo con: .\install.ps1 -SetToken" }
  $cf = $null
  if ($c.PSObject.Properties['cf_access_client_id'] -and $c.cf_access_client_id -and $c.cf_access_client_secret) {
    $cf = @{ Id = [string]$c.cf_access_client_id; Secret = [string]$c.cf_access_client_secret }
  }
  return @{ Url = $url; AgentId = $t.Id; Key = (Get-PulseKey $t.Id $t.Secret); CfAccess = $cf }
}

function Read-PulseState {
  $p = Join-Path $script:DataDir 'state.json'
  # -ErrorAction Stop: sin él, el archivo que aún no existe (primera ejecución) no llega al catch; el error salía en rojo y
  # el estado quedaba vacío (backoff 0).
  try {
    $s = Get-Content -LiteralPath $p -Raw -Encoding utf8 -ErrorAction Stop | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    if ($s -is [hashtable]) { return $s }
  } catch { }
  return @{ next_after = 0; backoff = 60 }
}

function Save-PulseState([hashtable]$State) {
  try {
    $State | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $script:DataDir 'state.json') -Encoding utf8 -ErrorAction Stop
  } catch {
    Write-PulseLog 'WARN' "no se pudo guardar el estado: $($_.Exception.Message)"
  }
}

# --------------------------------------------------------------------------------------------------------------------
# Envío
# --------------------------------------------------------------------------------------------------------------------
function Get-ForeignHint([string]$Detail, [bool]$Cloudflare = $false, [bool]$HasCfAccess = $false, [int]$Status = 0) {
  if ($Detail -match 'cloudflareaccess\.com|Cloudflare-Access') {
    return "Cloudflare Access bloquea al agente ($Detail). Crea un token de servicio en Zero Trust → Access → Service Auth, dale acceso a /api/pulse/v1/report y guárdalo con: .\install.ps1 -CfAccess. Ver README, sección 7.1."
  }
  if ($Cloudflare -and $Status -eq 403) {
    if (-not $HasCfAccess) {
      return "Cloudflare rechazó el reporte ($Detail) y el agente no tiene token de servicio de Cloudflare Access. Si /api/pulse/v1/report está detrás de Access, guárdalo con: .\install.ps1 -CfAccess (README, sección 7.1). Si no, revisa el WAF y el modo de bots de Cloudflare."
    }
    return "Cloudflare rechazó el reporte ($Detail) aunque el agente envía un token de servicio. Revisa que ese token esté en la política Service Auth de la aplicación de Access de /api/pulse/v1/report, y el WAF y el modo de bots de Cloudflare."
  }
  return "la respuesta no viene de SubNetFlow ($Detail). Revisa la url y el proxy o WAF delante de SubNetFlow."
}

function Send-PulseEnvelope($Conf, $Envelope) {
  $handler = [Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false
  $client = [Net.Http.HttpClient]::new($handler)
  $client.Timeout = [TimeSpan]::FromSeconds(30)
  try {
    $req = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, $Conf.Url + $script:ReportPath)
    $req.Content = [Net.Http.StringContent]::new(($Envelope | ConvertTo-Json -Compress), [Text.Encoding]::UTF8, 'application/json')
    [void]$req.Headers.TryAddWithoutValidation('Accept', 'application/json')
    [void]$req.Headers.TryAddWithoutValidation('User-Agent', "$($script:Name)/$($script:Version)")
    if ($Conf.CfAccess) {
      [void]$req.Headers.TryAddWithoutValidation('CF-Access-Client-Id', $Conf.CfAccess.Id)
      [void]$req.Headers.TryAddWithoutValidation('CF-Access-Client-Secret', $Conf.CfAccess.Secret)
    }
    $resp = $client.SendAsync($req).GetAwaiter().GetResult()
    $status = [int]$resp.StatusCode
    $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    $retry = 0
    if ($resp.Headers.RetryAfter -and $resp.Headers.RetryAfter.Delta) { $retry = [int]$resp.Headers.RetryAfter.Delta.TotalSeconds }
    try { $body = $text | ConvertFrom-Json -ErrorAction Stop } catch { $body = $null }
    # SubNetFlow responde el sobre (200) o un JSON con `error` (401, 429…). Lo demás viene de lo que está delante
    # (Cloudflare, un proxy o un WAF), aunque sea JSON: Cloudflare da sus errores en JSON, sin `error`, a quien pide
    # application/json. Antes eso salía como "el servidor respondió 403: " sin más detalle.
    $fromSnf = $body -is [pscustomobject] -and ($status -eq 200 -or $body.PSObject.Properties['error'])
    if (-not $fromSnf) {
      $ctype = if ($resp.Content.Headers.ContentType) { $resp.Content.Headers.ContentType.MediaType } else { '?' }
      $detail = "HTTP $status, $ctype"
      $auth = [string]($resp.Headers.WwwAuthenticate | Select-Object -First 1)
      if ($auth) { $detail += ", $($auth.Substring(0, [Math]::Min(60, $auth.Length)))" }
      $vals = $null
      $cloudflare = $resp.Headers.TryGetValues('CF-Ray', [ref]$vals)
      $vals = $null
      if ($resp.Headers.TryGetValues('cf-mitigated', [ref]$vals)) { $detail += ", cf-mitigated: $(@($vals)[0])" }
      if ($body -is [pscustomobject] -and $body.PSObject.Properties['title']) {
        $title = [string]$body.title
        $detail += ", «$($title.Substring(0, [Math]::Min(80, $title.Length)))»"
      }
      throw (Get-ForeignHint $detail $cloudflare ([bool]$Conf.CfAccess) $status)
    }
    return @{ Status = $status; Body = $body; Retry = $retry }
  } finally {
    $client.Dispose()
  }
}

<#
  Un reporte. Devuelve @{ Report; Response } o lanza: 'UNAUTHORIZED: …', 'TOO_SOON: <s>' u otro error.
#>
function Invoke-PulseReport($Conf) {
  $report = Get-PulseReport
  $env = New-PulseEnvelope $Conf.Key 'req' $Conf.AgentId $report
  $r = Send-PulseEnvelope $Conf $env
  if ($r.Status -eq 401) { throw "UNAUTHORIZED: $($r.Body.error)" }
  if ($r.Status -eq 429) { throw "TOO_SOON: $(if ($r.Retry) { $r.Retry } else { 120 })" }
  if ($r.Status -ne 200) { throw "el servidor respondió $($r.Status): $($r.Body.error)" }
  # La respuesta también va cifrada: si no descifra, no viene de tu SubNetFlow.
  try { $resp = Open-PulseEnvelope $Conf.Key 'res' $Conf.AgentId $r.Body } catch { throw "respuesta no auténtica del servidor ($($_.Exception.Message))" }
  return @{ Report = $report; Response = $resp }
}

function Invoke-PulseOnce([switch]$Force) {
  $conf = Read-PulseConfig $Config
  $state = Read-PulseState
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  if (-not $Force -and $now -lt [long]$state.next_after) { return 0 }
  try {
    $r = Invoke-PulseReport $conf
    $interval = [Math]::Max(60, [Math]::Min(3600, [int]$(if ($r.Response.interval_s) { $r.Response.interval_s } else { 300 })))
    # La tarea corre cada 5 min: con un intervalo mayor, las ejecuciones intermedias no reportan.
    Save-PulseState @{ next_after = $now + $interval - 30; backoff = 60 }
    $reg = if ($r.Response.registered) { 'registrado en SubNetFlow' } else { 'aún no registrado en SubNetFlow' }
    Write-PulseLog 'INFO' ("reporte enviado: servidor {0}, {1} VM; {2}; próximo en {3} s" -f $r.Report.node, @($r.Report.vms).Count, $reg, $interval)
    if ($Force) {
      Write-Host ("OK: SubNetFlow recibió el reporte del servidor {0} ({1} VM)." -f $r.Report.node, @($r.Report.vms).Count)
      Write-Host ("Registrado en SubNetFlow: {0}. Próximo reporte en {1} min." -f $(if ($r.Response.registered) { 'sí' } else { 'no (regístralo desde Virtualización)' }), [int]($interval / 60))
    }
    return 0
  } catch {
    $msg = $_.Exception.Message
    if ($msg -like 'UNAUTHORIZED:*') {
      Save-PulseState @{ next_after = $now + 3600; backoff = 60 }
      Write-PulseLog 'ERROR' "token rechazado ($($msg.Substring(13).Trim())): revocado, rotado o inválido. Actualízalo con: .\install.ps1 -SetToken"
      return 3
    }
    if ($msg -like 'TOO_SOON:*') {
      $wait = [int]$msg.Substring(9)
      Save-PulseState @{ next_after = $now + $wait; backoff = [int]$state.backoff }
      Write-PulseLog 'WARN' "el servidor pide esperar $wait s"
      return 0
    }
    $backoff = [Math]::Min(900, [Math]::Max(60, [int]$state.backoff) * 2)
    Save-PulseState @{ next_after = $now + [int]$state.backoff - 30; backoff = $backoff }
    Write-PulseLog 'WARN' "no se pudo reportar: $msg (reintento en $([int]$state.backoff) s o en la próxima ejecución)"
    return 1
  }
}

# --------------------------------------------------------------------------------------------------------------------
if ($Command -eq 'lib') { return } # cargado con ". .\pulse.ps1 lib" (pruebas)
$script:Interactive = $Command -ne 'once'
switch ($Command) {
  'version' { Write-Host "$($script:Name) $($script:Version) (protocolo $($script:Proto))"; exit 0 }
  'dry-run' { Get-PulseReport | ConvertTo-Json -Depth 10; exit 0 }
  'test' { try { exit (Invoke-PulseOnce -Force) } catch { Write-Host "Falló el reporte: $($_.Exception.Message)"; exit 1 } }
  default { try { exit (Invoke-PulseOnce) } catch { Write-PulseLog 'ERROR' $_.Exception.Message; exit 1 } }
}
