#Requires -Version 7.4
<#
  Pruebas del protocolo snf-pulse-v1 del agente de Windows, con los vectores compartidos (tests/vectors.json) que usan el
  agente de Python y SubNetFlow. No tocan la red ni Hyper-V. Se corren con:
    pwsh -NoProfile -File windows\tests\Protocol.Tests.ps1
#>
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\pulse.ps1') lib
$V = Get-Content (Join-Path $PSScriptRoot '..\..\tests\vectors.json') -Raw -Encoding utf8 | ConvertFrom-Json
$script:fail = 0

function Test-Case([string]$Name, [scriptblock]$Body) {
  try {
    if (& $Body) { Write-Host "ok   $Name" } else { Write-Host "FAIL $Name" -ForegroundColor Red; $script:fail++ }
  } catch {
    Write-Host "FAIL $Name : $($_.Exception.Message)" -ForegroundColor Red
    $script:fail++
  }
}
function Test-Throws([string]$Name, [scriptblock]$Body) {
  try { & $Body | Out-Null; Write-Host "FAIL $Name (no lanzó)" -ForegroundColor Red; $script:fail++ } catch { Write-Host "ok   $Name" }
}
$same = { param($a, $b) ($a | ConvertTo-Json -Depth 10 -Compress) -eq ($b | ConvertTo-Json -Depth 10 -Compress) }

$t = ConvertFrom-PulseToken $V.token
$key = Get-PulseKey $t.Id $t.Secret

Test-Case 'llave igual que el servidor' { [Convert]::ToHexString($key).ToLowerInvariant() -eq $V.key_hex }
Test-Case 'abre lo que cifra el servidor' {
  $p = Open-PulseEnvelope $key 'req' $t.Id $V.server_sealed_req.envelope -NoTimeCheck
  & $same $p $V.server_sealed_req.plain
}
Test-Case 'su propio sobre se abre (nonce y hora del vector)' {
  $vec = $V.agent_sealed_res
  $e = New-PulseEnvelope $key 'res' $t.Id $vec.plain $vec.envelope.ts ([byte[]]@(9) * 12)
  $e.n -eq $vec.envelope.n -and (& $same (Open-PulseEnvelope $key 'res' $t.Id ([pscustomobject]$e) -NoTimeCheck) $vec.plain)
}
Test-Case 'ida y vuelta con la hora actual' {
  $e = New-PulseEnvelope $key 'req' $t.Id @{ schema = 'subnetflow-node-1'; platform = 'hyperv'; node = 'HV-01' }
  [Math]::Abs($e.ts - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -le 2 -and (Open-PulseEnvelope $key 'req' $t.Id ([pscustomobject]$e)).node -eq 'HV-01'
}
$vec = $V.server_sealed_req.envelope
Test-Throws 'rechaza otra dirección' { Open-PulseEnvelope $key 'res' $t.Id $vec -NoTimeCheck }
Test-Throws 'rechaza la marca de tiempo alterada' {
  $alt = $vec | ConvertTo-Json | ConvertFrom-Json
  $alt.ts = $alt.ts + 1
  Open-PulseEnvelope $key 'req' $t.Id $alt -NoTimeCheck
}
Test-Throws 'rechaza un sobre fuera de la ventana de 5 min' { Open-PulseEnvelope $key 'req' $t.Id $vec }
Test-Throws 'rechaza otro token' { Open-PulseEnvelope (Get-PulseKey $t.Id ('B' * 52)) 'req' $t.Id $vec -NoTimeCheck }
# Entre paréntesis: en un arreglo la coma pesa más que el +, y `…, $V.token + 'Z'` agregaba el token válido y 'Z' sueltos.
foreach ($bad in @('', 'snfp_corto_x', $V.token.Replace('snfp_', 'snfx_'), ($V.token + 'Z'))) {
  Test-Throws "token mal formado: '$($bad.Substring(0, [Math]::Min(12, $bad.Length)))' ($($bad.Length) caracteres)" { ConvertFrom-PulseToken $bad }
}

# Fuera del protocolo: la primera ejecución (sin state.json) y el mensaje cuando Cloudflare responde en lugar de SubNetFlow.
Test-Case 'sin state.json, estado por defecto y sin error' {
  $script:DataDir = Join-Path ([IO.Path]::GetTempPath()) "snfp-prueba-$([guid]::NewGuid())" # carpeta que no existe; solo se lee
  $s = Read-PulseState
  $s -is [hashtable] -and [long]$s.next_after -eq 0 -and [int]$s.backoff -eq 60
}
Test-Case '403 de Cloudflare sin token de servicio: pide -CfAccess' {
  (Get-ForeignHint 'HTTP 403, application/json' $true $false 403) -like '*install.ps1 -CfAccess*'
}
Test-Case '403 de Cloudflare con token de servicio: revisar la política Service Auth' {
  (Get-ForeignHint 'HTTP 403, application/json' $true $true 403) -like '*política Service Auth*'
}
Test-Case 'respuesta ajena sin Cloudflare: no viene de SubNetFlow' {
  (Get-ForeignHint 'HTTP 502, text/html' $false $false 502) -like 'la respuesta no viene de SubNetFlow*'
}

if ($script:fail) { Write-Host "$($script:fail) prueba(s) fallaron." -ForegroundColor Red; exit 1 }
Write-Host 'Todas las pruebas pasaron.' -ForegroundColor Green
