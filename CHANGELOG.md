# Changelog — SubNetFlow Pulse

## 1.1.1 — 2026-12-06

Correcciones del agente de Windows tras la primera instalación en un servidor real. El de Proxmox (`pulse.py`) no cambia;
solo su número de versión.

### Corregido
- **Primera ejecución (`Read-PulseState`):** sin `state.json`, `Get-Content` mostraba un error en rojo que el `try` no
  atrapaba, y el estado quedaba vacío: el aviso decía "reintento en 0 s". Ahora arranca con el estado por defecto, sin
  error. Si no puede guardar el estado, lo anota en el registro.
- **Un 403 de Cloudflare salía sin explicación:** "el servidor respondió 403: ", porque Cloudflare responde sus errores en
  JSON (sin `error`) a quien pide `application/json`. Ahora una respuesta que no es el sobre ni un error de SubNetFlow se
  trata como ajena, con su código, tipo, `cf-mitigated` y título. Si es un 403 de Cloudflare, el mensaje dice:
  - sin token de servicio: que lo guarde con `.\install.ps1 -CfAccess`;
  - con él: que revise la política Service Auth de la aplicación de Access, el WAF y el modo de bots.
- **`install.ps1 -CfAccess` sin el agente instalado:** guardaba el token de servicio y terminaba, sin copiar el agente ni
  registrar la tarea. Ahora solo termina ahí si la tarea ya existe; si no (una instalación que falló), sigue con la
  instalación.
- **Pruebas (`windows/tests/Protocol.Tests.ps1`):** el caso del token con un carácter de más probaba el token válido (en un
  arreglo de PowerShell la coma pesa más que el `+`). Cuatro pruebas nuevas: la primera ejecución sin `state.json` y los
  mensajes de una respuesta ajena.

## 1.1.0 — 2026-12-06

Requiere SubNetFlow 2.8.0 o posterior para los servidores Windows. Los nodos Proxmox siguen sirviendo con 1.9.97 o posterior.

### Nuevo
- **Agente para Windows Server con Hyper-V** (`windows/pulse.ps1`), en PowerShell 7.4 o superior. Habla el mismo protocolo `snf-pulse-v1` que el de Proxmox (HKDF-SHA256, AES-256-GCM y zlib) y usa el mismo token de la sede. Windows PowerShell 5.1 no sirve: no trae AES-GCM.
- **Qué reporta:** el hardware (fabricante, modelo, chasis, CPU, RAM con su tipo y ECC), los puertos físicos con su velocidad, las IP del servidor, los discos y los volúmenes, los switches virtuales y cada VM con su estado, generación, vCPU, memoria, disco, consumo, switch, MAC, VLAN de acceso, IP y el sistema que informa el invitado. Ver PROTOCOL.md, sección 4.1.
- **Tarea programada** `\SubNetFlow\SubNetFlow Pulse`, cada 5 minutos con la cuenta SYSTEM, una sola instancia a la vez y un tope de 4 minutos. El intervalo que pide SubNetFlow y las esperas tras un error se guardan en `state.json`.
- **`windows/install.ps1`** (`-Url`, `-SetToken`, `-CfAccess`, `-Upgrade`, `-AllowHttp`): pide el token sin mostrarlo, deja la configuración en `%ProgramData%\SubNetFlowPulse` con acceso solo para SYSTEM y Administradores (el agente se niega a leerla si Todos, Usuarios o Usuarios autenticados tienen acceso), hace un reporte de prueba y solo entonces registra la tarea. **`windows/uninstall.ps1`** (`-Purge`).
- **Pruebas del protocolo** en PowerShell (`windows/tests/Protocol.Tests.ps1`) con los vectores compartidos de `tests/vectors.json`.

### Cambiado
- El agente de Proxmox (`pulse.py`) no cambia; solo su número de versión, que sigue al del repositorio.

## 1.0.4 — 2026-11-09

### Corregido
- **Nombre del equipo Lenovo:** se veía solo el tipo de máquina (`10T8S5W400`). Ahora se toma también el nombre comercial que Lenovo guarda en `product_version`, y se muestra `ThinkCentre M720q (10T8S5W400)`. En otros fabricantes no cambia, porque ese campo suele ser una revisión ("1.0").
- **Aviso «el servidor pide esperar» justo después de instalar:** el servicio arrancaba unos segundos después del reporte de prueba de `install.sh`, y el servidor rechaza dos del mismo nodo con menos de 20 s. Ahora espera de 20 a 30 s al arrancar.

## 1.0.3 — 2026-11-09

### Corregido
- **`./install.sh --cf-access` rechazaba el Client Secret real de Cloudflare:** exigía 64 caracteres hexadecimales, un formato supuesto que Cloudflare no garantiza. Ahora acepta cualquier secreto de 16 a 512 caracteres sin espacios, y si es incorrecto lo dice la prueba de conexión. El Client ID solo tiene que terminar en `.access`. Si no llega completo, el aviso dice cuántos caracteres se recibieron.

## 1.0.2 — 2026-11-09

### Nuevo
- **Cloudflare Access:** el agente puede enviar un token de servicio (`CF-Access-Client-Id` y `CF-Access-Client-Secret`). Se guarda con `./install.sh --cf-access`, o junto con la instalación (`--url … --cf-access`). Ver README, sección 7.1.

### Corregido
- **"Expecting value: line 1 column 1":** con el dominio detrás de Cloudflare Access, el agente seguía el `302` hacia la página de inicio de sesión y recibía HTML. Ahora no sigue redirecciones, y explica qué pasó y cómo resolverlo.
- **Respuestas que no vienen de SubNetFlow** (un proxy, una página de error): se informan con su código y su tipo, sin un error de Python.
- **`--set-token` y `--upgrade`** conservan el token de Cloudflare Access y la CA propia que ya estaban en `agent.conf`.

## 1.0.1 — 2026-11-09

### Corregido
- **`install.sh` no esperaba el token:** al pegar los cuatro comandos de la guía de una vez, la pregunta del token tomaba la línea siguiente (vacía). Ahora lee el token de la terminal (`/dev/tty`) y da tres intentos.
- **Un token inválido no detenía el instalador:** la validación corría dentro de una subshell y su error no frenaba nada; se guardaba un token vacío y la prueba fallaba con un traceback. Ahora se valida antes de instalar nada, y sin un token válido no se toca el sistema.
- **`pulse.py` con un token vacío o incompleto** mostraba un traceback de Python. Ahora dice que se corrija con `./install.sh --set-token`.

## 1.0.0 — 2026-11-09

Primera versión. Requiere SubNetFlow 1.9.97 o posterior.

### Nuevo
- Agente para nodos Proxmox VE: lee el estado del nodo y lo envía a SubNetFlow cada 1, 5, 10, 20, 30 o 60 minutos (lo decide SubNetFlow).
- Datos: CPU en uso (muestra de 1 s de `/proc/stat`), RAM, carga, discos, almacenamiento, red y velocidad de cada puerto, fabricante y chasis (DMI), tipo de RAM y ECC (`dmidecode`), VM y LXC con su consumo, sistema, bridge, VLAN, MAC e IP, y passthrough.
- Protocolo `snf-pulse-v1`: sobre AES-256-GCM con llave HKDF-SHA256 del token de la sede, anti-repetición (marca de tiempo y nonce) y respuesta del servidor autenticada.
- `install.sh` (instalar, `--upgrade`, `--set-token`), `uninstall.sh` (`--purge`) y servicio de systemd con aislamiento.
- `pulse.py dry-run` para ver lo que se enviaría, `test` para un reporte con resultado.
- Pruebas del protocolo con vectores compartidos con SubNetFlow (`tests/`).

### No probado
- En un nodo Proxmox VE real: el servicio de systemd y su aislamiento, `dmidecode` y la lectura de `/etc/pve`. Las pruebas corrieron en Linux sin Proxmox.
