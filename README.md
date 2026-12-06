# SubNetFlow Pulse

Agente para nodos **Proxmox VE** y servidores **Windows con Hyper-V** que mantiene al día el inventario de virtualización
de **SubNetFlow**. Cada pocos minutos lee el estado del nodo y lo envía cifrado a tu instalación de SubNetFlow por su
dominio público: CPU y RAM en uso, discos, almacenamiento, interfaces de red con su velocidad y cada VM (y, en Proxmox, cada
contenedor LXC) con su consumo.

| | |
|---|---|
| **Versión** | 1.1.1 |
| **Protocolo** | `snf-pulse-v1` (ver [PROTOCOL.md](PROTOCOL.md)) |
| **Requisitos** | Proxmox VE 8 o 9, `python3` y `python3-cryptography` (paquete de Debian). En Windows, ver la sección 8 |
| **Compatible con** | SubNetFlow 1.9.97 o posterior (Proxmox); 2.8.0 o posterior (Windows con Hyper-V) |
| **Licencia** | Propietaria, de código visible (ver [LICENSE.md](LICENSE.md)) |

---

## Contenido

1. [Qué hace](#1-qué-hace)
2. [Qué envía y qué no](#2-qué-envía-y-qué-no)
3. [Cómo protege los datos](#3-cómo-protege-los-datos)
4. [Instalación](#4-instalación)
5. [Operación](#5-operación)
6. [Actualizar, cambiar el token y desinstalar](#6-actualizar-cambiar-el-token-y-desinstalar)
7. [Solución de problemas](#7-solución-de-problemas)
8. [Windows Server con Hyper-V](#8-windows-server-con-hyper-v)
9. [Estructura del repositorio](#9-estructura-del-repositorio)

---

## 1. Qué hace

- Corre en el nodo como servicio de systemd (`subnetflow-pulse.service`).
- Cada intervalo lee el estado del nodo, arma un reporte, lo cifra y lo envía a SubNetFlow. El intervalo lo decides en SubNetFlow: 1, 5 (predeterminado), 10, 20, 30 o 60 minutos. El agente lo toma de cada respuesta del servidor, así que no hace falta tocar el nodo para cambiarlo.
- En SubNetFlow, el nodo muestra **CPU y RAM en uso reales** y cada VM o LXC, su consumo, sistema e IP.
- Si el nodo ya está registrado en SubNetFlow, su ficha se actualiza cuando cambia el hardware. En el servidor solo se llenan los campos que estaban vacíos: nunca se pisa lo escrito a mano.
- Si el nodo aún no está registrado, SubNetFlow ofrece **Registrar nodo** con los datos del reporte.
- Es **de solo lectura**: no cambia nada en el nodo ni en sus VM.

## 2. Qué envía y qué no

**Envía** (puedes verlo tal cual con `pulse.py dry-run`):

| Dato | De dónde sale |
|---|---|
| Estado del nodo: CPU, RAM, carga, tiempo encendido, versión de Proxmox | `pvesh get /nodes/<nodo>/status` |
| CPU en uso medida durante 1 segundo | `/proc/stat` |
| Interfaces, bridges y su configuración | `pvesh get /nodes/<nodo>/network` |
| Velocidad y estado de cada puerto físico | `/sys/class/net/*/speed` y `operstate` |
| Almacenamientos y su capacidad | `pvesh get /nodes/<nodo>/storage` |
| Discos físicos (modelo, tamaño, tipo, serie) | `pvesh get /nodes/<nodo>/disks/list` |
| VM y LXC: estado, vCPU, RAM, disco, consumo y etiquetas | `pvesh get /nodes/<nodo>/qemu` y `/lxc` |
| De cada VM/LXC: sistema (`ostype`), bridge, VLAN, MAC e IP configurada | `/etc/pve/nodes/<nodo>/{qemu-server,lxc}/*.conf` |
| Discos y PCIe en passthrough | Los mismos archivos y `lspci -Dnn` |
| Fabricante, modelo y tipo de chasis | `/sys/class/dmi/id/` |
| Tipo de RAM, ECC y módulos | `dmidecode -t 16` y `-t 17` |

**No envía:** contraseñas ni claves, el contenido de los discos o de las VM, notas de las VM, registros del sistema, credenciales de Proxmox ni nada que el agente no lea de la lista anterior.

## 3. Cómo protege los datos

- **Token por sede.** SubNetFlow genera un token único por sede (`snfp_<id>_<secreto>`) que se ve una sola vez. Se puede **rotar** (el anterior deja de valer en el acto) o **revocar**.
- **Cifrado de extremo a extremo además de HTTPS.** Cada reporte va en un sobre **AES-256-GCM** con una llave derivada del token (HKDF-SHA256). La llave nunca viaja. Aunque un proxy o un túnel (Cloudflare, por ejemplo) termine el TLS, solo tu SubNetFlow puede leer el reporte.
- **Respuesta autenticada.** La respuesta del servidor también va cifrada con la misma llave: si no descifra, el agente la descarta. Así sabe que habla con tu SubNetFlow y no con un impostor.
- **Sin repeticiones.** Cada sobre lleva marca de tiempo (ventana de ±5 minutos) y un nonce aleatorio que el servidor no acepta dos veces.
- **Aislamiento por sede.** El token solo puede escribir en su sede. En SubNetFlow los datos quedan cifrados con la llave de la sede, y la IP y la MAC de las cargas se censuran según el rol.
- **En el nodo.** La configuración con el token queda en `/etc/subnetflow-pulse/agent.conf`, con permisos `600` de root. El agente se niega a arrancar si el archivo tiene permisos más abiertos. El servicio corre con el aislamiento de systemd que permite su tarea; ver `subnetflow-pulse.service`.

El detalle está en [PROTOCOL.md](PROTOCOL.md) y [SECURITY.md](SECURITY.md).

## 4. Instalación

1. **En SubNetFlow:** abre la sede, ve a **Virtualización → 📡 SubNetFlow Pulse → Crear agente** (pide tu segundo factor si tienes MFA). Copia el token: solo se muestra esta vez.
2. **En el nodo** (consola de Proxmox o SSH, como root):

   ```bash
   apt-get install -y git python3-cryptography
   git clone https://github.com/EBR666/subnetflow-pulse.git
   cd subnetflow-pulse
   ./install.sh --url https://subnetflow.ejemplo.com
   ```

   El instalador pide el token sin mostrarlo, para que no quede en el historial. Copia el programa a `/opt/subnetflow-pulse`, guarda la configuración, hace un reporte de prueba y activa el servicio. Si la prueba falla, no activa nada.

3. **De vuelta en SubNetFlow:** el nodo aparece en el panel del agente. Si no estaba registrado, usa **Registrar nodo**.

Para varios nodos de la misma sede se usa el mismo token: cada nodo reporta con su nombre.

## 5. Operación

```bash
systemctl status subnetflow-pulse          # estado del servicio
journalctl -u subnetflow-pulse -f          # registro en vivo
/opt/subnetflow-pulse/pulse.py dry-run     # lo que enviaría, en claro, sin enviarlo
/opt/subnetflow-pulse/pulse.py test        # un reporte ahora, con el resultado
/opt/subnetflow-pulse/pulse.py version
```

El servicio usa como máximo 128 MB de RAM y el 20 % de una CPU. Cada reporte tarda unos segundos: 1 s de muestra de CPU y las consultas a `pvesh`.

## 6. Actualizar, cambiar el token y desinstalar

```bash
cd subnetflow-pulse && git pull
./install.sh --upgrade        # actualiza el programa y conserva la configuración
./install.sh --set-token      # tras rotar el token en SubNetFlow
./uninstall.sh                # quita el servicio y el programa (conserva /etc/subnetflow-pulse)
./uninstall.sh --purge        # también borra la configuración y el token
```

Al desinstalar, revoca el token en SubNetFlow si no vas a reinstalar el agente.

## 7. Solución de problemas

| Mensaje | Causa y solución |
|---|---|
| `token rechazado` | El token se rotó o revocó, o se copió incompleto. Cópialo de nuevo y aplica `./install.sh --set-token`. |
| `marca de tiempo fuera de la ventana` o 401 constantes | La hora del nodo no está al día. Revisa NTP: `chronyc tracking`. |
| `respuesta no auténtica del servidor` | La respuesta no la firmó tu SubNetFlow (proxy que altera el cuerpo, o dirección equivocada). Revisa `SNF_URL`. |
| `CERTIFICATE_VERIFY_FAILED` | El certificado no es de una CA pública. Pon tu CA en `SNF_CA_FILE` en `agent.conf`. |
| `el servidor pide esperar` | Dos reportes del mismo nodo con menos de 20 s de diferencia: el agente espera y sigue. |
| `Falta python3-cryptography` | `apt-get install -y python3-cryptography`. |
| 403 / 1020 de Cloudflare | Una regla de WAF o de bots bloquea al agente. Permite `POST /api/pulse/v1/report` en tu dominio. |
| `Cloudflare Access bloquea al agente` | El dominio está protegido con Cloudflare Access y el agente no puede iniciar sesión como una persona. Ver 7.1. |

### 7.1 SubNetFlow detrás de Cloudflare Access

Si el dominio de SubNetFlow está protegido con **Cloudflare Access** (Zero Trust), toda petición sin sesión recibe un `302`
hacia la página de inicio de sesión, también la del agente. Hay dos formas de dejarlo pasar.

**Opción A — token de servicio (recomendada):** Access sigue protegiendo la ruta; solo pasa quien tenga el token de servicio.

1. En Cloudflare: **Zero Trust → Access → Service Auth → Service Tokens → Create Service Token**. Ponle un nombre (`subnetflow-pulse`) y copia el **Client ID** y el **Client Secret**: el secreto se ve una sola vez.
2. **Zero Trust → Access → Applications → Add an application → Self-hosted**:
   - dominio: el de SubNetFlow; ruta: `api/pulse/v1/report`;
   - política: acción **Service Auth**, regla *Include → Service Token →* el que creaste.

   Una aplicación con ruta es más específica que la del dominio completo, así que manda en esa ruta.
3. En cada nodo: `sudo ./install.sh --cf-access`. Pide el Client ID y el Client Secret sin mostrar el secreto, los guarda en `agent.conf` y hace la prueba. El agente los envía en `CF-Access-Client-Id` y `CF-Access-Client-Secret`.

**Opción B — Bypass:** la misma aplicación del paso 2, pero con la acción **Bypass** (*Include → Everyone*), y sin tocar el nodo. Es más simple; la ruta queda protegida solo por el cifrado y el token del propio agente, que bastan, pero pierdes la capa de Access.

En los dos casos, el resto del dominio sigue detrás de Access.

## 8. Windows Server con Hyper-V

El agente de Windows (`windows/pulse.ps1`) habla el mismo protocolo que el de Proxmox, con el mismo token de la sede. No es
un servicio: es una **tarea programada** que corre cada 5 minutos con la cuenta **SYSTEM**, envía un reporte y termina.

| | |
|---|---|
| **Requisitos** | Windows Server 2019 o posterior con el rol Hyper-V, **PowerShell 7.4 o superior** (`winget install Microsoft.PowerShell`) y `git` |
| **Compatible con** | SubNetFlow 2.8.0 o posterior |

Windows PowerShell 5.1 (el que trae Windows) no sirve: no tiene AES-GCM. Sin el módulo de Hyper-V, el agente reporta solo
el hardware del servidor.

### 8.1 Instalación

1. **En SubNetFlow**, igual que en Proxmox: **Virtualización → 📡 SubNetFlow Pulse → Crear agente** y copia el token.
2. **En el servidor**, en PowerShell 7 (`pwsh`) **como administrador**:

   ```powershell
   git clone https://github.com/EBR666/subnetflow-pulse.git
   cd subnetflow-pulse\windows
   .\install.ps1 -Url https://subnetflow.ejemplo.com
   ```

   El instalador:
   - pide el token sin mostrarlo (tres intentos);
   - guarda la configuración en `%ProgramData%\SubNetFlowPulse\agent.json`, que solo pueden leer SYSTEM y el grupo
     Administradores;
   - copia el agente a `%ProgramFiles%\SubNetFlowPulse`;
   - hace un reporte de prueba y, si sale bien, registra la tarea `\SubNetFlow\SubNetFlow Pulse`.

   Si la directiva de ejecución no deja correr el script: `pwsh -ExecutionPolicy Bypass -File .\install.ps1 -Url …`.

3. **De vuelta en SubNetFlow:** el servidor aparece en el panel del agente con su nombre de equipo. Si no estaba
   registrado, usa **Registrar nodo**: queda como nodo Hyper-V.

### 8.2 Operación

En PowerShell 7 como administrador (la configuración solo la leen SYSTEM y Administradores):

```powershell
Get-ScheduledTaskInfo -TaskPath '\SubNetFlow\' -TaskName 'SubNetFlow Pulse'   # última ejecución y resultado
Get-Content "$env:ProgramData\SubNetFlowPulse\pulse.log" -Tail 20 -Wait        # registro
& "$env:ProgramFiles\SubNetFlowPulse\pulse.ps1" dry-run    # lo que enviaría, en claro, sin enviarlo
& "$env:ProgramFiles\SubNetFlowPulse\pulse.ps1" test       # un reporte ahora, con el resultado
& "$env:ProgramFiles\SubNetFlowPulse\pulse.ps1" version
```

- **Intervalo:** la tarea corre cada 5 minutos. Si en SubNetFlow eliges un intervalo mayor, las ejecuciones intermedias
  terminan sin reportar; uno de 1 minuto se cumple cada 5. El intervalo y las esperas tras un error quedan en
  `%ProgramData%\SubNetFlowPulse\state.json`.
- **Registro:** `pulse.log` guarda una línea por reporte o error, nunca el token. Al pasar de 1 MB pasa a `pulse.log.1` y empieza de nuevo.
- **Qué envía:** el hardware (`Win32_ComputerSystem`, `Win32_Processor`, `Win32_PhysicalMemory`, `Win32_SystemEnclosure`),
  los puertos físicos (`Get-NetAdapter -Physical`), las IP del servidor, los discos (`Get-PhysicalDisk`), los volúmenes
  fijos, los switches virtuales (`Get-VMSwitch`) y cada VM (`Get-VM`): estado, generación, vCPU, memoria de inicio,
  asignada y máxima, disco, consumo, switch, MAC, VLAN de acceso, IP y el sistema que informa el invitado (integración
  KVP). No envía contraseñas, el contenido de las VM ni sus notas.

### 8.3 Actualizar, cambiar el token y desinstalar

```powershell
cd subnetflow-pulse; git pull; cd windows
.\install.ps1 -Upgrade        # copia la versión nueva y conserva la configuración
.\install.ps1 -SetToken       # tras rotar el token en SubNetFlow
.\install.ps1 -CfAccess       # token de servicio de Cloudflare Access (ver 7.1)
.\uninstall.ps1               # quita la tarea y el programa (conserva la configuración)
.\uninstall.ps1 -Purge        # también borra la configuración, el token, el estado y el registro
```

Por HTTP (solo en una red de pruebas) se instala con `-AllowHttp`. Los mensajes de la sección 7 son los mismos; la hora del
servidor se revisa con `w32tm /query /status`.

### 8.4 Pruebas del protocolo

```powershell
pwsh -NoProfile -File windows\tests\Protocol.Tests.ps1
```

Usan los vectores de `tests/vectors.json`, los mismos del agente de Python y de SubNetFlow, y no tocan la red ni Hyper-V.

## 9. Estructura del repositorio

```
pulse.py                    agente de Proxmox (recolección, cifrado y envío)
install.sh / uninstall.sh   instalador y desinstalador de Proxmox
subnetflow-pulse.service    servicio de systemd
windows/pulse.ps1           agente de Windows con Hyper-V (PowerShell 7.4+)
windows/install.ps1         instalador de Windows (tarea programada cada 5 min)
windows/uninstall.ps1       desinstalador de Windows
windows/tests/              pruebas del protocolo del agente de Windows
PROTOCOL.md                 protocolo snf-pulse-v1
tests/                      pruebas del protocolo (python3 -m unittest discover -s tests -v) y vectores compartidos
LICENSE.md / SECURITY.md / CHANGELOG.md
```

Copyright © 2026 Andrés Eduardo Brand Ruiz. Todos los derechos reservados.
