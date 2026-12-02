[English version](Home-EN)

# Patch Manager: Wiki

Versión 1.4.5 (diciembre de 2026). Notas de la versión: [CHANGELOG.md](https://github.com/louzaonet/patch_manager/blob/main/CHANGELOG.md).

## Índice

1. [Visión general](#1-visión-general)
2. [Arquitectura](#2-arquitectura)
3. [Requisitos](#3-requisitos)
4. [Instalación del servidor](#4-instalación-del-servidor)
5. [Configuración de Semaphore UI](#5-configuración-de-semaphore-ui)
6. [Conectar hosts Ubuntu](#6-conectar-hosts-ubuntu)
7. [Conectar hosts Rocky Linux](#7-conectar-hosts-rocky-linux)
8. [Conectar hosts macOS](#8-conectar-hosts-macos)
9. [Conectar hosts Windows 10/11](#9-conectar-hosts-windows-1011)
10. [Notificaciones por correo](#10-notificaciones-por-correo)
11. [Ejecutar playbooks desde la CLI](#11-ejecutar-playbooks-desde-la-cli)
12. [Ejecutar playbooks desde Semaphore](#12-ejecutar-playbooks-desde-semaphore)
13. [Programación](#13-programación)
14. [Configuración del LLM y enrutado de modelos](#14-configuración-del-llm-y-enrutado-de-modelos)
15. [Uso del panel de IA](#15-uso-del-panel-de-ia)
16. [Integración con Slack](#16-integración-con-slack)
17. [Integración con Microsoft Teams](#17-integración-con-microsoft-teams)
18. [Cómo funciona el agente de IA](#18-cómo-funciona-el-agente-de-ia)
19. [Análisis de riesgo y datos de CVE](#19-análisis-de-riesgo-y-datos-de-cve)
20. [Referencia de la API de IA](#20-referencia-de-la-api-de-ia)
21. [Recetas propias](#21-recetas-propias)
22. [Gestión del inventario](#22-gestión-del-inventario)
23. [Ventanas de mantenimiento](#23-ventanas-de-mantenimiento)
24. [Notas de seguridad](#24-notas-de-seguridad)
25. [Resolución de problemas](#25-resolución-de-problemas)
26. [Desarrollo y pruebas](#26-desarrollo-y-pruebas)

---

## 1. Visión general

Patch Manager detecta, instala e informa de las actualizaciones del sistema operativo en un parque mixto de máquinas Ubuntu, Rocky Linux, macOS y Windows 10/11. Tiene dos capas:

- **Automatización**: los playbooks de Ansible hacen el trabajo determinista (detectar actualizaciones, instalar, reiniciar, escribir informes, enviar correo). Semaphore UI los lanza desde el navegador, según una programación o a través de su API.
- **IA**: un agente de LangGraph detrás de un pequeño panel en FastAPI. Lee los informes de actualizaciones de cada host, enriquece los CVE que esos hosts reportan con datos de CISA KEV y NVD, puntúa el riesgo, redacta resúmenes y responde preguntas. Cuando alguien pide parchear, prepara un **plan que tiene que aprobar una persona**; solo entonces llama a Semaphore.

Se le pueden enseñar playbooks propios sin tocar el código: basta con un manifiesto que dice qué plantilla lanzar, qué parámetros admite y dónde deja sus resultados (sección 21, "Capacidades").

El LLM nunca decide ejecutar nada por su cuenta, y todos los nodos tienen una alternativa sin LLM, así que el panel sigue funcionando (con una salida más sencilla) cuando el modelo no está disponible.

---

## 2. Arquitectura

```
  Navegador / Slack / Teams
          │
          ▼
  ┌───────────────────────── nginx (TLS :443) ─────────────────────────┐
  │   /      → Semaphore UI (:3000)        /ai/ → Patch Manager AI      │
  └────────────────────────────────────────────────────────────────────┘
          │                                        │  HTTP Basic / token
          │                                        ▼
          │                     agente LangGraph ── LLM (OpenRouter, llama-swap,
          │                     │                        Ollama, ...)
          │                     │ lee              ── CISA KEV, NIST NVD
          │                     ▼
          │      /var/lib/patch-manager/reports/hosts/*.json
          │                     ▲ escribe
          ▼                     │
   Ansible (vía Semaphore) ─────┘   ◄── plan aprobado: POST /api/project/{id}/tasks
          │ SSH / WinRM
   ┌──────┴───────┬─────────────┬──────────────┐
   Ubuntu       Rocky         macOS         Windows
```

Flujo de datos en una semana normal:

1. Semaphore ejecuta **Check Updates** cada noche. El resultado de cada host se guarda en `reports/hosts/<host>.json`.
2. Abres el panel y pulsas **Analyze risk**. El agente cruza inventario e informes, comprueba los CVE reportados contra KEV/NVD, puntúa y redacta el resumen.
3. Pulsas **Plan patches** (o escribes "patch prod, security only"). El agente prepara un plan (alcance, opciones y hosts agrupados por riesgo) y muestra **Approve / Reject**.
4. Al aprobarlo, el servicio lanza la plantilla **Apply Patches** en Semaphore con el límite y las variables extra del plan, y el panel consulta el estado de la tarea hasta que termina.

---

## 3. Requisitos

### Host de gestión

| Componente | Notas |
|------------|-------|
| Dónde | Un contenedor LXD (se recomienda Ubuntu 24.04), una VM o cualquier host con Docker. amd64 o arm64 (una Raspberry Pi 5 basta) |
| RAM / disco | 2 GB de RAM y 10 GB de disco para Semaphore + servicio de IA (el LLM se ejecuta en otro sitio) |
| Red | SSH (22) a los hosts Linux/macOS, WinRM (5986) a Windows, HTTPS al endpoint del LLM, `www.cisa.gov` y `services.nvd.nist.gov` |
| Software | Lo instalan los scripts: Python 3.11+, ansible-core 2.20+, Semaphore 2.19, nginx |

### Hosts gestionados

| SO | Requisitos |
|----|------------|
| Ubuntu 22.04 / 24.04 / 26.04 | SSH, Python 3 y un usuario con sudo sin contraseña |
| Rocky Linux 9 / 10 | SSH, Python 3, sudo sin contraseña y `dnf-plugins-core` (para `dnf needs-restarting`) |
| Rocky Linux 8 | Lo anterior, más Python 3.9+ (`dnf install python3.11`) y `ansible_python_interpreter: /usr/bin/python3.11`. ansible-core 2.20 ya no admite el Python 3.6 que trae por defecto |
| macOS 14 / 15 / 26 | Remote Login, Xcode Command Line Tools (Python 3) y sudo sin contraseña. En Apple silicon hacen falta las credenciales de un propietario del volumen para las actualizaciones del sistema (sección 8) |
| Windows 11 / Windows 10 con ESU | WinRM por HTTPS (5986) y una cuenta de administrador local, o bien OpenSSH |

---

## 4. Instalación del servidor

Elige un camino.

### 4.1 Contenedor LXD, instalación nativa (recomendada)

Semaphore y el servicio de IA se ejecutan como unidades de systemd dentro de un contenedor normal (sin privilegios). Sin Docker y sin anidamiento.

En el host LXD, desde la raíz del repositorio:

```bash
./deploy/lxd/create-container.sh patchmgr ubuntu:24.04 native
```

El script lanza el contenedor, copia el repositorio a `/opt/patch-manager` (sin secretos locales) y ejecuta dentro `deploy/native/install.sh`, que:

- instala ansible-core + pywinrm en `/opt/ansible-venv` y las colecciones de `requirements.yml`, y enlaza `ansible`, `ansible-playbook` y el resto de comandos en `/usr/local/bin`
- instala Semaphore desde el `.deb` oficial, después de comprobar su SHA-256 (base de datos SQLite, configuración en `/etc/semaphore/`)
- crea el administrador de Semaphore y guarda su contraseña en `/etc/semaphore/admin-password`
- instala el servicio de IA en `/opt/patch-manager/.venv`, con la configuración en `/etc/patch-manager/ai.env` y una contraseña aleatoria para el panel
- pone delante nginx con un certificado autofirmado (`/` Semaphore, `/ai/` panel)

Puedes volver a ejecutar el script sin problema: conserva los ficheros de configuración y los secretos que ya existan. Para instalar sin nginx (si terminas el TLS en otro sitio, por ejemplo con Cloudflare Tunnel): `install.sh --no-nginx`.

Después:

```bash
lxc exec patchmgr -- nano /etc/patch-manager/ai.env     # ajustes del LLM, ver sección 14
lxc exec patchmgr -- systemctl restart patch-ai
lxc exec patchmgr -- journalctl -u patch-ai -f
```

Para llegar al contenedor desde tu red local:

- **Si el contenedor tiene IP propia en la LAN** (perfil con una NIC `macvlan` o con un bridge enlazado a la interfaz física; `lxc list` la muestra), entra directamente por `https://<ip-del-contenedor>/`. No hace falta dispositivo proxy y nginx ve la dirección real de cada cliente.
- **Si no**, con un dispositivo proxy de LXD, por ejemplo del puerto 9443 del host al 443 del contenedor:

  ```bash
  lxc config device add patchmgr https proxy listen=tcp:0.0.0.0:9443 connect=tcp:127.0.0.1:443
  ```

  La URL es entonces la del host, `https://<ip-del-host>:9443/`. No uses el 8443: es el puerto por defecto de la API de LXD (`lxc config get core.https_address`) y el comando falla porque ya hay alguien escuchando.

Con ese dispositivo proxy, nginx ve todas las conexiones como si vinieran de 127.0.0.1, así que el límite de intentos de login fallidos (sección 24) es común para todos los clientes. Para conservar la dirección real, crea el dispositivo con `proxy_protocol=true` y activa en `/etc/nginx/sites-available/patch-manager` las líneas comentadas (`proxy_protocol` en los dos `listen 443`, `set_real_ip_from` y `real_ip_header`). Esta variante solo está validada con `nginx -t`, no con un dispositivo LXD real.

**macvlan y el propio host LXD.** Con una NIC macvlan, el host y sus contenedores no se ven entre sí aunque estén en la misma red: desde el contenedor, el host da "No route to host". Para parchear desde el contenedor el host que lo aloja, crea en el host una interfaz macvlan auxiliar con una IP libre y una ruta hacia el contenedor. En Ubuntu con netplan y systemd-networkd, sin tocar el fichero de netplan (cambia `eth0`, la IP auxiliar `10.40.50.231` y la del contenedor `10.40.50.102`; el nombre del fichero de `eth0` sale de `ls /run/systemd/network/`):

```bash
sudo install -d /etc/systemd/network/10-netplan-eth0.network.d
printf '[Network]\nMACVLAN=macvlan0\n' | sudo tee /etc/systemd/network/10-netplan-eth0.network.d/macvlan.conf
printf '[NetDev]\nName=macvlan0\nKind=macvlan\n\n[MACVLAN]\nMode=bridge\n' | sudo tee /etc/systemd/network/macvlan0.netdev
printf '[Match]\nName=macvlan0\n\n[Network]\nAddress=10.40.50.231/32\n\n[Route]\nDestination=10.40.50.102/32\n' \
  | sudo tee /etc/systemd/network/macvlan0.network
sudo networkctl reload && sudo networkctl reconfigure eth0
lxc exec patchmgr -- ip neigh flush dev eth0      # olvida la MAC antigua del host
```

`networkctl reconfigure eth0` reconfigura la interfaz principal; hazlo con acceso por consola o asumiendo un corte breve. En la prueba, después del cambio el host respondió desde el contenedor también en su IP normal, así que en el inventario pudo seguir con ella. Probado en un host Ubuntu con netplan y systemd-networkd; que sobreviva a un reinicio no está comprobado todavía.

El contenedor tiene que poder llegar a los hosts gestionados y al endpoint del LLM (openrouter.ai, o tu propio host con llama-swap/Ollama).

**Actualizar a una versión nueva.** Volver a lanzar `create-container.sh` sobre un contenedor que ya existe copia el repositorio entero, inventario incluido, y sustituye el tuyo por el de ejemplo. Para actualizar, copia el código sin `inventory/` y vuelve a ejecutar el instalador, que conserva `ai.env`, `semaphore.env` y los secretos:

```bash
# en el host LXD, con la versión nueva en ~/patch_manager
lxc exec patchmgr -- tar -C /opt --exclude=patch-manager/.venv -czf /root/patch-manager-antes.tgz patch-manager
tar -C ~/patch_manager --exclude=.git --exclude=.venv --exclude='__pycache__' --exclude=./inventory \
  --exclude=config/.env --exclude=config/ai.env -czf - . \
  | lxc exec patchmgr -- tar -C /opt/patch-manager -xzf -
lxc exec patchmgr -- bash /opt/patch-manager/deploy/native/install.sh
```

Revisa en el CHANGELOG si la versión nueva cambia algo de `inventory/` o añade variables a `ai.env`; esos ficheros no se tocan.

> Si `patch-ai` falla con `status=226/NAMESPACE`, el contenedor no admite las opciones de aislamiento de systemd. Comenta las líneas `Protect*`/`Private*` de `/etc/systemd/system/patch-ai.service` y ejecuta `systemctl daemon-reload`.

### 4.2 Contenedor LXD con Docker

Si prefieres el stack de Docker dentro de LXD:

```bash
./deploy/lxd/create-container.sh patchmgr ubuntu:24.04 docker
```

Esto crea el contenedor con `security.nesting=true` (más la interceptación de syscalls que necesita Docker) e instala Docker. Sigue con el apartado 4.3 dentro del contenedor. Si el almacenamiento de LXD es ZFS, el driver overlay2 de Docker necesita ZFS 2.2 o posterior.

### 4.3 Docker en cualquier host

```bash
cp config/env.example config/.env        && chmod 600 config/.env      # cambia todos los valores CHANGE_ME
cp config/ai.env.example config/ai.env   && chmod 600 config/ai.env    # LLM, contraseña del panel
cd docker
bash generate_certs.sh patch-manager.example.com
docker compose up -d
docker compose ps
```

Genera cada clave de Semaphore con `head -c32 /dev/urandom | base64`. No reutilices los valores de ejemplo.

| Servicio | URL |
|----------|-----|
| Semaphore UI | `https://<host>/` |
| Panel de IA | `https://<host>/ai/` |
| Health | `https://<host>/health` |

Lo importante del fichero de compose:

- Los datos de PostgreSQL 18 están en el volumen `pgdata`, montado en `/var/lib/postgresql` (las imágenes de PostgreSQL 18 cambiaron la ruta de datos).
- Semaphore recibe solo las partes del repositorio que usa Ansible (`ansible.cfg`, `playbooks/`, `inventory/`, `collections/`), en solo lectura. Los secretos de `config/` no se montan.
- `docker/semaphore/requirements.txt` añade pywinrm al Python de Semaphore al arrancar.
- Un servicio de un solo uso, `volume-init`, ajusta el propietario del volumen compartido `reports` (Semaphore escribe y el servicio de IA lee).
- El contenedor de IA se ejecuta en solo lectura, con un usuario sin privilegios y sin ninguna capability.

### Certificados TLS

El certificado autofirmado es para pruebas. Sustituye `server.crt`/`server.key` (Docker: `docker/nginx/certs/`; nativo: `/etc/ssl/patch-manager/`) por uno de tu sistema ACME o de tu CA interna y recarga nginx. Si el panel solo se publica a través de Cloudflare Tunnel + Access, puedes dejar nginx en HTTP plano dentro del contenedor y que el túnel termine el TLS.

---

## 5. Configuración de Semaphore UI

Entra como `admin` (Docker: contraseña de `config/.env`; nativo: `/etc/semaphore/admin-password`).

1. **Project**: crea uno, por ejemplo "Patch Management". Si creas más de uno, define `SEMAPHORE_PROJECT_ID` en `ai.env`.
2. **Key Store**: una clave privada SSH para Linux/macOS y una entrada "Login with password" para Windows (o guarda la contraseña en Vault, ver sección 22).
3. **Repository**: URL `/opt/patch-manager` (una ruta local; rama vacía).
4. **Inventory**: tipo **File**, ruta `inventory/hosts.yml`. Tiene que ser el fichero del repositorio, porque las variables de grupo están a su lado, en `inventory/group_vars/`. Un inventario "static" pegado a mano se ejecutaría sin ellas.
5. **Templates** (los nombres tienen que coincidir exactamente, sin distinguir mayúsculas, con `SEMAPHORE_TEMPLATE_*` de `ai.env`; "Apply Patches (old)" no vale como "Apply Patches"):

   | Plantilla | Playbook | Notas |
   |-----------|----------|-------|
   | Check Updates | `playbooks/check_updates.yml` | solo lectura en los hosts; prográmala cada noche |
   | Apply Patches | `playbooks/apply_patches.yml` | marca la casilla **Limit** en **Ansible prompts** de la plantilla: es la opción que permite a una tarea sobrescribir el límite (`allow_override_limit` en la API). Sin ella, Semaphore acepta el límite y luego ejecuta en todos los hosts, así que el servicio de IA rechaza ejecuciones limitadas sobre esa plantilla |
   | Reboot If Needed | `playbooks/reboot_if_needed.yml` | opcional |
   | Package Query | `playbooks/package_query.yml` | solo lectura; la lanza la IA cuando se pide la versión de un paquete "ahora" (sección 15). Marca **Limit** en **Ansible prompts**. El nombre se configura con `SEMAPHORE_TEMPLATE_PACKAGES` |
   | Docker Update | `playbooks/docker_update.yml` | opcional (sección 21) |

6. **Token de API**: menú de usuario → API Tokens → crear. Ponlo en `SEMAPHORE_API_TOKEN` y reinicia el servicio de IA.

La casilla **Dry Run** del diálogo de ejecución de Semaphore lanza Ansible con `--check`. `apply_patches.yml` lo trata igual que `patch_dry_run=true`: lista lo pendiente, no instala ni reinicia y deja el informe de la ejecución como `DRY-RUN`. `check_updates.yml` solo lee y se ejecuta igual con o sin esa casilla.

Semaphore instala las colecciones de `collections/requirements.yml` al empezar cada tarea. La instalación nativa, además, las deja preinstaladas para todo el sistema.

---

## 6. Conectar hosts Ubuntu

```bash
sudo systemctl enable --now ssh
sudo adduser --disabled-password --gecos "Ansible" ansible
echo "ansible ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/ansible
sudo chmod 0440 /etc/sudoers.d/ansible
# desde el host de gestión:
ssh-copy-id -i ~/.ssh/ansible_key.pub ansible@<host>
```

Añade el host bajo `ubuntu_servers` en `inventory/hosts.yml` y pruébalo con `ansible <host> -m ping`.

**Máquinas que suelen estar apagadas** (un equipo de escritorio): ponles `patch_may_be_offline: true`. Check Updates, Apply Patches, Reboot If Needed y Package Query prueban antes si responden (unos 14 s; `patch_offline_probe_timeout`) y, si no, las dejan fuera sin que la tarea falle. En el log, la prueba sale como `FAILED ... ignoring`, que es lo esperado. El informe conserva los datos de la última vez que estuvo encendida, marcado con `offline: true` y `offline_at`, y la IA, el correo y el panel la muestran como apagada en el último check, no como check fallido. Si pasan más de `REPORT_MAX_AGE_HOURS` sin poder comprobarla, vuelve a salir como caducada. Los hosts sin la variable no se prueban: si uno no responde, la tarea falla como siempre.

El modo solo seguridad simula una actualización con el pocket `-security` preferido (`apt-get -s -t <versión>-security dist-upgrade`) e instala, con esa misma preferencia, los paquetes cuya versión nueva viene de `-security`. Así entra la corrección de seguridad aunque `-updates` tenga una versión más nueva, y no se instala esa versión más nueva que no es de seguridad. Check Updates cuenta las actualizaciones de seguridad de la misma forma; si la simulación falla (dependencias rotas, un mirror sin `-security`), cuenta por el pocket de `apt list` y el informe lo dice en `security_check_error`, mientras que Apply Patches se para. Si no hay ninguna, no se instala nada. Una corrección que Canonical solo publica en `-updates` no cuenta como de seguridad.

`apt` no dice qué CVE corrige cada actualización. Los saca el controlador del OVAL de Canonical (sección 19), así que no hace falta instalar nada más en los hosts Ubuntu.

---

## 7. Conectar hosts Rocky Linux

```bash
sudo systemctl enable --now sshd
sudo useradd -m ansible
echo "ansible ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/ansible
sudo chmod 0440 /etc/sudoers.d/ansible
sudo dnf install -y dnf-plugins-core     # dnf needs-restarting
```

Rocky publica metadatos `updateinfo`, así que el modo solo seguridad (`dnf --security`) funciona y el playbook de comprobación puede recoger los IDs de CVE de cada aviso pendiente. Esos IDs de CVE son los que el servicio de IA enriquece con datos de KEV/NVD.

---

## 8. Conectar hosts macOS

Ejecuta el script auxiliar en cada Mac:

```bash
sudo ./scripts/setup_macos_ssh.sh admin "ssh-ed25519 AAAA... ansible@patch-manager"
```

El primer argumento es el usuario que usará Ansible; si lo omites, se configura el usuario que llama a `sudo`.

Activa Remote Login (en versiones recientes de macOS puede necesitar acceso total al disco para Terminal; si no, actívalo en Ajustes del Sistema → General → Compartir), comprueba que estén las Command Line Tools, configura sudo sin contraseña e instala la clave.

**Apple silicon**: `softwareupdate` solo instala actualizaciones de macOS si recibe las credenciales de un propietario del volumen. Ponlas en el inventario o en las variables de grupo:

```yaml
# inventory/group_vars/macos_servers.yml
patch_macos_update_user: admin
# vault_macos_update_password definida con ansible-vault encrypt_string
```

La contraseña se pasa a `softwareupdate --stdinpass` por la entrada estándar y la tarea se ejecuta con `no_log`. Para más de unos pocos Macs, una política de actualizaciones por MDM es mejor herramienta.

Los Macs se parchean de uno en uno. Cuando una actualización necesita reinicio, `softwareupdate --restart` puede apagar el Mac antes de que el comando termine; el playbook tolera la conexión cortada y espera a que el Mac vuelva (hasta `patch_reboot_timeout`). Este camino aún no se ha probado en hardware real, así que haz una primera ejecución sobre un solo Mac con `--limit`. El modo solo seguridad se traduce a `softwareupdate --recommended`, lo más parecido que ofrece Apple. Por lo mismo, el recuento de actualizaciones de seguridad de un Mac es el de las marcadas como recomendadas: una aproximación, porque `softwareupdate` no dice cuáles corrigen vulnerabilidades.

---

## 9. Conectar hosts Windows 10/11

Windows 10 salió del soporte general en octubre de 2025; solo recibe actualizaciones de seguridad si está inscrito en ESU.

1. Crea un administrador local (PowerShell con privilegios elevados):

   ```powershell
   $Password = Read-Host -AsSecureString "Password"
   New-LocalUser -Name "ansible_admin" -Password $Password -FullName "Ansible Admin"
   Add-LocalGroupMember -Group "Administrators" -Member "ansible_admin"
   ```

2. Activa WinRM por HTTPS: `powershell -ExecutionPolicy Bypass -File scripts\setup_winrm.ps1 -DnsNames win01,win01.example.lan`, con los nombres por los que Ansible llega al host (`ansible_host`; por defecto, el nombre del equipo; una IP no sirve). Crea un certificado autofirmado para esos nombres, activa NTLM/Negotiate, deja la autenticación Basic **desactivada**, abre el 5986 para los perfiles Dominio y Privado y exporta el certificado, sin la clave privada, a `C:\ProgramData\patch-manager\winrm-<EQUIPO>.pem`.
3. Copia ese `.pem` al controlador como `inventory/winrm-ca/<host>.pem`. El inventario de ejemplo valida el certificado del listener con él (`ansible_winrm_server_cert_validation: validate` y `ansible_winrm_ca_trust_path`). Con `ignore`, cualquiera que esté en medio de la red puede hacerse pasar por el host y reenviar el intercambio NTLM.
4. Guarda la contraseña con Vault: `ansible-vault encrypt_string 'secreto' --name vault_windows_password`.
5. Prueba: `ansible win-desktop-01 -m ansible.windows.win_ping`.

En un dominio es preferible Kerberos (`pywinrm[kerberos]`) a NTLM. Ansible también permite gestionar Windows por OpenSSH, lo que evita WinRM por completo.

---

## 10. Notificaciones por correo

Si están activadas, los playbooks envían un resumen en HTML tras cada comprobación y cada parcheo. La configuración SMTP sale de variables de entorno del controlador:

| Variable | Ejemplo |
|----------|---------|
| `EMAIL_ENABLED` | `true` |
| `SMTP_HOST` / `SMTP_PORT` | `smtp.example.com` / `587` |
| `SMTP_SECURE` | `starttls` (o `always`, `never`, `try`; con usuario, `try` se comporta como `starttls`) |
| `SMTP_USER` / `SMTP_PASSWORD` | |

Docker: defínelas en `config/.env` (Semaphore las pasa a las tareas). Nativo: `/etc/semaphore/semaphore.env` y luego `systemctl restart semaphore`. CLI: expórtalas en tu shell.

Los destinatarios y el remitente están en `inventory/group_vars/all.yml` (`email_to`, `email_from`).

El servicio de IA puede enviar además su propio informe, con el análisis de riesgo y una tabla de todos los hosts (sección 15). Usa su propia configuración SMTP en `ai.env`. Si te basta con ese, pon `EMAIL_ENABLED=false` aquí; ten en cuenta que esa variable también apaga el correo de resultados de Apply Patches.

---

## 11. Ejecutar playbooks desde la CLI

Desde la raíz del repositorio (`ansible.cfg` apunta a `inventory/hosts.yml`). En la instalación nativa, `install.sh` enlaza los comandos de `/opt/ansible-venv/bin` en `/usr/local/bin`; en instalaciones anteriores a la 1.0.3 usa la ruta completa (`/opt/ansible-venv/bin/ansible`) o vuelve a ejecutar el instalador:

```bash
ansible-playbook playbooks/check_updates.yml                        # detectar, escribir informes
ansible-playbook playbooks/apply_patches.yml                        # instalar todo
ansible-playbook playbooks/apply_patches.yml --tags security_only   # solo seguridad
ansible-playbook playbooks/apply_patches.yml -e patch_security_only=true   # lo mismo
ansible-playbook playbooks/apply_patches.yml --limit ubuntu_servers
ansible-playbook playbooks/apply_patches.yml -e patch_dry_run=true
ansible-playbook playbooks/apply_patches.yml --check                 # lo mismo que patch_dry_run=true
ansible-playbook playbooks/apply_patches.yml -e patch_reboot_allowed=false
ansible-playbook playbooks/apply_patches.yml -e patch_serial=25%    # por lotes en cada grupo de SO
ansible-playbook playbooks/reboot_if_needed.yml
ansible-playbook playbooks/package_query.yml -e package_query=nginx -e package_query_id=manual01
```

Los informes se escriben en la máquina que ejecuta Ansible, bajo `PATCH_REPORT_DIR` (por defecto `/var/lib/patch-manager/reports`). Cámbiala si ejecutas la CLI en otro sitio: `PATCH_REPORT_DIR=/tmp/reports ansible-playbook ...`.

Los pasos de informe y correo van dentro de un play `hosts: all` delegado en localhost, así que también se ejecutan cuando usas `--limit`.

---

## 12. Ejecutar playbooks desde Semaphore

Templates → Run. En el diálogo de ejecución puedes sobrescribir el límite o añadir variables extra (`patch_dry_run=true`). Semaphore muestra el log en directo; los informes y el correo llegan al final de la ejecución.

**Hosts que fallan.** Si una tarea falla en un host durante `apply_patches.yml`, el fallo queda registrado: el host aparece como `FAILED` (con la tarea que falló y su mensaje) en `reports/patch-runs/<host>.json` y en el correo, y la ejecución sigue terminando como fallida para ese host, así que Semaphore muestra la tarea en rojo. La excepción son los hosts inalcanzables: solo aparecen en el resumen final de Ansible.

---

## 13. Programación

Programaciones sugeridas en Semaphore:

| Plantilla | Cron | Motivo |
|-----------|------|--------|
| Check Updates | `15 6 * * *` | datos frescos en el panel cada mañana |
| Apply Patches (solo seguridad, `patch_security_only=true`) | `0 3 * * 6` | semanal, dentro de la ventana de mantenimiento |
| Apply Patches (completo) | `0 3 1-7 * 6` | primer sábado de cada mes |
| Docker Check | `15 9 * * 6` | saber cada semana qué contenedores tienen imagen nueva (sección 21) |

Semaphore evalúa el cron con la zona horaria del contenedor o host donde se ejecuta, que en las instalaciones LXD y Docker es UTC.

Para recibir el análisis de la IA por correo después de cada comprobación, programa el servicio de IA unos minutos más tarde (sección 15), por ejemplo `AUTO_ANALYSIS_CRON=30 0,12 * * *` con Check Updates en `15 0,12 * * *`.

Los planes aprobados desde el panel se ejecutan en el momento; la comprobación de ventana de mantenimiento (sección 23) se sigue aplicando si está activada.

---

## 14. Configuración del LLM y enrutado de modelos

Tres nodos llaman a un LLM: `classify_intent` (respuesta JSON corta), `generate_briefing` (resumir unos pocos KB de JSON en markdown) y `handle_question` (preguntas y respuestas libres). Los botones de acción rápida se saltan `classify_intent` por completo.

### Proveedores

| Proveedor | Ejemplo | Necesita |
|-----------|---------|----------|
| `openai_compat` (alias `local`, `llamaswap`) | `openai_compat:gpt-oss-20b` | `OPENAI_COMPAT_BASE_URL` (llama-swap, servidor de llama.cpp, vLLM, LM Studio) |
| `openrouter` | `openrouter:anthropic/claude-haiku-5.5` | `OPENROUTER_API_KEY` |
| `ollama` | `ollama:qwen3.5:9b` | `OLLAMA_BASE_URL` |
| `openai` | `openai:gpt-5-mini` | `OPENAI_API_KEY` |
| `anthropic` | `anthropic:claude-haiku-5-5` | `ANTHROPIC_API_KEY` |

`LLM_DEFAULT` es obligatoria (el fichero de ejemplo viene con OpenRouter + Claude Haiku 5.5). `LLM_NODE_CLASSIFY_INTENT`, `LLM_NODE_GENERATE_BRIEFING` y `LLM_NODE_HANDLE_QUESTION` la sustituyen para cada nodo. Si un modelo de nodo no se puede crear (falta la clave, errata en el proveedor), ese nodo vuelve a `LLM_DEFAULT` y lo deja en el log.

### llama-swap en otra máquina

```ini
LLM_DEFAULT=openai_compat:gpt-oss-20b
OPENAI_COMPAT_BASE_URL=http://llm-host:8080/v1
OPENAI_COMPAT_EXTRA_BODY={"chat_template_kwargs": {"reasoning_effort": "low"}}
LLM_TIMEOUT=120
```

- El nombre del modelo es la clave en el `config.yaml` de llama-swap; puedes listarlos con `curl http://llm-host:8080/v1/models`.
- Usa **un solo** modelo para todos los nodos. Con varios, llama-swap descarga y carga modelos entre nodos de la misma petición, y eso cuesta mucho más tiempo del que ahorra.
- `OPENAI_COMPAT_EXTRA_BODY` se añade a todas las peticiones. Con gpt-oss, `reasoning_effort: low` mantiene las respuestas rápidas. Con los modelos Qwen de razonamiento híbrido usa `{"chat_template_kwargs": {"enable_thinking": false}}`.
- Por defecto, llama-swap escucha en todas las interfaces y no tiene autenticación salvo que configures `apiKeys`. Restríngelo a la IP del contenedor de gestión con un cortafuegos, o configura una clave de API y ponla en `OPENAI_COMPAT_API_KEY`.
- La primera petición tras cambiar de modelo es lenta (carga del modelo). `LLM_TIMEOUT` lo cubre.

### OpenRouter

```ini
LLM_DEFAULT=openrouter:anthropic/claude-haiku-5.5
OPENROUTER_API_KEY=sk-or-...
OPENROUTER_EXTRA_BODY={"provider": {"data_collection": "deny"}, "reasoning": {"effort": "low"}}
```

`provider.data_collection: deny` evita los proveedores que guardan los prompts o entrenan con ellos. `reasoning.effort: low` mantiene rápidos los modelos de razonamiento. Los precios cambian a menudo; consulta la página del modelo en openrouter.ai.

### Híbrido

```ini
LLM_DEFAULT=openai_compat:gpt-oss-20b
LLM_NODE_GENERATE_BRIEFING=openrouter:anthropic/claude-haiku-5.5
```

La intención y las preguntas se quedan en tu hardware; solo los resúmenes (con nombres de host, versiones de SO, recuentos e IDs de CVE, nunca IPs ni credenciales) van a la nube.

### Temperatura

`LLM_TEMPERATURE` no tiene valor por defecto, así que se aplica el del proveedor. Varios modelos de razonamiento rechazan una temperatura personalizada; defínela solo para modelos que sepas que la aceptan.

### Cuando el modelo no está disponible

- `classify_intent` recurre a la detección por palabras clave.
- `generate_briefing` recurre a un resumen determinista (recuentos, hosts con KEV, riesgos principales, plan pendiente).
- `handle_question` devuelve un mensaje breve de "modelo no disponible".

Comprueba el enrutado con `GET /api/info` (requiere autenticación).

---

## 15. Uso del panel de IA

`https://<host>/ai/`, autenticación HTTP Basic con `APP_AUTH_USER` / `APP_AUTH_PASSWORD`.

- **Pending updates**: resumen de los últimos informes (no contacta con los hosts).
- **Analyze risk**: enriquecimiento con KEV/NVD + puntuación + resumen, con una tarjeta por host.
- **Plan patches**: prepara un plan para el destino y las opciones seleccionados, lista los hosts agrupados por riesgo y muestra **Approve / Reject**. Un plan aprobado es una sola ejecución de Semaphore sobre todo el alcance, con las mismas opciones para todos los hosts; los grupos solo indican qué es urgente. Para parchear primero los críticos, planifícalos por separado (elige ese host o grupo como destino). Al aprobar se pide confirmación, se lanza la tarea en Semaphore y se consulta su estado hasta que termina.
- **Refresh host data**: lanza la plantilla Check Updates en Semaphore para el destino seleccionado.
- **Email report now**: ejecuta el análisis programado y lo envía por correo en ese momento. Solo aparece si el correo está configurado.
- **Versiones de paquetes**: "¿qué versión de nginx tenemos instalada?", "is openssh-server installed on ubuntu_servers?" o `openssl*` con comodín. La respuesta es una tabla host, paquete y versión, construida a partir de los datos (el modelo solo interpreta la pregunta, no escribe la respuesta), con los hosts donde no está instalado y los que no tienen datos. Sale del inventario de paquetes que guarda Check Updates (`reports/packages/<host>.json`; se desactiva con `patch_collect_packages: false`). Si pides los datos "ahora", "actualizados" o "right now", la IA lanza la plantilla **Package Query**, espera hasta `PACKAGE_QUERY_TIMEOUT` segundos (180 por defecto; como mucho `REQUEST_WAIT_MAX`, 270, que queda por debajo del corte de 300 s de nginx) y responde con lo que devolvieron los hosts; si no termina a tiempo o la plantilla no existe, responde con el inventario y lo dice. Es de solo lectura y no pasa por la aprobación de planes. Si ningún paquete se llama exactamente así, muestra los que empiezan por ese nombre ("python" → `python3`...). Solo Ubuntu y Rocky; macOS y Windows aparecen como no consultados. También funciona sin LLM, con palabras clave en español e inglés.
- **Capacidades**: los playbooks declarados con un manifiesto (sección 21). Se piden en el chat por su nombre o por lo que hacen ("¿hay imágenes de Docker nuevas?", "lanza el docker check"). Las de solo lectura se ejecutan al pedirlas; las que cambian algo crean un plan con **Approve / Reject**, y la tarjeta muestra la plantilla, el alcance y los valores. Si no pides que se ejecute, la respuesta sale de sus últimos informes.
- Chat: texto libre. Peticiones como "patch the web servers, security only, no reboot" generan un plan, nunca una ejecución directa. El selector de destino y las casillas de opciones prevalecen sobre lo que extraiga el modelo.

**Resumen de riesgo.** Debajo de la conversación, una fila de tarjetas (una por host, de mayor a menor riesgo) que se desplaza en horizontal con las flechas, deslizando el dedo o con el trackpad, y que se puede plegar en su cabecera. Su altura no depende del número de hosts, así que el cuadro de texto siempre queda a la vista. Al tocar una tarjeta se muestran debajo el SO, los recuentos, la antigüedad del informe y los factores de riesgo. Las tablas del resumen de la IA se muestran como tablas.

No se crea ningún plan si el destino pedido no existe en el inventario (una errata en un nombre de host no acaba en un plan para todos los hosts) ni si el servicio no ve ningún host en el alcance. La respuesta lo dice en la primera línea.

Los planes caducan a los `PLAN_TTL_MINUTES` (30 por defecto) y se guardan en memoria: al reiniciar el servicio se pierden los planes pendientes.

### Informe programado por correo

El servicio de IA puede analizar el riesgo con su propia programación y enviar el resultado por correo: una tabla con todos los hosts (riesgo, actualizaciones de seguridad y totales, antigüedad del informe, KEV, reinicio pendiente) y el resumen de la IA. En `ai.env`:

```ini
AUTO_ANALYSIS_CRON=30 0,12 * * *     # minuto hora día mes día-de-la-semana; vacío = sin programación
AUTO_ANALYSIS_TZ=UTC                 # zona horaria del cron; otras zonas necesitan el paquete tzdata
AUTO_ANALYSIS_TARGET=                # límite de Ansible; vacío = todos los hosts
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_SECURE=starttls                 # starttls | always (TLS al conectar, 465) | never | try
SMTP_USER=
SMTP_PASSWORD=
EMAIL_FROM=Patch Manager <notif@example.com>
EMAIL_TO=ops@example.com             # varios, separados por comas
PUBLIC_BASE_URL=https://patch-manager.example.com/ai/   # enlace al panel en el correo
```

- Programa el análisis unos minutos después de la plantilla Check Updates en Semaphore, para que analice datos recién recogidos.
- El asunto lleva el número de hosts por nivel y avisa cuando hay CVE en KEV, cuando algún host no respondió a la última comprobación (su informe es más de una hora más antiguo que el más reciente) y cuando el informe más reciente tiene más de `AUTO_ANALYSIS_FRESH_HOURS` horas (2 por defecto), que suele significar que Check Updates no se ejecutó.
- Con `AUTO_ANALYSIS_CRON` definido, el servicio no arranca si falta la configuración de correo o si el cron, la zona horaria o las direcciones no son válidos; el log dice qué falla.
- `GET /api/info` muestra la programación, la próxima ejecución y el resultado de la última.
- Si uvicorn se arranca con varios procesos, solo uno de ellos programa el análisis (bloqueo de fichero), así que el correo sale una vez.

---

## 16. Integración con Slack

1. Crea una app de Slack con un comando de barra `/patch` que apunte a `https://<host>/ai/api/integrations/slack`. El token de bot (`chat:write`) solo hace falta como alternativa.
2. Configura:

   ```ini
   SLACK_ENABLED=true
   SLACK_SIGNING_SECRET=...
   SLACK_APPROVER_IDS=U0123ABCD,U0456EFGH
   # SLACK_BOT_TOKEN=xoxb-...   (opcional)
   ```

Uso:

```
/patch analyze risk on production
/patch plan security patches for ubuntu_servers
/patch approve 3f9c1a2b7d4e
/patch reject 3f9c1a2b7d4e
```

Todas las peticiones se verifican por firma (ventana de 5 minutos). El endpoint responde dentro del límite de 3 segundos de Slack y publica el resultado después mediante el `response_url` del comando. Solo los usuarios de `SLACK_APPROVER_IDS` pueden aprobar o rechazar. Con `SLACK_USER_IDS`, solo esos usuarios (y los aprobadores) pueden usar `/patch`; vacío, cualquiera del espacio de trabajo que tenga el comando puede consultar la flota y lanzar comprobaciones de solo lectura.

---

## 17. Integración con Microsoft Teams

Los webhooks de conectores de Office 365 (`outlook.office.com/webhook/...`) dejaron de funcionar en mayo de 2026.

**Notificaciones**: en el canal, Workflows → "Post to a channel when a webhook request is received". Copia la URL en `TEAMS_WEBHOOK_URL`. El servicio publica Adaptive Cards en el formato que espera esa plantilla.

**Menciones a la app (opcional)**: crea un Outgoing Webhook que apunte a `https://<host>/ai/api/integrations/teams` y pon su token de seguridad en `TEAMS_OUTGOING_SECRET`. Las peticiones se verifican por HMAC. Con `TEAMS_USER_IDS` (los Object ID de Entra ID, `aadObjectId`), solo esas personas pueden hablar con el bot. Teams solo espera unos 5 segundos, así que el endpoint confirma al momento y el resumen llega después por el webhook de Workflows.

```ini
TEAMS_ENABLED=true
TEAMS_WEBHOOK_URL=https://prod-00.westeurope.logic.azure.com/workflows/...
TEAMS_OUTGOING_SECRET=token-en-base64
```

Los planes no se pueden aprobar desde Teams; usa el panel o Slack.

---

## 18. Cómo funciona el agente de IA

```
START → load_inventory → classify_intent ─┬─ analyze_risk / generate_report → enrich_cves → score_risks → generate_briefing → END
                                          ├─ apply_patches → enrich_cves → score_risks → build_patch_plan → generate_briefing → END
                                          ├─ check_updates → score_risks → generate_briefing → END
                                          ├─ status → fetch_task_status → generate_briefing → END
                                          ├─ package_query → query_packages → END
                                          ├─ capability → run_capability → END
                                          └─ ask_question → handle_question → END
```

| Nodo | Qué hace | LLM |
|------|----------|-----|
| `load_inventory` | analiza `inventory/hosts.yml` (grupos anidados, valores `!vault`) y añade los informes de cada host | no |
| `classify_intent` | acción + destino + opciones; el destino se valida contra el inventario | sí, con alternativa por palabras clave |
| `enrich_cves` | KEV + NVD para los IDs de CVE que reportan los hosts; CVE críticos recientes por familia de SO como contexto | no |
| `score_risks` | puntuación de 0 a 100 por host (sección 19) | no |
| `build_patch_plan` | alcance + opciones + hosts agrupados por riesgo, registrado como plan pendiente | no |
| `fetch_task_status` | últimas tareas de Semaphore | no |
| `query_packages` | versiones de un paquete por host, del inventario o de una consulta en vivo | no |
| `run_capability` | capacidades declaradas por manifiesto: lanza la plantilla, crea un plan o resume sus informes | sí, para el resumen, con alternativa que muestra los datos |
| `generate_briefing` | resumen en markdown | sí, con alternativa por plantilla |
| `handle_question` | preguntas y respuestas con el contexto del inventario | sí |

La ejecución no es un nodo. `POST /api/plans/{id}/approve` (o `/patch approve` en Slack) llama a Semaphore con los parámetros guardados en el plan.

`classify_intent` recibe la lista de capacidades cargadas (nombre, descripción, si cambian algo, grupo y parámetros) y puede elegir la acción `capability`. Las que tienen `include_in_analysis: true` añaden sus informes al prompt de `generate_briefing` en **Analyze risk** y en el análisis programado.

Sin modelo disponible, la intención se decide por palabras clave, en inglés y en español ("actualiza Bluma", "¿qué actualizaciones hay pendientes?", "solo los parches de seguridad", "sin reiniciar"). Las preguntas de consulta ("list pending patches", "¿hay parches disponibles?") se reconocen antes que la palabra "patch" o "parche" suelta, así que no acaban en un plan, y un verbo negado ("no actualices, solo dime el riesgo", "don't install") no cuenta como petición.

Los destinos que propone el modelo se validan como expresiones `--limit` de Ansible contra el inventario (hosts y grupos conocidos, prefijos `!`/`&`, comodines `*`). Cualquier otra cosa se descarta con un aviso: las acciones de solo lectura siguen con todos los hosts y una petición de parcheo se queda sin plan. La lista de hosts de un plan se calcula con el mismo orden que usa Ansible (patrones normales, después `&`, después `!`).

---

## 19. Análisis de riesgo y datos de CVE

### De dónde salen los datos

| Fuente | Qué aporta |
|--------|------------|
| `reports/hosts/<host>.json` (Check Updates) | actualizaciones pendientes, actualizaciones de seguridad, IDs de CVE (avisos de Rocky; en Ubuntu, el OVAL de Canonical), reinicio pendiente, antigüedad del informe |
| OVAL de Canonical (controlador) | en Ubuntu: CVE que corrigen las actualizaciones pendientes y el kernel en marcha, CVE solo con Ubuntu Pro y CVE de paquetes sin corrección |
| `reports/packages/<host>.json` (Check Updates) | paquetes instalados y su versión (Ubuntu y Rocky), para las preguntas de versiones; no entra en la puntuación |
| `inventory/hosts.yml` | `patch_criticality: high/medium/low` por host |
| CISA KEV | si un CVE reportado se está explotando activamente |
| NIST NVD 2.0 | puntuación CVSS de cada ID de CVE reportado; CVE críticos recientes por familia de SO como contexto |

Los resultados de búsqueda por palabra clave en NVD **no** se asignan a los hosts: que un CVE mencione "Windows" no dice nada sobre si a una máquina concreta le falta el parche. Solo cuentan para la puntuación de un host los IDs de CVE que ese host ha reportado a través de los metadatos de sus propios paquetes.

NVD permite 5 peticiones cada 30 segundos sin clave y 50 con ella ([clave gratuita](https://nvd.nist.gov/developers/request-an-api-key)). Las consultas se cachean (24 h), se limitan en frecuencia, se acotan con `NVD_LOOKUP_LIMIT` y `NVD_LOOKUP_BUDGET_SECONDS`, y se hacen primero las que están en KEV y después las de mayor prioridad de Canonical.

### CVE de Ubuntu (OVAL de Canonical)

Al final de Check Updates, el controlador ejecuta `playbooks/files/ubuntu_oval_cves.py` una vez para todos los hosts Ubuntu de la ejecución. Cruza la lista de paquetes instalados (`reports/packages/<host>.json`) y el kernel en marcha con los ficheros OVAL que Canonical publica en `security-metadata.canonical.com`:

- **OVAL USN** (de 0,6 a 2 MB por versión): avisos de seguridad con la versión que los corrige. Un aviso cuenta si hay un paquete instalado más antiguo que esa versión, o si el kernel en marcha es más antiguo que el corregido. Sus CVE van a `cves`. Los que solo corrige Ubuntu Pro (versiones `esm`) van a `cves_pro_only`.
- **OVAL CVE** (de 5 a 14 MB por versión, con `patch_ubuntu_unfixed_cves`): CVE de paquetes instalados que no tienen versión corregida. El kernel se deja fuera, porque sus CVE sin corrección son cientos por variante y saldrían en todos los informes. Se guarda el recuento por prioridad en `unfixed_cve_counts`, los críticos y altos con su paquete en `unfixed_cves_top`, y todos los identificadores en `unfixed_cves` para cruzarlos con KEV.

Cada fichero se descarga solo si ha cambiado y se guarda compilado en `patch_oval_cache_dir` (`reports/oval-cache` por defecto). Si la descarga falla, se usa la copia guardada y el informe lleva `cve_data_warning`; sin copia, lleva `cve_error`. Cada petición tiene `patch_oval_timeout` segundos (30, resolución DNS incluida) y todas juntas `patch_oval_budget` (180); pasado el límite se usa también la copia guardada. Lo que tardó cada fichero queda en `oval_request_seconds` del informe de cada host. En ningún caso falla Check Updates. Solo se usa la lista de paquetes escrita en la misma ejecución: si la que hay es de antes (con `patch_collect_packages: false`), el informe lleva `cve_error`. Para desactivarlo, `patch_ubuntu_cves: false`; para no bajar el OVAL CVE, `patch_ubuntu_unfixed_cves: false`.

Cosas que conviene saber:

- **Kernel**: cuenta el que corre, no el instalado. Un kernel corregido que espera reinicio sigue sumando sus CVE hasta que se reinicia. Solo se mira en hosts que tienen instalado el `linux-image` de ese kernel. Un contenedor LXD ve en `uname` el kernel del host, y esos CVE se le asignan al host LXD, no a cada contenedor. Si el kernel en marcha es de una serie que el OVAL de esa versión no conoce, el host sale con el factor "Running kernel not covered by Canonical's CVE data" en lugar de darlo por limpio.
- **Retraso**: el OVAL no se genera en tiempo real; cada fichero lleva la hora a la que lo generó Canonical (`cve_data_at`). Una actualización publicada después sale en `security_without_notice` hasta que llega un fichero nuevo. Ahí aparecen también las del pocket de seguridad que no corrigen ningún CVE, como `tzdata` o algunos paquetes `-dev`.
- **Gravedad**: si NVD no tiene nota de un CVE de Ubuntu, la puntuación usa la nota más baja del tramo de CVSS de la prioridad de Canonical: crítica 9.0, alta 7.0, media 4.0, baja 0.1.
- **Ubuntu Pro**: los CVE de `cves_pro_only` no se arreglan con `apt` sin suscripción. Salen como factor, marcado "(not scored)" si ninguno está en KEV, y en las notas; solo suben la nota si alguno está en KEV.
- **Sin corrección**: no entran en la nota de riesgo, porque parchear no los quita. El informe les dedica una sección, con los que están en KEV primero. Los de prioridad media y baja solo salen como recuento.

### Puntuación

| Factor | Peso | Entrada |
|--------|------|---------|
| Actualizaciones de seguridad pendientes | 30 % | 20 puntos cada una, máximo 100 |
| Explotado activamente (KEV) | 25 % | 100 si algún CVE reportado está en KEV |
| CVSS más alto | 15 % | CVSS máximo × 10 |
| Criticidad | 15 % | high 100, medium 50, low 15 |
| Actualizaciones acumuladas | 10 % | 4 puntos por actualización pendiente, máximo 100 |
| Reinicio pendiente | 5 % | 100 si hay un reinicio pendiente |

Un CVE en KEV deja al host como mínimo en 80 (CRITICAL), también si es de los que solo corrige Ubuntu Pro. Un KEV sin corrección no cambia la nota, pero sale el primero en los factores y en la sección de CVE sin corrección. Los hosts sin informe, o con un informe más antiguo que `REPORT_MAX_AGE_HOURS`, quedan marcados en sus factores de riesgo.

| Puntuación | Nivel |
|------------|-------|
| 80-100 | CRITICAL |
| 60-79 | HIGH |
| 40-59 | MEDIUM |
| 0-39 | LOW |

Un plan lista sus hosts agrupados en estos cuatro niveles.

---

## 20. Referencia de la API de IA

Todos los endpoints salvo `/api/health` y los webhooks requieren HTTP Basic o `Authorization: Bearer <APP_API_TOKEN>`. Las peticiones POST autenticadas con Basic tienen que enviar `X-Requested-With: patch-ai`.

| Método | Ruta | Para qué |
|--------|------|----------|
| POST | `/api/chat` | `{"message", "target_hosts", "options", "history"}` |
| POST | `/api/action/check-updates` | resumen de los últimos informes |
| POST | `/api/action/analyze-risk` | análisis de riesgo |
| POST | `/api/action/plan-patches` | preparar un plan (no se ejecuta nada hasta que se aprueba) |
| POST | `/api/action/run-check` | lanzar la plantilla Check Updates |
| POST | `/api/action/email-report` | analizar y enviar el informe por correo ahora (409 si el correo no está configurado, 502 si falla el envío) |
| GET | `/api/plans`, `/api/plans/{id}` | listar / ver planes |
| POST | `/api/plans/{id}/approve` | ejecutar el plan mediante Semaphore |
| POST | `/api/plans/{id}/reject` | rechazar |
| GET | `/api/tasks/{task_id}` | estado de una tarea de Semaphore |
| GET | `/api/inventory` | grupos y hosts |
| GET | `/api/info` | enrutado de modelos, integraciones, estado del informe programado, capacidades cargadas |
| GET | `/api/capabilities` | capacidades cargadas y manifiestos rechazados con el motivo |
| POST | `/api/capabilities/reload` | volver a leer `CAPABILITIES_PATH` |
| GET | `/api/health` | comprobación de vida, sin detalles |
| POST | `/api/integrations/slack`, `/api/integrations/teams` | webhooks (verificados por firma/HMAC) |

Los endpoints de acción aceptan `{"target_hosts": "ubuntu_servers", "security_only": true, "dry_run": false, "no_reboot": false}`.

```bash
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target_hosts":"production","security_only":true}' \
  https://patch-manager.example.com/ai/api/action/plan-patches
```

Swagger UI en `/docs` cuando `APP_ENABLE_DOCS=true` (requiere autenticación).

---

## 21. Recetas propias

### Actualizar contenedores Docker Compose

`playbooks/docker_update.yml` actualiza los proyectos de Docker Compose de los hosts del grupo `docker_hosts`. Cada host lista los directorios que contienen un fichero compose:

```yaml
# inventory/hosts.yml (los hosts siguen también en su grupo de SO)
docker_hosts:
  hosts:
    photos-01:
      docker_compose_projects: [/root/immich]
      docker_wait_retries: 40          # arranque lento: 40 x 15 s = 10 min
    joplin-01:
      docker_compose_projects: [/root/joplin, /root/freshrss]
```

Por cada proyecto:

1. Valida el fichero compose (también falla si el directorio no existe).
2. `docker compose pull` y compara los identificadores de imagen de antes y después para saber qué ha cambiado.
3. `docker compose up -d`: recrea solo los contenedores cuya imagen cambió y arranca los que estuvieran parados.
4. Espera a que todos los contenedores estén `running` y, si tienen healthcheck, `healthy`.
5. Vuelve a mirar pasados `docker_settle_seconds` (20 s): siguen igual y ninguno se ha reiniciado entre medias. Así un contenedor sin healthcheck que se cae y se reinicia en bucle no pasa por bueno por estar `running` justo en la primera mirada.

`up -d` también arranca los servicios del proyecto que estuvieran parados y aplica los cambios que hayas hecho en el compose o en su `.env`. Si un proyecto usa un fichero con otro nombre (`docker-compose.prod.yml`), indícalo con `COMPOSE_FILE` en su `.env`.

Un proyecto que no llega a ese estado queda como `FAILED` y se deja como está, sin volver a la imagen anterior. El playbook sigue con el siguiente proyecto y el host termina en rojo. Las imágenes que ha sustituido la ejecución solo se borran en los hosts donde todo ha ido bien, para que la anterior siga disponible si quieres volver atrás a mano. Las demás imágenes huérfanas del host no se tocan. Antes de empezar se asegura de que el servicio `docker` está arrancado y habilitado.

```bash
ansible-playbook playbooks/docker_update.yml                          # todos los hosts de docker_hosts
ansible-playbook playbooks/docker_update.yml --limit photos-01
ansible-playbook playbooks/docker_update.yml -e docker_pull_only=true # descargar sin reiniciar
ansible-playbook playbooks/docker_update.yml --check                  # solo el estado actual
```

| Variable | Por defecto | Para qué |
|----------|-------------|----------|
| `docker_compose_projects` | `[]` | directorios de los proyectos del host |
| `docker_wait_retries` / `docker_wait_delay` | `20` / `15` | cuánto esperar a que todo esté sano (intentos y segundos) |
| `docker_settle_seconds` | `20` | segunda comprobación tras ese tiempo (`0` la desactiva) |
| `docker_ignore_services` | `[]` | servicios que pueden estar parados (tareas de un solo uso) |
| `docker_prune_dangling` | `true` | borrar las imágenes que ha sustituido la ejecución si todo ha ido bien |
| `docker_service_name` / `docker_manage_service` | `docker` / `true` | nombre del servicio (Docker de snap: `snap.docker.dockerd`) o no tocarlo |

El resultado queda en `reports/docker-runs/<host>.json`: imágenes actualizadas, estado de cada contenedor y, si falló, el motivo. En Semaphore, crea una plantilla con `playbooks/docker_update.yml` y el mismo inventario. Se puede programar como las demás. Para que la IA lo proponga como plan con aprobación ("actualiza el docker de joplin"), instala el manifiesto `config/capabilities.d.example/docker_update.yml` y llama a la plantilla "Docker Update", con la opción de sobrescribir el límite; sin él, la IA solo conoce `docker_check` y dice que no puede actualizar imágenes.

Requiere Docker Compose v2 (`docker compose`, no `docker-compose`); probado con Compose 5.7. El pull respeta las etiquetas del compose: si una aplicación usa una etiqueta móvil como `latest` o `release`, la actualización puede saltar de versión mayor. En aplicaciones con base de datos (Immich, por ejemplo), fija la versión en el compose o en su `.env` y súbela tú después de leer las notas de la versión, o usa primero `docker_pull_only=true`.

### Comprobar si hay imágenes nuevas

`playbooks/docker_check.yml` dice qué proyectos de `docker_hosts` tienen una imagen nueva en su registro sin descargar ni reiniciar nada: compara el digest de cada imagen local con el del registro con `docker buildx imagetools`. Revisa los mismos `docker_compose_projects` que `docker_update.yml` y deja `reports/docker-checks/<host>.json` con el estado de cada imagen:

| Estado | Significado |
|--------|-------------|
| `ok` | la imagen local es la última de su etiqueta |
| `update` | el registro tiene una imagen más nueva para esa etiqueta |
| `pinned` | fijada con `@sha256` en el compose; no se consulta |
| `local` | sin digest de registro |
| `error` | no se pudo consultar; el host termina en rojo |

```bash
ansible-playbook playbooks/docker_check.yml
ansible-playbook playbooks/docker_check.yml --limit photos-01
```

Necesita el plugin buildx en los hosts (paquete `docker-buildx-plugin`). Una imagen construida en local que no está en ningún registro sale como `error`. Con el manifiesto de ejemplo del apartado siguiente, la IA puede lanzarlo y sus resultados entran en el análisis programado.

### Capacidades: playbooks nuevos para la IA sin tocar el código

Desde la 1.1.0 la IA puede usar playbooks que no conoce de antemano. Cada uno se declara con un manifiesto YAML en `CAPABILITIES_PATH` (`/etc/patch-manager/capabilities.d` por defecto). El manifiesto lo escribe una persona y es el contrato: la IA solo elige qué capacidad usar, el destino y los valores de sus parámetros, y todo eso se valida contra el manifiesto.

Para añadir una:

1. Escribe el playbook. Si quieres que la IA lea sus resultados, haz que deje un JSON por host bajo `REPORTS_PATH`, como hace `docker_check.yml` con `docker-checks/<host>.json`. Si la respuesta puede necesitar un total (paquetes, líneas, actualizaciones), ponlo ya contado en el JSON: el modelo no cuenta por su cuenta.
2. Crea la plantilla en Semaphore. Si el manifiesto tiene `limit_group`, activa en la plantilla la opción de sobrescribir el límite.
3. Copia el manifiesto con el dueño y los permisos correctos:

   ```bash
   sudo install -o root -g patchai -m 0640 docker_check.yml /etc/patch-manager/capabilities.d/
   ```

4. Recarga con `POST /api/capabilities/reload` o reiniciando `patch-ai`. `GET /api/capabilities` lista las cargadas y las rechazadas, con el motivo.

El manifiesto (el ejemplo comentado está en `config/capabilities.d.example/docker_check.yml`):

```yaml
name: docker_check              # nombre único: minúsculas, cifras y _
description: >-                 # va al prompt de la IA: corto y preciso
  Checks which Docker Compose projects on the docker hosts have a newer image.
template: Docker Check          # nombre exacto de la plantilla de Semaphore
risk: read_only                 # read_only | changes
limit_group: docker_hosts       # grupo al que puede apuntar; obligatorio con changes
params: {}                      # variables extra que puede dar la IA (ver más abajo)
run:
  wait: true                    # solo lectura: esperar y responder con los informes nuevos
  timeout: 300                  # segundos, de 10 a 3600 (la espera de una petición se corta en REQUEST_WAIT_MAX, 270)
  on_request: false             # solo lectura: true = se ejecuta con cualquier petición
reports:
  path: docker-checks/{host}.json   # relativo a REPORTS_PATH, con {host}
  max_age_hours: 192            # más antiguo se marca como "stale"
  max_bytes: 65536              # los ficheros más grandes se ignoran
include_in_analysis: true       # entra en el análisis programado y en Analyze risk
keywords: [docker, contenedores]    # para elegirla cuando no hay LLM
```

Qué hace la IA con ella:

| Petición | `read_only` | `changes` |
|----------|-------------|-----------|
| "¿cómo están los dockers?" | responde con los últimos informes; con `run.on_request: true`, la ejecuta y responde con los nuevos | responde con los últimos informes |
| "lanza el docker check" | ejecuta la plantilla en el momento; con `wait: true` responde con los informes recién escritos, y con `wait: false` da el número de tarea | crea un plan; no se ejecuta nada hasta que alguien lo aprueba |

Un plan de una capacidad se aprueba como uno de parches: panel, API o `/patch approve` en Slack. Al aprobarlo se vuelve a leer el manifiesto, y si se ha borrado o han cambiado la plantilla, el grupo o los parámetros, el plan falla y hay que pedirlo otra vez.

**Parámetros.**

```yaml
params:
  depth:   {type: int, min: 1, max: 5, default: 2, description: niveles a revisar}
  mode:    {type: enum, values: [fast, full]}
  verbose: {type: bool, default: false}
  version: {type: string, pattern: '[0-9]+(\.[0-9]+){0,2}'}
```

- `default` se envía aunque la IA no lo mencione.
- `required: true`: si falta el valor, la petición se rechaza sin llamar a Semaphore. No se combina con `default`.
- `string` necesita un `pattern`, que tiene que encajar entero. No hay texto libre. Los patrones se compilan con RE2 (`google-re2`), que compara en tiempo lineal, así que ningún patrón puede bloquear el servicio. RE2 no tiene referencias atrás (`\1`) ni lookarounds (`(?=`): esos patrones se rechazan al cargar, igual que uno de más de 200 caracteres o con un grupo con cuantificador repetido sin límite (`(a+)+`). Sin `google-re2` instalado solo se aceptan patrones simples (sin grupos repetidos que lleven cuantificador o `|` dentro, y seis cuantificadores como mucho) y el log avisa con `re2_missing`.
- Ningún valor puede contener `{{`, `{%` ni `{#`, permita lo que permita el patrón: Ansible evalúa esas plantillas en el controlador al usar la variable, antes de que el playbook pueda validarla.
- Un parámetro que no está en el manifiesto se descarta con un aviso; uno con un valor no válido impide la ejecución.
- Los nombres que empiezan por `ansible_` y las variables mágicas de Ansible (`hostvars`, `groups`, `playbook_dir`...) se rechazan al cargar el manifiesto.
- Lo que el playbook haga con esos valores es cosa del playbook: si alguno acaba en un comando, valídalo también allí.

**Consultas bajo demanda.** Para capacidades como "dime el espacio en disco de Bluma", cuyo último informe puede ser de otra consulta, pon `run.on_request: true`: cualquier petición la ejecuta. Sin esa opción, una pregunta ("¿hay imágenes nuevas?") se responde con los últimos informes y solo "lánzalo" la ejecuta.

**Destino.** Con `limit_group`, la IA puede limitar a hosts o subgrupos de ese grupo, y un destino con algún host de fuera se rechaza. Si no pide destino, se envía el propio grupo como límite. Sin `limit_group` no se envía límite y la plantilla se ejecuta sobre sus propios hosts; las capacidades con `risk: changes` tienen que llevar `limit_group`, para que el plan diga qué hosts toca.

**Manifiestos rechazados.** Un manifiesto no se carga, y aparece en `GET /api/capabilities` con el motivo, si no cumple el esquema, si el fichero o el directorio se pueden escribir por el grupo u otros, si es un enlace simbólico o si su dueño no es root ni el usuario del servicio. Así el servicio no puede añadirse capacidades a sí mismo. En Docker, monta el directorio en el contenedor de IA (línea comentada en `docker/docker-compose.yml`) con ficheros de root. Con varios procesos de uvicorn, `reload` solo recarga el que atiende la petición; en ese caso reinicia el servicio.

### Actualizar ISPConfig

Dos playbooks para los hosts del grupo `ispconfig_servers` (que siguen también en `ubuntu_servers`):

- `playbooks/ispconfig_check.yml` compara `ISPC_APP_VERSION` con el fichero de versión que lee el propio actualizador de ISPConfig (`https://www.ispconfig.org/downloads/ispconfig3_version.txt`) y deja `reports/ispconfig-checks/<host>.json` con `installed`, `latest`, `state` (`older`, `same` o `newer`) y `update_available`. No cambia nada.
- `playbooks/ispconfig_update.yml` actualiza, un host cada vez:

1. Lee el estado de la pila web: Apache, nginx, MariaDB/MySQL activos, cuántos `php*-fpm` corren, el código HTTP del panel y el de cada `ServerName` de `sites-enabled` (con `curl --resolve` contra 127.0.0.1).
2. Descarga el tar.gz de la versión publicada y prepara el fichero de respuestas. Hasta aquí no cambia nada: si falla, no hay nada que restaurar.
3. Hace una snapshot LXD si el host tiene `lxd_host` (más abajo).
4. Ejecuta `php -q update.php --autoinstall=<fichero>`, con un tiempo máximo de `ispconfig_update_timeout` segundos (1800 por defecto).
5. Comprueba que la versión instalada es la nueva y que lo que funcionaba antes funciona ahora: una unidad de systemd que falla y antes no, un servicio que estaba activo y ya no lo está, ningún php-fpm cuando antes había, o el panel o una web que respondían sin 5xx y ahora dan 5xx o nada. Si algo falla, espera `post_recheck_delay` segundos (60) y vuelve a mirar antes de darlo por roto, para no restaurar por un servicio que aún estaba arrancando. Las webs se piden a 127.0.0.1 siguiendo las redirecciones, así que una que manda todo a https se comprueba también por https. Una web que ya fallaba antes no cuenta.
6. Si algo falla después de la snapshot, la restaura.

Si un host falla, la ejecución se para ahí y no sigue con los demás.

El resultado queda en `reports/ispconfig-runs/<host>.json` (`updated`, `current`, `check_only`, `refused`, `failed`, `error`), con el final de la salida del actualizador y si se restauró.

**Las respuestas.** Por defecto son las del actualizador interactivo (`ispconfig_update.sh`) cuando se pulsa Intro en todas: copia de seguridad sí, reconfigurar permisos en la base de datos maestra no, reconfigurar servicios sí, mismo puerto del panel, sin certificado nuevo del panel, reconfigurar crontab sí. Para cambiar alguna, pon en el inventario `ispconfig_update_answers` solo con esas claves (por ejemplo `{reconfigure_services: false}`): se mezclan con las de por defecto. El fichero se genera en el host a partir del ejemplo que trae el propio tar.gz (`docs/autoinstall_samples/autoinstall.ini.sample`): salen todas sus claves, cada sí/no con la forma que usa el ejemplo (`yes`/`no` o `y`/`n`), y una respuesta para una clave que el ejemplo no tiene detiene la ejecución. Es a propósito: con una clave que falta o un valor que no espera, `update.php` se queda esperando una respuesta que no llega (incidencia 6601 de ISPConfig). La contraseña de root de MariaDB va como `default`, así que `update.php` la lee de `server/lib/mysql_clientdb.conf` y no sale del host. Un valor con `;`, `#`, comillas, `=`, corchetes o espacios al principio o al final se rechaza, porque cambiaría la línea del fichero. El fichero no se escribe en la salida de la tarea (Semaphore la guarda), por si alguna respuesta lleva una contraseña.

**Integridad.** No hemos encontrado sumas de comprobación publicadas por ISPConfig, así que la primera descarga de cada versión fija su sha256 en `reports/ispconfig-sha256.json` y las siguientes, en cualquier host, tienen que coincidir (se desactiva con `ispconfig_sha256_pin: false`). Si el fichero cambia en ispconfig.org entre dos hosts o dos ejecuciones, la actualización se para. Puedes dar tú la suma de una versión después de comprobarla (`ispconfig_sha256: {"3.3.3p2": "<sha256>"}`), que manda sobre la fijada; con `ispconfig_require_sha256: true` una versión sin suma, ni dada ni fijada, no se instala. El informe lleva `sha256` y `sha256_source` (`ispconfig_sha256`, `pinned` o `none` si era la primera descarga).

```bash
ansible-playbook playbooks/ispconfig_check.yml
ansible-playbook playbooks/ispconfig_update.yml --limit web-01
ansible-playbook playbooks/ispconfig_update.yml --limit web-01 -e ispconfig_force=true   # reinstala la misma versión
ansible-playbook playbooks/ispconfig_update.yml --check                                 # solo versiones
```

Con un ISPConfig más nuevo que el publicado (una versión de desarrollo) se niega a actualizar. En un multiservidor hay que actualizar primero el maestro: lánzalo con `--limit`.

### Cambiar de versión de Ubuntu

Check Updates pregunta a cada host Ubuntu con `do-release-upgrade --check-dist-upgrade-only` a qué versión puede ir y lo deja en el informe como `release_upgrade_to` (por ejemplo `26.04.1 LTS`), o `release_check_error` si no pudo saberlo. Sigue lo que diga `/etc/update-manager/release-upgrades` en cada host (`Prompt=lts` en un servidor LTS). De una LTS a la siguiente solo se ofrece cuando ha salido la primera versión de mantenimiento (la `.1`). No puntúa en el riesgo; la IA lo menciona y el correo lo pone en las notas. Se desactiva con `patch_release_check: false`.

`playbooks/release_upgrade.yml` hace el salto, un host cada vez y uno por ejecución (de 22.04 a 26.04 son dos ejecuciones):

1. Se niega si el host está bloqueado (abajo) o si lo que se ofrece no es una LTS (`patch_release_upgrade_interim: true` para permitirlo).
2. Instala las actualizaciones pendientes de la versión actual y reinicia si hace falta, porque `do-release-upgrade` lo exige.
3. Anota las unidades de systemd que ya fallaban y el estado de la pila web. Las de `patch_ignored_failed_units` no cuentan; por defecto, `console-getty.service`, el login por consola del contenedor, que falló en una 26.04 recién subida sin que nada más fallara.
4. Snapshot LXD.
5. `do-release-upgrade -f DistUpgradeViewNonInteractive`, con un tiempo máximo de `patch_release_upgrade_timeout` segundos (7200 por defecto).
6. Reinicia y comprueba que corre la versión ofrecida.
7. En hosts de `ispconfig_servers`, reinstala ISPConfig reconfigurando los servicios, como hace falta tras un cambio de versión.
8. Comprueba que no falla ninguna unidad nueva y que la pila web responde como antes; si no, vuelve a mirar `post_recheck_delay` segundos después (60).
9. Si algo falla, guarda el final de `/var/log/dist-upgrade/main.log` en el informe y restaura la snapshot.

Los repositorios de terceros los desactiva `do-release-upgrade`, como siempre. El informe (`reports/release-upgrades/<host>.json`) lista en `disabled_sources` los que ha marcado como desactivados en esta ejecución (los que ya lo estaban antes no salen), y se quedan así hasta que tú los vuelvas a activar para la versión nueva.

**Hosts bloqueados por defecto:**

| Caso | Para permitirlo |
|------|-----------------|
| `patch_reboot_blocked: true` (hosts LXD, VM) | `-e patch_reboot_blocked=false` en esa ejecución |
| hosts de `ispconfig_servers` | `patch_release_upgrade_blocked: false` en el host |
| `patch_release_upgrade_blocked: true` | quitarlo |
| sin `lxd_host`: no hay snapshot a la que volver | `patch_release_upgrade_without_snapshot: true` |
| más de un host en la ejecución (no afecta a `--check`) | `--limit` a un host, o `patch_release_upgrade_many: true` |

El último caso es para los planes aprobados: un plan para un grupo entero no actualiza todos sus hosts seguidos. Con `patch_release_upgrade_many: true` van de uno en uno y la ejecución se para en el primero que falle.

En un host ISPConfig, la versión nueva de Ubuntu trae otro PHP. Después del salto revisa las rutas de PHP en ISPConfig (Sistema > Configuración del servidor). Si las webs dejan de responder, la ejecución restaura la snapshot.

```bash
ansible-playbook playbooks/release_upgrade.yml --limit web-01 --check   # qué haría, sin cambiar nada
ansible-playbook playbooks/release_upgrade.yml --limit web-01
```

### Snapshots LXD

`ispconfig_update.yml` y `release_upgrade.yml` hacen una snapshot antes de cambiar nada si el host tiene `lxd_host` en el inventario: el nombre de inventario del host LXD donde corre, al que Ansible llega por SSH con sudo. `lxd_instance` es el nombre del contenedor en LXD si no es el de inventario en minúsculas.

```yaml
ispconfig_servers:
  hosts:
    web-01:
      lxd_host: lxd-host-01
      lxd_instance: web01
```

La snapshot se llama `patchmgr-ispconfig-<fecha>` o `patchmgr-release-<fecha>`. Si la ejecución falla después de la snapshot, el contenedor se para a la fuerza, vuelve a la snapshot y arranca, y se pierde lo que se haya escrito desde que se hizo. Si va bien, se borran las snapshots anteriores del mismo tipo y se queda la última. Las snapshots con otros nombres no se tocan. `lxc` se busca primero en `/snap/bin`. Con ZFS, LXD solo restaura la snapshot más reciente (salvo `zfs.remove_snapshots`): si entre la snapshot y el fallo se ha hecho otra (una programada, por ejemplo), la restauración falla y el informe lo dice en `restore_error`.

Las tres capacidades tienen manifiesto de ejemplo en `config/capabilities.d.example/`: `ispconfig_check` (solo lectura, entra en el análisis programado), `ispconfig_update` y `release_upgrade` (con aprobación). Plantillas de Semaphore: "ISPConfig Check" (prográmala como Check Updates), "ISPConfig Update" y "Release Upgrade", las tres con la opción de sobrescribir el límite.

### Otros playbooks

Añade un playbook en `playbooks/` y una plantilla en Semaphore:

```yaml
---
- name: Update Docker Engine
  hosts: ubuntu_servers
  become: true
  tasks:
    - name: Upgrade docker-ce
      ansible.builtin.apt:
        name: docker-ce
        state: latest
        only_upgrade: true
```

El comportamiento por grupo está en `inventory/group_vars/`. Para excluir los kernels en Rocky:

```yaml
# inventory/group_vars/rocky_servers.yml
patch_excluded_packages:
  - kernel*
```

En Ubuntu, `patch_excluded_packages` pone los paquetes en hold de dpkg y lo apunta en `/var/lib/patch-manager/held-packages` del host. Si quitas un paquete de la lista, la siguiente ejecución le quita el hold; los holds puestos a mano no se tocan. Los que dejaron versiones anteriores a la 1.4.1 no están apuntados: quítalos una vez con `apt-mark unhold <paquete>`. En Rocky la exclusión es `dnf --exclude` y solo dura la ejecución.

En los playbooks nuevos usa `ansible_facts['...']`; las antiguas variables de facts `ansible_*` inyectadas están obsoletas desde ansible-core 2.20 y este repositorio las desactiva en `ansible.cfg`.

---

## 22. Gestión del inventario

- Un solo fichero: `inventory/hosts.yml`. Variables de grupo: `inventory/group_vars/` (Ansible las carga porque están junto al fichero de inventario).
- Cada host gestionado va en uno y solo uno de `ubuntu_servers`, `rocky_servers`, `macos_servers`, `windows_servers` (directamente o a través de grupos hijos). Los grupos lógicos como `production` sirven para `--limit` y aparecen en la lista de destinos del panel.
- `patch_criticality: high | medium | low` por host alimenta la puntuación de riesgo (15 %). Es la prioridad del host en el inventario, no su clase de riesgo: un host con `high` puede salir LOW si no tiene nada pendiente.
- `patch_reboot_blocked: true` en un host o grupo hace que ningún playbook lo reinicie, diga lo que diga `patch_reboot_allowed`, también con un plan aprobado sin "Prevent reboots". Úsalo en hosts LXD o de máquinas virtuales (un reinicio para sus invitados) y en el host que ejecuta Semaphore. Para reiniciar uno a propósito: `reboot_if_needed.yml --limit <host> -e patch_reboot_blocked=false`.

  ```yaml
  # inventory/hosts.yml, además de su grupo de SO
  no_auto_reboot:
    hosts:
      lxd-host-01:
    vars:
      patch_reboot_blocked: true
  ```

- Precedencia: `inventory/group_vars/all.yml` gana a las variables de grupo escritas en `hosts.yml`. Por eso `patch_reboot_allowed: false` en `vars:` de un grupo de `hosts.yml` no tiene efecto; ponlo en `inventory/group_vars/<grupo>.yml`. `patch_reboot_blocked` no está definida en `all.yml` y funciona en los dos sitios.
- Desde la 1.0.3 un plan aprobado solo envía `patch_reboot_allowed` cuando es `false` ("Prevent reboots"). Antes enviaba `true` y anulaba lo que dijera el inventario.
- Secretos: `ansible-vault encrypt_string`. Los valores `!vault` en línea no dan problemas; el servicio de IA los ignora.

Para parques grandes o en la nube, usa un plugin de inventario dinámico en Semaphore. El servicio de IA lee el fichero YAML, así que mantén ahí al menos los grupos por SO, o apunta `INVENTORY_PATH` a una copia exportada (`ansible-inventory --list -y > inventory/export.yml`).

---

## 23. Ventanas de mantenimiento

```yaml
# inventory/group_vars/all.yml
maintenance_window_enabled: true
maintenance_window_start: "22:00"
maintenance_window_end: "04:00"
maintenance_window_days: [5, 6]   # 0=lunes ... 6=domingo
```

- Se evalúa con el reloj de la máquina que ejecuta Ansible (el contenedor o host de Semaphore), no con el de los hosts gestionados.
- Las ventanas que cruzan la medianoche funcionan: 22:00-04:00 el día 5 significa del sábado a las 22:00 al domingo a las 04:00.
- La comprobación no necesita conectarse a los hosts y se hace antes de cualquier cambio. Los hosts fuera de la ventana se excluyen de la ejecución.
- Para saltársela: `-e maintenance_window_enabled=false`.

---

## 24. Notas de seguridad

- **Autenticación del panel y la API**: HTTP Basic o token bearer, comparados en tiempo constante. Diez intentos fallidos desde una misma dirección en cinco minutos hacen que esa dirección reciba un 429 durante el resto de la ventana (freno dentro del proceso; añade restricciones de red en nginx si el panel es accesible desde redes que no controlas). nginx pasa al servicio solo la dirección que él ve, nunca la cabecera `X-Forwarded-For` del cliente. Si delante hay otro proxy que no conserva la dirección de origen (el dispositivo proxy de LXD, sección 4.1), todos los clientes cuentan como uno. El servicio no arranca sin `APP_AUTH_PASSWORD` (ni con una de ejemplo o demasiado corta). `APP_AUTH_DISABLED=true` existe solo para desarrollo local.
- **CSRF**: los POST del navegador tienen que llevar `X-Requested-With: patch-ai`, que un formulario de otro sitio no puede añadir.
- **Aprobación humana**: el agente solo puede crear planes. La ejecución usa los parámetros guardados en el plan, registra quién lo aprobó (logger `audit` de structlog) y el LLM no puede lanzarla. Al aprobar, el límite se vuelve a resolver contra el inventario: si ahora abarca hosts que el plan no listaba (el inventario cambió mientras tanto), el plan se rechaza.
- **Entrada hacia Ansible**: el límite va en el campo `limit` de Semaphore, las variables extra en `environment` como JSON, y el límite se valida contra el inventario. Nada de lo que escriban el usuario o el modelo se concatena en una línea de comandos. El nombre de paquete de una consulta en vivo se valida con el mismo patrón en el servicio y en `package_query.yml` (letras, cifras, `+ . _ - *`) y llega a `dpkg-query`/`rpm` como argumento, sin shell; las listas de paquetes no se envían al LLM.
- **Webhooks**: las firmas de Slack (con ventana anti-repetición) y el HMAC de Teams son obligatorios cuando la integración está activada; las integraciones desactivadas devuelven 404.
- **Endurecimiento en el navegador**: CSP estricta (`script-src 'self'`, sin manejadores en línea), `X-Frame-Options: DENY`, `nosniff` y `no-store` en las respuestas de la API. El renderizador de markdown escapa el HTML antes de dar formato.
- **Claves de host SSH**: `host_key_checking = True` con `StrictHostKeyChecking=accept-new`: el primer contacto se acepta y se recuerda, y una clave que cambia hace fallar la ejecución. Precarga `known_hosts` si quieres un control más estricto.
- **Secretos en disco**: `ai.env`, `.env` y `/etc/semaphore/config.json` tienen permisos 0600/0640. El contenedor de IA no recibe `config/` en absoluto.
- **Informes**: llevan listas de paquetes y nombres de host. En la instalación nativa los directorios son 2750 y los ficheros 0640, del grupo `patchreports` (`patch_report_dir_mode`, `patch_report_file_mode`); `install.sh` corrige los que dejaron versiones anteriores. En Docker son iguales, del grupo `PATCH_REPORT_GID` (10010), que también tiene patch-ai; `volume-init` corrige al arrancar los que dejaron versiones anteriores.
- **Dirección del cliente en Docker**: patch-ai solo acepta `X-Forwarded-For` de la dirección fija de nginx (`PATCH_PROXY_IP`, en una subred fija `PATCH_NET_SUBNET`), así que otro contenedor de `patch-net` no puede elegir su dirección para esquivar el freno de intentos fallidos.
- **Privacidad con el LLM**: los prompts contienen tu mensaje, nombres de host, grupos, versiones de SO, recuentos de actualizaciones e IDs de CVE. Ni IPs, ni listas de paquetes, ni credenciales, ni claves. Usa un modelo local si los nombres de host son sensibles, o usa OpenRouter con `data_collection: deny`.
- **Correo del servicio de IA**: el asunto solo lleva recuentos, sin nombres de host. El resumen del LLM se escapa antes de convertirlo a HTML. Con `SMTP_USER` y `SMTP_SECURE=never` la contraseña viaja en claro; el servicio lo avisa en el log al arrancar. Con `SMTP_SECURE=try` y usuario, si el servidor no ofrece STARTTLS (o alguien en medio quita la oferta) no se inicia sesión y el envío falla; los correos de los playbooks hacen lo mismo. Solo `never` manda la contraseña en claro, y tiene que pedirse expresamente.
- **Capacidades**: el modelo solo elige una capacidad cargada, el destino y valores de parámetros. La plantilla, el grupo, la ruta de informes y los parámetros permitidos salen del manifiesto, que el servicio no puede escribir (fichero y directorio de root o del usuario del servicio, sin escritura para grupo u otros, sin enlaces). Las variables `ansible_*` y las mágicas de Ansible se rechazan, porque como variables extra podrían cambiar el intérprete o la shell que se usa en los hosts. Los informes se leen solo dentro de `REPORTS_PATH`, con tamaño máximo, y llegan al modelo como datos de los hosts, con la instrucción de ignorar lo que parezcan órdenes. Las capacidades que cambian algo solo crean planes, y el manifiesto se vuelve a comprobar al aprobar.
- **Plantillas de Semaphore**: se buscan por nombre exacto; dos plantillas con el mismo nombre son un error, no se elige una al azar.
- **Instalación de Semaphore**: `install.sh` comprueba el SHA-256 del `.deb` contra los valores fijados en el script para la versión por defecto; con otra `SEMAPHORE_VERSION`, contra el fichero de checksums de esa release (eso detecta una descarga corrupta, no una release manipulada).
- **Semaphore**: ponlo detrás del mismo proxy TLS, activa TOTP u OIDC/LDAP y guarda copia de la clave `SEMAPHORE_ACCESS_KEY_ENCRYPTION` (cifra el almacén de claves).

---

## 25. Resolución de problemas

**`patch-ai` no arranca: "Invalid configuration"**
El log indica el problema: `LLM_DEFAULT` vacía, `APP_AUTH_PASSWORD` débil, Slack activado sin signing secret.

**El panel dice "No recent update reports"**
Ejecuta la plantilla Check Updates. Comprueba que aparecen informes en `/var/lib/patch-manager/reports/hosts/` y que el servicio de IA puede leerlos (`REPORTS_PATH`). En Docker, los dos contenedores comparten el volumen `reports`; `volume-init` se lo asigna al uid 1001. Si el log de la tarea muestra "Permission denied" al escribir el informe, compáralo con `docker compose exec semaphore id -u` y ajusta el `chown` de `volume-init`.

**La aprobación falla con "SEMAPHORE_API_TOKEN is not set" / "Template ... not found"**
Define el token y comprueba que los nombres de las plantillas coinciden exactamente con `SEMAPHORE_TEMPLATE_APPLY` / `SEMAPHORE_TEMPLATE_CHECK` (desde la 1.0.3 no se aceptan nombres parciales). Si tienes varios proyectos, define `SEMAPHORE_PROJECT_ID`.

**Semaphore: "cross-origin request blocked" al guardar cualquier cosa**
Semaphore compara el `Origin` del navegador con la cabecera `Host`. Delante de un puerto distinto del 443 (dispositivo proxy de LXD en 9443, Docker publicado en otro puerto), nginx tiene que pasar `Host $http_host`, que conserva el puerto. La configuración de nginx de la 1.0.3 ya lo hace; en una anterior, cámbialo en el bloque `location /` y recarga nginx. Un proxy inverso delante (otro nginx) tiene que pasar también el `Host` original.

**`lxc config device add ... listen=tcp:0.0.0.0:8443` dice que el puerto está en uso**
Es la API de LXD. Usa otro puerto, por ejemplo 9443 (sección 4.1).

**`ansible: command not found` en el contenedor**
Ansible está en `/opt/ansible-venv`. Vuelve a ejecutar `install.sh` de la 1.0.3, que crea los enlaces, o usa `/opt/ansible-venv/bin/ansible`.

**Desde el contenedor, "No route to host" hacia el host LXD**
El contenedor usa macvlan (sección 4.1).

**"Missing sudo password" en un host que sí tiene el sudoers**
Mira `sudo visudo -c` en ese host. Si dice que `/etc/sudoers.d` es de un uid como 100000, sudo ignora la carpeta. Pasa en contenedores LXD copiados desde otro host con otro mapeo de usuarios: hay ficheros del sistema con el uid desplazado. Corrige el propietario de `/etc/sudoers.d` y de lo que contiene (`chown root:root`) y revisa si hay más (`find / -xdev -uid +99999`) antes de cambiar nada en bloque, mejor con una instantánea del contenedor hecha antes.

**ISPConfig Update termina con "Timeout exceeded"**
`update.php` se quedó esperando una respuesta, casi siempre por una pregunta nueva de esa versión que el fichero de respuestas no contesta. El contenedor se restauró si tenía `lxd_host`. Lanza `ispconfig_update.sh` a mano en ese host para ver la pregunta y añádela a `ispconfig_update_answers` con la clave que use el ejemplo `docs/autoinstall_samples/autoinstall.ini.sample` de esa versión.

**`release_check_error` en los informes de Ubuntu**
"could not reach the Ubuntu release list": el host no llega a `changelogs.ubuntu.com` (proxy, cortafuegos). "do-release-upgrade not installed": instala `ubuntu-release-upgrader-core`, o pon `patch_release_check: false` en ese host.

**La aprobación falla con "does not allow overriding the limit"**
Activa la opción de sobrescribir el límite en la plantilla Apply Patches (sección 5). El servicio lo comprueba porque, si no, Semaphore ejecutaría el plan en todos los hosts.

**Una capacidad no aparece o la IA no la usa**
`GET /api/capabilities` da el motivo de cada manifiesto rechazado: permisos, esquema o nombre repetido. Después de cambiar un fichero, `POST /api/capabilities/reload`. Si la IA no la elige, afina la `description` y añade `keywords` (se usan cuando no hay LLM). Si al lanzarla responde "does not allow overriding the limit", activa esa opción en su plantilla de Semaphore.

**Variables como `patch_windows_categories` aparecen sin definir**
Semaphore está usando un inventario estático. Usa un inventario de tipo File que apunte a `inventory/hosts.yml` para que se cargue `inventory/group_vars/`.

**Errores del LLM / respuestas lentas**
`journalctl -u patch-ai` (nativo) o `docker logs patch-manager-ai`. Prueba `curl http://llm-host:8080/v1/models` desde el contenedor. La primera petición tras cambiar de modelo es lenta; sube `LLM_TIMEOUT`. Mientras tanto, el panel sigue funcionando con la salida alternativa.

**Los análisis tardan mucho**
Limitación de NVD sin clave de API (6 s por consulta). Añade `NVD_API_KEY` o baja `NVD_LOOKUP_LIMIT`. Los resultados se cachean 24 h.

**Host inalcanzable / la clave del host ha cambiado**
`ssh -i clave ansible@host`. Si la clave ha cambiado de verdad (reinstalación), borra la entrada antigua del `~/.ssh/known_hosts` del usuario semaphore.

**Windows: "winrm or requests is not installed"**
Docker: tiene que estar montado `docker/semaphore/requirements.txt`; nativo: `/opt/ansible-venv/bin/pip install pywinrm`.

**Ubuntu: los informes llevan `cve_error` o `cve_data_warning`**
El controlador no puede descargar el OVAL de Canonical. Comprueba desde el contenedor `curl -sI https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2`. Con `cve_data_warning` se está usando la última copia guardada; con `cve_error` no hay ninguna. Si el host no tiene lista de paquetes (`patch_collect_packages: false`), tampoco puede haber CVE.

**Rocky: nunca detecta que hace falta reiniciar**
Instala `dnf-plugins-core` (aporta `dnf needs-restarting`). Sin el plugin, el playbook trata el error de dnf como "sin reinicio pendiente".

**macOS: aparecen actualizaciones del sistema pero nunca se instalan**
Apple silicon sin `patch_macos_update_user`/contraseña (sección 8).

**No se envía el correo**
`EMAIL_ENABLED=true`, variables SMTP visibles para el proceso de Ansible (Docker: `config/.env`; nativo: `/etc/semaphore/semaphore.env`) y `community.general` instalada.

**No llega el informe de la IA**
Pulsa **Email report now**: si falla, el panel muestra el error del servidor SMTP (puerto, TLS, relay que no acepta el remitente). `GET /api/info` da la próxima ejecución y el resultado de la última; el log de `patch-ai` registra `report_email_sent` o `auto_analysis_failed`. Con `SMTP_SECURE=starttls` y un servidor sin STARTTLS el envío falla a propósito: usa `try` o `never` si es un relay interno. Con usuario y contraseña, `try` también falla sin STARTTLS (no manda la contraseña en claro); solo `never` lo permite.

**nginx devuelve 502**
El servicio de detrás aún no está listo o se ha caído: `docker compose logs semaphore patch-ai`, o `systemctl status semaphore patch-ai`.

**Salida detallada de Ansible**
`ansible-playbook ... -vvv`, o activa "debug" en el diálogo de ejecución de Semaphore.

---

## 26. Desarrollo y pruebas

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest                         # tests unitarios, del grafo y HTTP (LLM simulado, Semaphore/NVD/KEV simulados)
ruff check app tests
ansible-lint playbooks inventory
ansible-playbook --syntax-check playbooks/*.yml
```

**Dependencias.** `requirements.txt` tiene los rangos de versiones; `requirements.lock`, las versiones exactas con las que pasan los tests (Python 3.12 y 3.13), con el hash de cada fichero. `install.sh` y el Dockerfile instalan desde el lock con `pip install --require-hashes`; si el lock no sirve para el Python del sistema, `install.sh` avisa y usa `requirements.txt`. Cómo regenerarlo después de probar versiones nuevas está en la cabecera del fichero.

Para ejecutar el servicio en local:

```bash
cp config/ai.env.example config/ai.env   # define APP_AUTH_PASSWORD y LLM_*
uvicorn app.main:app --reload --port 8501
```
