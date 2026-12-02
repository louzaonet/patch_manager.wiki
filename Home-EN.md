[Versión en español](Home)

# Patch Manager: Wiki

Version 1.4.5 (December 2026). Release notes: [CHANGELOG.en.md](https://github.com/louzaonet/patch_manager/blob/main/CHANGELOG.en.md).

## Table of Contents

1. [Overview](#1-overview)
2. [Architecture](#2-architecture)
3. [Requirements](#3-requirements)
4. [Installing the Server](#4-installing-the-server)
5. [Configuring Semaphore UI](#5-configuring-semaphore-ui)
6. [Connecting Ubuntu Hosts](#6-connecting-ubuntu-hosts)
7. [Connecting Rocky Linux Hosts](#7-connecting-rocky-linux-hosts)
8. [Connecting macOS Hosts](#8-connecting-macos-hosts)
9. [Connecting Windows 10/11 Hosts](#9-connecting-windows-1011-hosts)
10. [Email Notifications](#10-email-notifications)
11. [Running Playbooks from the CLI](#11-running-playbooks-from-the-cli)
12. [Running Playbooks from Semaphore](#12-running-playbooks-from-semaphore)
13. [Scheduling](#13-scheduling)
14. [LLM Configuration and Model Routing](#14-llm-configuration-and-model-routing)
15. [Using the AI Dashboard](#15-using-the-ai-dashboard)
16. [Slack Integration](#16-slack-integration)
17. [Microsoft Teams Integration](#17-microsoft-teams-integration)
18. [How the AI Agent Works](#18-how-the-ai-agent-works)
19. [Risk Analysis and CVE Data](#19-risk-analysis-and-cve-data)
20. [AI API Reference](#20-ai-api-reference)
21. [Custom Recipes](#21-custom-recipes)
22. [Managing the Inventory](#22-managing-the-inventory)
23. [Maintenance Windows](#23-maintenance-windows)
24. [Security Notes](#24-security-notes)
25. [Troubleshooting](#25-troubleshooting)
26. [Development and Tests](#26-development-and-tests)

---

## 1. Overview

Patch Manager detects, installs and reports OS updates on a mixed fleet of Ubuntu, Rocky Linux, macOS and Windows 10/11 machines. Two layers:

- **Automation**: Ansible playbooks do the deterministic work (detect updates, install, reboot, write reports, send email). Semaphore UI runs them from a browser, on a schedule or through its API.
- **AI**: a LangGraph agent behind a small FastAPI dashboard. It reads the per-host update reports, enriches the CVEs those hosts report with CISA KEV and NVD data, scores risk, writes briefings and answers questions. When someone asks to patch, it builds a **plan that a human must approve**; only then does it call Semaphore.

You can teach it your own playbooks without code changes: a manifest says which template to run, which parameters it takes and where it leaves its results (section 21, "Capabilities").

The LLM never decides to run anything on its own, and every node has a non-LLM fallback, so the dashboard keeps working (with plainer output) when the model is down.

---

## 2. Architecture

```
  Browser / Slack / Teams
          │
          ▼
  ┌───────────────────────── nginx (TLS :443) ─────────────────────────┐
  │   /      → Semaphore UI (:3000)        /ai/ → Patch Manager AI      │
  └────────────────────────────────────────────────────────────────────┘
          │                                        │  HTTP Basic / token
          │                                        ▼
          │                     LangGraph agent ── LLM (OpenRouter, llama-swap,
          │                     │                       Ollama, ...)
          │                     │ reads            ── CISA KEV, NIST NVD
          │                     ▼
          │      /var/lib/patch-manager/reports/hosts/*.json
          │                     ▲ writes
          ▼                     │
   Ansible (via Semaphore) ─────┘   ◄── approved plan: POST /api/project/{id}/tasks
          │ SSH / WinRM
   ┌──────┴───────┬─────────────┬──────────────┐
   Ubuntu       Rocky         macOS         Windows
```

Data flow for a typical week:

1. Semaphore runs **Check Updates** every night. Each host's result lands in `reports/hosts/<host>.json`.
2. You open the dashboard and click **Analyze risk**. The agent merges inventory + reports, checks the reported CVEs against KEV/NVD, scores and briefs.
3. You click **Plan patches** (or type "patch prod, security only"). The agent builds a plan (scope, options, hosts grouped by risk) and shows **Approve / Reject**.
4. On approval the service starts the **Apply Patches** template in Semaphore with the plan's limit and extra vars, and the dashboard polls the task until it finishes.

---

## 3. Requirements

### Management host

| Component | Notes |
|-----------|-------|
| Where | An LXD container (Ubuntu 24.04 recommended), a VM, or any Docker host. amd64 or arm64 (a Raspberry Pi 5 is enough) |
| RAM / disk | 2 GB RAM, 10 GB disk for Semaphore + AI service (the LLM runs elsewhere) |
| Network | SSH (22) to Linux/macOS hosts, WinRM (5986) to Windows, HTTPS to the LLM endpoint, `www.cisa.gov` and `services.nvd.nist.gov` |
| Software | Installed by the scripts: Python 3.11+, ansible-core 2.20+, Semaphore 2.19, nginx |

### Managed hosts

| OS | Requirements |
|----|-------------|
| Ubuntu 22.04 / 24.04 / 26.04 | SSH, Python 3, a user with passwordless sudo |
| Rocky Linux 9 / 10 | SSH, Python 3, passwordless sudo, `dnf-plugins-core` (for `dnf needs-restarting`) |
| Rocky Linux 8 | As above, plus Python 3.9+ (`dnf install python3.11`) and `ansible_python_interpreter: /usr/bin/python3.11`. ansible-core 2.20 no longer supports the default Python 3.6 |
| macOS 14 / 15 / 26 | Remote Login, Xcode Command Line Tools (Python 3), passwordless sudo. Apple silicon needs volume-owner credentials for OS updates (section 8) |
| Windows 11 / Windows 10 with ESU | WinRM over HTTPS (5986) and a local admin account, or OpenSSH |

---

## 4. Installing the Server

Pick one path.

### 4.1 LXD container, native install (recommended)

Semaphore and the AI service run as systemd units inside a normal (unprivileged) container. No Docker, no nesting.

On the LXD host, from the repository root:

```bash
./deploy/lxd/create-container.sh patchmgr ubuntu:24.04 native
```

The script launches the container, copies the repository to `/opt/patch-manager` (without local secrets) and runs `deploy/native/install.sh` inside it, which:

- installs ansible-core + pywinrm in `/opt/ansible-venv` and the collections from `requirements.yml`, and links `ansible`, `ansible-playbook` and the other commands into `/usr/local/bin`
- installs Semaphore from the official `.deb` after checking its SHA-256 (SQLite database, config in `/etc/semaphore/`)
- creates the Semaphore admin and saves its password in `/etc/semaphore/admin-password`
- installs the AI service in `/opt/patch-manager/.venv`, config in `/etc/patch-manager/ai.env` with a random dashboard password
- puts nginx with a self-signed certificate in front (`/` Semaphore, `/ai/` dashboard)

Re-running the script is safe: it keeps existing config files and secrets. To install without nginx (if you terminate TLS elsewhere, e.g. Cloudflare Tunnel): `install.sh --no-nginx`.

Then:

```bash
lxc exec patchmgr -- nano /etc/patch-manager/ai.env     # LLM settings, see section 14
lxc exec patchmgr -- systemctl restart patch-ai
lxc exec patchmgr -- journalctl -u patch-ai -f
```

Reaching the container from your LAN:

- **If the container has its own LAN address** (a profile with a `macvlan` NIC, or a bridge attached to the physical interface; `lxc list` shows it), browse to `https://<container-ip>/`. No proxy device is needed and nginx sees each client's real address.
- **Otherwise**, use an LXD proxy device, for example host port 9443 to container 443:

  ```bash
  lxc config device add patchmgr https proxy listen=tcp:0.0.0.0:9443 connect=tcp:127.0.0.1:443
  ```

  The URL is then the host's, `https://<host-ip>:9443/`. Don't use 8443: it is LXD's default API port (`lxc config get core.https_address`) and the command fails because something is already listening there.

With that proxy device nginx sees every connection as coming from 127.0.0.1, so the failed-login throttle (section 24) is shared by all clients. To keep the real address, create the device with `proxy_protocol=true` and enable the commented lines in `/etc/nginx/sites-available/patch-manager` (`proxy_protocol` on the two `listen 443` lines, `set_real_ip_from` and `real_ip_header`). This variant has only been checked with `nginx -t`, not with a real LXD device.

**macvlan and the LXD host itself.** With a macvlan NIC the host and its containers can't reach each other, even on the same network: from the container the host answers "No route to host". To patch the host that runs the container, give the host an extra macvlan interface with a free address and a route to the container. On Ubuntu with netplan and systemd-networkd, without touching the netplan file (adjust `eth0`, the extra address `10.40.50.231` and the container's `10.40.50.102`; the name of `eth0`'s file comes from `ls /run/systemd/network/`):

```bash
sudo install -d /etc/systemd/network/10-netplan-eth0.network.d
printf '[Network]\nMACVLAN=macvlan0\n' | sudo tee /etc/systemd/network/10-netplan-eth0.network.d/macvlan.conf
printf '[NetDev]\nName=macvlan0\nKind=macvlan\n\n[MACVLAN]\nMode=bridge\n' | sudo tee /etc/systemd/network/macvlan0.netdev
printf '[Match]\nName=macvlan0\n\n[Network]\nAddress=10.40.50.231/32\n\n[Route]\nDestination=10.40.50.102/32\n' \
  | sudo tee /etc/systemd/network/macvlan0.network
sudo networkctl reload && sudo networkctl reconfigure eth0
lxc exec patchmgr -- ip neigh flush dev eth0      # forget the host's old MAC
```

`networkctl reconfigure eth0` reconfigures the main interface; do it with console access or accept a short drop. In testing, the host then also answered the container on its normal address, so the inventory could keep using it. Tested on an Ubuntu host with netplan and systemd-networkd; surviving a reboot has not been checked yet.

The container must be able to reach the managed hosts and the LLM endpoint (openrouter.ai, or your own llama-swap/Ollama host).

**Upgrading.** Running `create-container.sh` again on an existing container copies the whole repository, inventory included, and replaces yours with the example one. To upgrade, copy the code without `inventory/` and run the installer again; it keeps `ai.env`, `semaphore.env` and the secrets:

```bash
# on the LXD host, with the new version in ~/patch_manager
lxc exec patchmgr -- tar -C /opt --exclude=patch-manager/.venv -czf /root/patch-manager-before.tgz patch-manager
tar -C ~/patch_manager --exclude=.git --exclude=.venv --exclude='__pycache__' --exclude=./inventory \
  --exclude=config/.env --exclude=config/ai.env -czf - . \
  | lxc exec patchmgr -- tar -C /opt/patch-manager -xzf -
lxc exec patchmgr -- bash /opt/patch-manager/deploy/native/install.sh
```

Check the CHANGELOG for changes to `inventory/` or new `ai.env` variables; those files are left alone.

> If `patch-ai` fails with `status=226/NAMESPACE`, the container doesn't allow the systemd sandboxing options. Comment out the `Protect*`/`Private*` lines in `/etc/systemd/system/patch-ai.service`, then `systemctl daemon-reload`.

### 4.2 LXD container with Docker

If you prefer the Docker stack inside LXD:

```bash
./deploy/lxd/create-container.sh patchmgr ubuntu:24.04 docker
```

This creates the container with `security.nesting=true` (plus the syscall interception Docker needs) and installs Docker. Continue with 4.3 inside the container. On ZFS-backed LXD storage, Docker's overlay2 driver needs ZFS 2.2 or later.

### 4.3 Docker on any host

```bash
cp config/env.example config/.env        && chmod 600 config/.env      # edit all CHANGE_ME values
cp config/ai.env.example config/ai.env   && chmod 600 config/ai.env    # LLM, dashboard password
cd docker
bash generate_certs.sh patch-manager.example.com
docker compose up -d
docker compose ps
```

Generate each Semaphore key with `head -c32 /dev/urandom | base64`. Don't reuse the example values.

| Service | URL |
|---------|-----|
| Semaphore UI | `https://<host>/` |
| AI dashboard | `https://<host>/ai/` |
| Health | `https://<host>/health` |

What the compose file does that matters:

- PostgreSQL 18 data lives in the `pgdata` volume mounted at `/var/lib/postgresql` (PostgreSQL 18 images changed the data path).
- Semaphore gets only the Ansible parts of the repository (`ansible.cfg`, `playbooks/`, `inventory/`, `collections/`), read-only. `config/` secrets are not mounted.
- `docker/semaphore/requirements.txt` adds pywinrm to Semaphore's Python at start-up.
- A one-shot `volume-init` service fixes ownership of the shared `reports` volume (Semaphore writes, the AI service reads).
- The AI container runs read-only, as an unprivileged user, with all capabilities dropped.

### TLS certificates

The self-signed certificate is for testing. Replace `server.crt`/`server.key` (Docker: `docker/nginx/certs/`, native: `/etc/ssl/patch-manager/`) with one from your ACME setup or internal CA and reload nginx. If the dashboard is only published through Cloudflare Tunnel + Access, you can keep nginx on plain HTTP inside the container and let the tunnel terminate TLS.

---

## 5. Configuring Semaphore UI

Log in as `admin` (Docker: password from `config/.env`; native: `/etc/semaphore/admin-password`).

1. **Project**: create one, e.g. "Patch Management". If you create more than one, set `SEMAPHORE_PROJECT_ID` in `ai.env`.
2. **Key Store**: an SSH private key for Linux/macOS, and a "Login with password" entry for Windows (or keep the password in Vault, see section 22).
3. **Repository**: URL `/opt/patch-manager` (a local path; branch empty).
4. **Inventory**: type **File**, path `inventory/hosts.yml`. It has to be the file in the repository, because the group variables live next to it in `inventory/group_vars/`. A pasted "static" inventory would run without them.
5. **Templates** (names must match `SEMAPHORE_TEMPLATE_*` in `ai.env` exactly, ignoring case; "Apply Patches (old)" does not count as "Apply Patches"):

   | Template | Playbook | Notes |
   |----------|----------|-------|
   | Check Updates | `playbooks/check_updates.yml` | read-only on hosts, schedule it nightly |
   | Apply Patches | `playbooks/apply_patches.yml` | tick **Limit** under **Ansible prompts** in the template: that is the option that lets a task override the limit (`allow_override_limit` in the API). Without it Semaphore accepts the limit and then runs on every host, so the AI service refuses limited runs on such a template |
   | Reboot If Needed | `playbooks/reboot_if_needed.yml` | optional |
   | Package Query | `playbooks/package_query.yml` | read-only; started by the AI when a package version is asked for "right now" (section 15). Tick **Limit** under **Ansible prompts**. Name set with `SEMAPHORE_TEMPLATE_PACKAGES` |
   | Docker Update | `playbooks/docker_update.yml` | optional (section 21) |

6. **API token**: user menu → API Tokens → create. Put it in `SEMAPHORE_API_TOKEN` and restart the AI service.

The **Dry Run** box in Semaphore's run dialog runs Ansible with `--check`. `apply_patches.yml` treats it like `patch_dry_run=true`: it lists what is pending, installs and reboots nothing, and records the run as `DRY-RUN`. `check_updates.yml` only reads and runs the same with or without that box.

Semaphore installs the collections from `collections/requirements.yml` when a task starts. The native install also pre-installs them system-wide.

---

## 6. Connecting Ubuntu Hosts

```bash
sudo systemctl enable --now ssh
sudo adduser --disabled-password --gecos "Ansible" ansible
echo "ansible ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/ansible
sudo chmod 0440 /etc/sudoers.d/ansible
# from the management host:
ssh-copy-id -i ~/.ssh/ansible_key.pub ansible@<host>
```

Add the host under `ubuntu_servers` in `inventory/hosts.yml` and test with `ansible <host> -m ping`.

**Machines that are usually off** (a desktop): give them `patch_may_be_offline: true`. Check Updates, Apply Patches, Reboot If Needed and Package Query first test whether they answer (about 14 s; `patch_offline_probe_timeout`) and, if not, leave them out without failing the task. In the log the probe shows as `FAILED ... ignoring`, which is expected. The report keeps the data from the last time it was on, marked with `offline: true` and `offline_at`, and the AI, the email and the dashboard show it as off at the last check, not as a missed check. If it can't be checked for longer than `REPORT_MAX_AGE_HOURS`, it shows as stale again. Hosts without the variable are not probed: if one doesn't answer, the task fails as always.

Security-only mode simulates an upgrade with the `-security` pocket preferred (`apt-get -s -t <codename>-security dist-upgrade`) and installs, with that same preference, the packages whose new version comes from `-security`. So the security fix goes in even when `-updates` has a newer version, and that newer non-security version is not installed. Check Updates counts security updates the same way; if the simulation fails (broken dependencies, a mirror without `-security`), it counts by the pocket in `apt list` and the report says so in `security_check_error`, while Apply Patches stops. If there are none, nothing is installed. A fix Canonical only ships in `-updates` doesn't count as security.

`apt` doesn't say which CVEs an update fixes. The controller gets them from Canonical's OVAL data (section 19), so nothing else has to be installed on Ubuntu hosts.

---

## 7. Connecting Rocky Linux Hosts

```bash
sudo systemctl enable --now sshd
sudo useradd -m ansible
echo "ansible ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/ansible
sudo chmod 0440 /etc/sudoers.d/ansible
sudo dnf install -y dnf-plugins-core     # dnf needs-restarting
```

Rocky publishes `updateinfo` metadata, so security-only mode (`dnf --security`) works and the check playbook can collect the CVE IDs behind each pending advisory. Those CVE IDs are what the AI service enriches with KEV/NVD data.

---

## 8. Connecting macOS Hosts

Run the helper on each Mac:

```bash
sudo ./scripts/setup_macos_ssh.sh admin "ssh-ed25519 AAAA... ansible@patch-manager"
```

The first argument is the user Ansible will log in as; without it, the script sets up the user who called `sudo`.

It enables Remote Login (on recent macOS this may need Full Disk Access for Terminal; otherwise enable it in System Settings → General → Sharing), checks for the Command Line Tools, configures passwordless sudo and installs the key.

**Apple silicon**: `softwareupdate` only installs macOS updates when it gets the credentials of a volume owner. Set them in the inventory or group vars:

```yaml
# inventory/group_vars/macos_servers.yml
patch_macos_update_user: admin
# vault_macos_update_password defined with ansible-vault encrypt_string
```

The password goes to `softwareupdate --stdinpass` on stdin and the task runs with `no_log`. For more than a handful of Macs, an MDM software update policy is the better tool.

Macs are patched one at a time. When an update needs a restart, `softwareupdate --restart` can take the Mac down before the command returns; the playbook tolerates the dropped connection and waits for the Mac to come back (up to `patch_reboot_timeout`). This path has not been exercised on real hardware yet, so do a first run on one Mac with `--limit`. Security-only mode maps to `softwareupdate --recommended`, the closest thing Apple offers. For the same reason a Mac's count of security updates is the count of recommended ones: an approximation, since `softwareupdate` doesn't say which fix vulnerabilities.

---

## 9. Connecting Windows 10/11 Hosts

Windows 10 left mainstream support in October 2025; it only gets security updates when enrolled in ESU.

1. Create a local admin (elevated PowerShell):

   ```powershell
   $Password = Read-Host -AsSecureString "Password"
   New-LocalUser -Name "ansible_admin" -Password $Password -FullName "Ansible Admin"
   Add-LocalGroupMember -Group "Administrators" -Member "ansible_admin"
   ```

2. Enable WinRM over HTTPS: `powershell -ExecutionPolicy Bypass -File scripts\setup_winrm.ps1 -DnsNames win01,win01.example.lan`, with the names Ansible uses to reach the host (`ansible_host`; default: the computer name; an IP address won't do). It creates a self-signed certificate for those names, enables NTLM/Negotiate, keeps Basic auth **off**, opens 5986 for Domain/Private profiles and exports the certificate, without the private key, to `C:\ProgramData\patch-manager\winrm-<COMPUTER>.pem`.
3. Copy that `.pem` to the controller as `inventory/winrm-ca/<host>.pem`. The example inventory validates the listener certificate with it (`ansible_winrm_server_cert_validation: validate` and `ansible_winrm_ca_trust_path`). With `ignore`, anyone in the middle of the network can impersonate the host and relay the NTLM exchange.
4. Store the password with Vault: `ansible-vault encrypt_string 'secret' --name vault_windows_password`.
5. Test: `ansible win-desktop-01 -m ansible.windows.win_ping`.

In a domain, Kerberos (`pywinrm[kerberos]`) is preferable to NTLM. Ansible also supports managing Windows over OpenSSH, which avoids WinRM altogether.

---

## 10. Email Notifications

The playbooks send an HTML summary after each check and each patch run, if enabled. SMTP settings come from environment variables on the controller:

| Variable | Example |
|----------|---------|
| `EMAIL_ENABLED` | `true` |
| `SMTP_HOST` / `SMTP_PORT` | `smtp.example.com` / `587` |
| `SMTP_SECURE` | `starttls` (or `always`, `never`, `try`; with a user, `try` behaves as `starttls`) |
| `SMTP_USER` / `SMTP_PASSWORD` | |

Docker: set them in `config/.env` (Semaphore forwards them to tasks). Native: `/etc/semaphore/semaphore.env`, then `systemctl restart semaphore`. CLI: export them in your shell.

Recipients and sender are in `inventory/group_vars/all.yml` (`email_to`, `email_from`).

The AI service can also send its own report, with the risk analysis and a table of every host (section 15). It uses its own SMTP settings in `ai.env`. If that one is enough, set `EMAIL_ENABLED=false` here; note that this also turns off the Apply Patches results email.

---

## 11. Running Playbooks from the CLI

From the repository root (`ansible.cfg` points at `inventory/hosts.yml`). In the native install, `install.sh` links the commands from `/opt/ansible-venv/bin` into `/usr/local/bin`; on installs older than 1.0.3 use the full path (`/opt/ansible-venv/bin/ansible`) or run the installer again:

```bash
ansible-playbook playbooks/check_updates.yml                        # detect, write reports
ansible-playbook playbooks/apply_patches.yml                        # install everything
ansible-playbook playbooks/apply_patches.yml --tags security_only   # security only
ansible-playbook playbooks/apply_patches.yml -e patch_security_only=true   # same thing
ansible-playbook playbooks/apply_patches.yml --limit ubuntu_servers
ansible-playbook playbooks/apply_patches.yml -e patch_dry_run=true
ansible-playbook playbooks/apply_patches.yml --check                 # same as patch_dry_run=true
ansible-playbook playbooks/apply_patches.yml -e patch_reboot_allowed=false
ansible-playbook playbooks/apply_patches.yml -e patch_serial=25%    # batches per OS group
ansible-playbook playbooks/reboot_if_needed.yml
ansible-playbook playbooks/package_query.yml -e package_query=nginx -e package_query_id=manual01
```

Reports are written on the machine running Ansible, under `PATCH_REPORT_DIR` (default `/var/lib/patch-manager/reports`). Set it if you run the CLI elsewhere: `PATCH_REPORT_DIR=/tmp/reports ansible-playbook ...`.

The report/email steps run inside a `hosts: all` play delegated to localhost, so they still run when you use `--limit`.

---

## 12. Running Playbooks from Semaphore

Templates → Run. Use the run dialog to override the limit or add extra vars (`patch_dry_run=true`). Semaphore shows the live log; reports and email follow at the end of the run.

**Failed hosts.** If a task fails on a host during `apply_patches.yml`, the failure is recorded: the host gets a `FAILED` entry (with the failing task and message) in `reports/patch-runs/<host>.json` and in the email, and the run still ends as failed for that host, so Semaphore shows the task in red. Unreachable hosts are the exception: they only appear in the Ansible recap.

---

## 13. Scheduling

Suggested Semaphore schedules:

| Template | Cron | Why |
|----------|------|-----|
| Check Updates | `15 6 * * *` | fresh data for the dashboard every morning |
| Apply Patches (security only, `patch_security_only=true`) | `0 3 * * 6` | weekly, inside the maintenance window |
| Apply Patches (full) | `0 3 1-7 * 6` | first Saturday of the month |
| Docker Check | `15 9 * * 6` | find out every week which containers have a newer image (section 21) |

Semaphore evaluates cron in the time zone of the container or host it runs on, which is UTC in the LXD and Docker setups.

To get the AI's analysis by email after each check, schedule the AI service a few minutes later (section 15), e.g. `AUTO_ANALYSIS_CRON=30 0,12 * * *` with Check Updates at `15 0,12 * * *`.

Plans approved from the dashboard run immediately; the maintenance window check (section 23) still applies if enabled.

---

## 14. LLM Configuration and Model Routing

Three nodes call an LLM: `classify_intent` (short JSON answer), `generate_briefing` (summarise a few KB of JSON into markdown) and `handle_question` (free-form Q&A). Quick-action buttons skip `classify_intent` entirely.

### Providers

| Provider | Spec example | Needs |
|----------|--------------|-------|
| `openai_compat` (aliases `local`, `llamaswap`) | `openai_compat:gpt-oss-20b` | `OPENAI_COMPAT_BASE_URL` (llama-swap, llama.cpp server, vLLM, LM Studio) |
| `openrouter` | `openrouter:anthropic/claude-haiku-5.5` | `OPENROUTER_API_KEY` |
| `ollama` | `ollama:qwen3.5:9b` | `OLLAMA_BASE_URL` |
| `openai` | `openai:gpt-5-mini` | `OPENAI_API_KEY` |
| `anthropic` | `anthropic:claude-haiku-5-5` | `ANTHROPIC_API_KEY` |

`LLM_DEFAULT` is required (the example file ships with OpenRouter + Claude Haiku 5.5). `LLM_NODE_CLASSIFY_INTENT`, `LLM_NODE_GENERATE_BRIEFING` and `LLM_NODE_HANDLE_QUESTION` override it per node. If an override can't be created (missing key, typo in the provider), the node falls back to `LLM_DEFAULT` and logs it.

### llama-swap on another machine

```ini
LLM_DEFAULT=openai_compat:gpt-oss-20b
OPENAI_COMPAT_BASE_URL=http://llm-host:8080/v1
OPENAI_COMPAT_EXTRA_BODY={"chat_template_kwargs": {"reasoning_effort": "low"}}
LLM_TIMEOUT=120
```

- The model name is the key in llama-swap's `config.yaml`; list them with `curl http://llm-host:8080/v1/models`.
- Use **one** model for all nodes. With several, llama-swap unloads and loads models between nodes of the same request, which costs far more time than it saves.
- `OPENAI_COMPAT_EXTRA_BODY` is merged into every request. For gpt-oss, `reasoning_effort: low` keeps answers fast. For Qwen hybrid-thinking models use `{"chat_template_kwargs": {"enable_thinking": false}}`.
- llama-swap listens on all interfaces by default and has no auth unless you configure `apiKeys`. Restrict it to the management container's IP with a firewall, or set an API key and put it in `OPENAI_COMPAT_API_KEY`.
- The first request after a model swap is slow (model load). `LLM_TIMEOUT` covers it.

### OpenRouter

```ini
LLM_DEFAULT=openrouter:anthropic/claude-haiku-5.5
OPENROUTER_API_KEY=sk-or-...
OPENROUTER_EXTRA_BODY={"provider": {"data_collection": "deny"}, "reasoning": {"effort": "low"}}
```

`provider.data_collection: deny` keeps requests away from providers that store or train on prompts. `reasoning.effort: low` keeps reasoning models quick. Prices move often; check the model page on openrouter.ai.

### Hybrid

```ini
LLM_DEFAULT=openai_compat:gpt-oss-20b
LLM_NODE_GENERATE_BRIEFING=openrouter:anthropic/claude-haiku-5.5
```

Intent and Q&A stay on your hardware; only briefings (which contain host names, OS versions, package names and CVE IDs, never IPs or credentials) go to the cloud.

### Temperature

`LLM_TEMPERATURE` is unset by default, so the provider's default applies. Several reasoning models refuse a custom temperature; only set it for models you know accept it.

### When the model is down

- `classify_intent` falls back to keyword matching.
- `generate_briefing` falls back to a deterministic summary (counts, KEV hosts, top risks, pending plan).
- `handle_question` returns a short "model unavailable" message.

Check the routing with `GET /api/info` (authenticated).

---

## 15. Using the AI Dashboard

`https://<host>/ai/`, HTTP Basic auth with `APP_AUTH_USER` / `APP_AUTH_PASSWORD`.

- **Pending updates**: summary of the latest reports (no host contact).
- **Analyze risk**: KEV/NVD enrichment + scoring + briefing, with a card per host.
- **Plan patches**: builds a plan for the selected target and options, lists the hosts grouped by risk and shows **Approve / Reject**. An approved plan is one Semaphore run over the whole scope with the same options for every host; the groups only show what is urgent. To patch the critical hosts first, plan them separately (pick the host or group as target). Approving asks for confirmation, starts the Semaphore task and polls it until it finishes.
- **Refresh host data**: starts the Check Updates template in Semaphore for the selected target.
- **Email report now**: runs the scheduled analysis and emails it right away. Only shown when email is configured.
- **Package versions**: "which version of nginx is installed?", "¿está openssh-server instalado en ubuntu_servers?" or `openssl*` with a wildcard. The answer is a host, package and version table built from the data (the model only reads the question, it doesn't write the answer), with the hosts where it is not installed and those without data. It comes from the package inventory that Check Updates keeps (`reports/packages/<host>.json`; turned off with `patch_collect_packages: false`). If you ask for the data "right now", "live" or "ahora", the AI starts the **Package Query** template, waits up to `PACKAGE_QUERY_TIMEOUT` seconds (180 by default; at most `REQUEST_WAIT_MAX`, 270, which stays under nginx's 300 s cut) and answers with what the hosts returned; if it doesn't finish in time or the template is missing, it answers from the inventory and says so. It only reads and doesn't go through plan approval. When no package has exactly that name, it shows those that start with it ("python" → `python3`...). Ubuntu and Rocky only; macOS and Windows show up as not checked. Works without an LLM too, with Spanish and English keywords.
- **Capabilities**: playbooks declared with a manifest (section 21). Ask for them in the chat by name or by what they do ("are there new Docker images?", "run the docker check"). Read-only ones run when asked; the ones that change something create a plan with **Approve / Reject**, and the card shows the template, scope and values. When you don't ask to run one, the answer comes from its latest reports.
- Chat: free text. Requests like "patch the web servers, security only, no reboot" produce a plan, never a direct run. The target selector and option checkboxes override what the model extracts.

**Risk overview.** Below the conversation, one row of cards (one per host, highest risk first) that scrolls sideways with the arrows, a swipe or the trackpad, and folds away from its header. Its height doesn't depend on the number of hosts, so the input box always stays on screen. Tapping a card shows the OS, the counts, the report age and the risk factors underneath. Tables in the AI's answers are rendered as tables.

No plan is created when the requested target is not in the inventory (a typo in a host name does not end up as a plan for every host), or when the service sees no hosts in scope. The answer says so in its first line.

Plans expire after `PLAN_TTL_MINUTES` (default 30) and are kept in memory: restarting the service drops pending plans.

### Scheduled report by email

The AI service can run the risk analysis on its own schedule and email the result: a table of every host (risk, security and total updates, report age, KEV, pending reboot) and the AI briefing. In `ai.env`:

```ini
AUTO_ANALYSIS_CRON=30 0,12 * * *     # minute hour day month weekday; empty = no schedule
AUTO_ANALYSIS_TZ=UTC                 # time zone of the cron expression; other zones need the tzdata package
AUTO_ANALYSIS_TARGET=                # Ansible limit; empty = all hosts
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_SECURE=starttls                 # starttls | always (TLS on connect, 465) | never | try
SMTP_USER=
SMTP_PASSWORD=
EMAIL_FROM=Patch Manager <notif@example.com>
EMAIL_TO=ops@example.com             # several, comma-separated
PUBLIC_BASE_URL=https://patch-manager.example.com/ai/   # dashboard link in the email
```

- Schedule the analysis a few minutes after the Check Updates template in Semaphore, so it works on fresh data.
- The subject carries the number of hosts per level and flags KEV CVEs, hosts that missed the latest check (their report is more than an hour older than the newest one) and a newest report older than `AUTO_ANALYSIS_FRESH_HOURS` hours (default 2), which usually means Check Updates did not run.
- With `AUTO_ANALYSIS_CRON` set, the service refuses to start if the email settings are missing or the cron expression, time zone or addresses are invalid; the log says which.
- `GET /api/info` shows the schedule, the next run and the outcome of the last one.
- If uvicorn runs several worker processes, only one of them schedules the analysis (file lock), so the email goes out once.

---

## 16. Slack Integration

1. Create a Slack app with a slash command `/patch` pointing to `https://<host>/ai/api/integrations/slack`. A bot token (`chat:write`) is only needed as a fallback.
2. Configure:

   ```ini
   SLACK_ENABLED=true
   SLACK_SIGNING_SECRET=...
   SLACK_APPROVER_IDS=U0123ABCD,U0456EFGH
   # SLACK_BOT_TOKEN=xoxb-...   (optional)
   ```

Usage:

```
/patch analyze risk on production
/patch plan security patches for ubuntu_servers
/patch approve 3f9c1a2b7d4e
/patch reject 3f9c1a2b7d4e
```

Every request is signature-checked (5-minute window). The endpoint answers within Slack's 3-second limit and posts the result later through the command's `response_url`. Only users in `SLACK_APPROVER_IDS` can approve or reject. With `SLACK_USER_IDS`, only those users (and the approvers) can use `/patch`; empty, anyone in the workspace who has the command can read the fleet and run read-only checks.

---

## 17. Microsoft Teams Integration

Office 365 connector webhooks (`outlook.office.com/webhook/...`) stopped working in May 2026.

**Notifications**: in the channel, Workflows → "Post to a channel when a webhook request is received". Copy the URL into `TEAMS_WEBHOOK_URL`. The service posts Adaptive Cards in the format that template expects.

**@mentions into the app (optional)**: create an Outgoing Webhook pointing to `https://<host>/ai/api/integrations/teams` and put its security token in `TEAMS_OUTGOING_SECRET`. Requests are HMAC-verified. With `TEAMS_USER_IDS` (Entra ID object IDs, `aadObjectId`), only those people can talk to the bot. Teams waits only about 5 seconds, so the endpoint acknowledges immediately and the briefing arrives through the Workflows webhook.

```ini
TEAMS_ENABLED=true
TEAMS_WEBHOOK_URL=https://prod-00.westeurope.logic.azure.com/workflows/...
TEAMS_OUTGOING_SECRET=base64-token
```

Plans can't be approved from Teams; use the dashboard or Slack.

---

## 18. How the AI Agent Works

```
START → load_inventory → classify_intent ─┬─ analyze_risk / generate_report → enrich_cves → score_risks → generate_briefing → END
                                          ├─ apply_patches → enrich_cves → score_risks → build_patch_plan → generate_briefing → END
                                          ├─ check_updates → score_risks → generate_briefing → END
                                          ├─ status → fetch_task_status → generate_briefing → END
                                          ├─ package_query → query_packages → END
                                          ├─ capability → run_capability → END
                                          └─ ask_question → handle_question → END
```

| Node | What it does | LLM |
|------|--------------|-----|
| `load_inventory` | parses `inventory/hosts.yml` (nested groups, `!vault` values) and merges the per-host reports | no |
| `classify_intent` | action + target + options; target validated against the inventory | yes, keyword fallback |
| `enrich_cves` | KEV + NVD for the CVE IDs hosts reported; recent critical CVEs per OS family as context | no |
| `score_risks` | 0-100 score per host (section 19) | no |
| `build_patch_plan` | scope + options + hosts grouped by risk, registered as a pending plan | no |
| `fetch_task_status` | last Semaphore tasks | no |
| `query_packages` | versions of a package per host, from the inventory or a live query | no |
| `run_capability` | manifest-declared capabilities: runs the template, creates a plan or summarises its reports | yes, for the summary, with a fallback that shows the data |
| `generate_briefing` | markdown briefing | yes, template fallback |
| `handle_question` | Q&A with inventory context | yes |

Execution is not a node. `POST /api/plans/{id}/approve` (or `/patch approve` in Slack) calls Semaphore with the parameters stored in the plan.

`classify_intent` gets the list of loaded capabilities (name, description, whether they change anything, group and parameters) and can pick the `capability` action. Those with `include_in_analysis: true` add their reports to the `generate_briefing` prompt in **Analyze risk** and in the scheduled analysis.

Without a model, the intent is decided by keywords, in English and Spanish ("actualiza Bluma", "¿qué actualizaciones hay pendientes?", "solo los parches de seguridad", "sin reiniciar"). Read-only questions ("list pending patches", "which hosts have updates available") are recognised before the bare word "patch" or "parche", so they don't turn into a plan, and a negated verb ("don't install, just tell me the risk", "no actualices") is not a request.

Targets that come from the model are validated as Ansible `--limit` expressions against the inventory (known hosts and groups, `!`/`&` prefixes, `*` wildcards). Anything else is dropped with a warning: read-only actions carry on with all hosts, and a patch request gets no plan. The host list of a plan is computed in the same order Ansible uses (plain patterns, then `&`, then `!`).

---

## 19. Risk Analysis and CVE Data

### Where the data comes from

| Source | What it gives |
|--------|---------------|
| `reports/hosts/<host>.json` (Check Updates) | pending updates, security updates, CVE IDs (Rocky advisories; on Ubuntu, Canonical's OVAL data), reboot pending, report age |
| Canonical OVAL data (controller) | on Ubuntu: CVEs fixed by the pending updates and the running kernel, Pro-only CVEs and package CVEs with no fix yet |
| `reports/packages/<host>.json` (Check Updates) | installed packages and their versions (Ubuntu and Rocky), for version questions; not part of the score |
| `inventory/hosts.yml` | `patch_criticality: high/medium/low` per host |
| CISA KEV | whether a reported CVE is known to be exploited in the wild |
| NIST NVD 2.0 | CVSS score for each reported CVE ID; recent critical CVEs per OS family as context |

Keyword search hits from NVD are **not** attached to hosts: a CVE that mentions "Windows" says nothing about whether a given machine is missing its fix. Only CVE IDs a host reported through its own package metadata count towards its score.

NVD allows 5 requests per 30 seconds without a key and 50 with one ([free key](https://nvd.nist.gov/developers/request-an-api-key)). Lookups are cached (24 h), throttled, capped by `NVD_LOOKUP_LIMIT` and by `NVD_LOOKUP_BUDGET_SECONDS`, KEV hits first and then the highest Canonical priority.

### Ubuntu CVEs (Canonical OVAL data)

At the end of Check Updates the controller runs `playbooks/files/ubuntu_oval_cves.py` once for every Ubuntu host in the run. It checks the installed package list (`reports/packages/<host>.json`) and the running kernel against the OVAL files Canonical publishes at `security-metadata.canonical.com`:

- **USN OVAL** (0.6 to 2 MB per release): security notices with the version that fixes them. A notice counts when an installed package is older than that version, or the running kernel is older than the fixed one. Its CVEs go into `cves`. Those fixed only with Ubuntu Pro (`esm` versions) go into `cves_pro_only`.
- **CVE OVAL** (5 to 14 MB per release, with `patch_ubuntu_unfixed_cves`): CVEs of installed packages that have no fixed version. The kernel is left out, since its unfixed CVEs run to hundreds per flavour and would show up in every report. The report keeps the count per priority in `unfixed_cve_counts`, the critical and high ones with their package in `unfixed_cves_top`, and every id in `unfixed_cves` for the KEV check.

Each file is downloaded only when it changed and kept compiled in `patch_oval_cache_dir` (`reports/oval-cache` by default). If the download fails, the cached copy is used and the report gets `cve_data_warning`; with no copy, it gets `cve_error`. Each request has `patch_oval_timeout` seconds (30, DNS lookup included) and all of them `patch_oval_budget` (180); past that the cached copy is used as well. How long each file took is in `oval_request_seconds` in each host's report. Check Updates never fails because of it. Only the package list written in the same run is used: if the one on disk is older (with `patch_collect_packages: false`), the report gets `cve_error`. To turn it off, `patch_ubuntu_cves: false`; to skip the CVE OVAL, `patch_ubuntu_unfixed_cves: false`.

Worth knowing:

- **Kernel**: what counts is the running kernel, not the installed one. A fixed kernel waiting for a reboot still adds its CVEs until the host reboots. It is only checked on hosts that have that kernel's `linux-image` installed. An LXD container sees its host's kernel in `uname`, and those CVEs go to the LXD host, not to each container. If the running kernel is from a series the release's OVAL data doesn't know, the host gets the factor "Running kernel not covered by Canonical's CVE data" instead of being called clean.
- **Delay**: the OVAL data is not real time; each file carries the time Canonical generated it (`cve_data_at`). An update published later shows up in `security_without_notice` until a newer file arrives. Updates from the security pocket that fix no CVE, such as `tzdata` or some `-dev` packages, show up there too.
- **Severity**: when the NVD has no score for an Ubuntu CVE, the score uses the lowest CVSS of the band for Canonical's priority: critical 9.0, high 7.0, medium 4.0, low 0.1.
- **Ubuntu Pro**: CVEs in `cves_pro_only` can't be fixed with `apt` without a subscription. They show up as a factor, marked "(not scored)" when none is in KEV, and in the notes; they only raise the score when one is in KEV.
- **No fix yet**: not part of the risk score, since patching doesn't remove them. The briefing gives them a section, KEV ones first. Medium and low ones only appear as counts.

### Score

| Factor | Weight | Input |
|--------|--------|-------|
| Pending security updates | 30% | 20 points each, max 100 |
| Known exploited (KEV) | 25% | 100 if any reported CVE is in KEV |
| Highest CVSS | 15% | max CVSS × 10 |
| Criticality | 15% | high 100, medium 50, low 15 |
| Update backlog | 10% | 4 points per pending update, max 100 |
| Reboot pending | 5% | 100 if a reboot is pending |

A KEV hit puts the host at 80 (CRITICAL) at least, also when the fix needs Ubuntu Pro. A KEV CVE with no fix doesn't change the score, but it comes first in the factors and in the section on CVEs with no fix. Hosts with no report or a report older than `REPORT_MAX_AGE_HOURS` are flagged in their risk factors.

| Score | Level |
|-------|-------|
| 80-100 | CRITICAL |
| 60-79 | HIGH |
| 40-59 | MEDIUM |
| 0-39 | LOW |

A plan lists its hosts under these four levels.

---

## 20. AI API Reference

All endpoints except `/api/health` and the webhooks need HTTP Basic or `Authorization: Bearer <APP_API_TOKEN>`. POST requests authenticated with Basic must send `X-Requested-With: patch-ai`.

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/chat` | `{"message", "target_hosts", "options", "history"}` |
| POST | `/api/action/check-updates` | summary of latest reports |
| POST | `/api/action/analyze-risk` | risk analysis |
| POST | `/api/action/plan-patches` | build a plan (nothing runs until it is approved) |
| POST | `/api/action/run-check` | start the Check Updates template |
| POST | `/api/action/email-report` | analyse and email the report now (409 when email is not configured, 502 when sending fails) |
| GET | `/api/plans`, `/api/plans/{id}` | list / show plans |
| POST | `/api/plans/{id}/approve` | run the plan through Semaphore |
| POST | `/api/plans/{id}/reject` | reject |
| GET | `/api/tasks/{task_id}` | Semaphore task status |
| GET | `/api/inventory` | groups and hosts |
| GET | `/api/info` | model routing, integrations, scheduled report status, loaded capabilities |
| GET | `/api/capabilities` | loaded capabilities and rejected manifests, with the reason |
| POST | `/api/capabilities/reload` | read `CAPABILITIES_PATH` again |
| GET | `/api/health` | liveness, no details |
| POST | `/api/integrations/slack`, `/api/integrations/teams` | webhooks (signature/HMAC verified) |

Action endpoints take `{"target_hosts": "ubuntu_servers", "security_only": true, "dry_run": false, "no_reboot": false}`.

```bash
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target_hosts":"production","security_only":true}' \
  https://patch-manager.example.com/ai/api/action/plan-patches
```

Swagger UI at `/docs` when `APP_ENABLE_DOCS=true` (authenticated).

---

## 21. Custom Recipes

### Updating Docker Compose containers

`playbooks/docker_update.yml` updates the Docker Compose projects of the hosts in the `docker_hosts` group. Each host lists the directories that hold a compose file:

```yaml
# inventory/hosts.yml (the hosts stay in their OS group too)
docker_hosts:
  hosts:
    photos-01:
      docker_compose_projects: [/root/immich]
      docker_wait_retries: 40          # slow start: 40 x 15 s = 10 min
    joplin-01:
      docker_compose_projects: [/root/joplin, /root/freshrss]
```

For every project it:

1. Validates the compose file (it also fails when the directory doesn't exist).
2. Runs `docker compose pull` and compares image ids before and after to know what changed.
3. Runs `docker compose up -d`: only containers whose image changed are recreated, and any that were stopped are started.
4. Waits until every container is `running` and, if it has a healthcheck, `healthy`.
5. Looks again after `docker_settle_seconds` (20 s): still the same, and none restarted in between. That way a container without a healthcheck that crashes and restarts in a loop isn't taken as fine just because it was `running` at the first look.

`up -d` also starts any services of the project that were stopped and applies changes you made to the compose file or its `.env`. If a project uses a file with another name (`docker-compose.prod.yml`), set `COMPOSE_FILE` in its `.env`.

A project that doesn't get there is recorded as `FAILED` and left as it is, with no rollback to the previous image. The playbook moves on to the next project and the host ends red. The images the run replaced are only removed on hosts where everything went well, so the previous one is still there if you want to roll back by hand. Other dangling images on the host are left alone. Before starting it makes sure the `docker` service is running and enabled.

```bash
ansible-playbook playbooks/docker_update.yml                          # every host in docker_hosts
ansible-playbook playbooks/docker_update.yml --limit photos-01
ansible-playbook playbooks/docker_update.yml -e docker_pull_only=true # download, don't restart
ansible-playbook playbooks/docker_update.yml --check                  # current state only
```

| Variable | Default | Purpose |
|----------|---------|---------|
| `docker_compose_projects` | `[]` | project directories on the host |
| `docker_wait_retries` / `docker_wait_delay` | `20` / `15` | how long to wait for everything to be healthy (tries and seconds) |
| `docker_settle_seconds` | `20` | second look after that long (`0` turns it off) |
| `docker_ignore_services` | `[]` | services allowed to be stopped (one-shot jobs) |
| `docker_prune_dangling` | `true` | remove the images the run replaced when everything went well |
| `docker_service_name` / `docker_manage_service` | `docker` / `true` | service name (snap Docker: `snap.docker.dockerd`) or leave it alone |

The result goes to `reports/docker-runs/<host>.json`: updated images, the state of each container and, on failure, the reason. In Semaphore, create a template with `playbooks/docker_update.yml` and the same inventory. It can be scheduled like the others. For the AI to propose it as a plan with approval ("update the docker of joplin"), install the manifest `config/capabilities.d.example/docker_update.yml` and name the template "Docker Update", with the option to override the limit; without it the AI only knows `docker_check` and says it can't update images.

Requires Docker Compose v2 (`docker compose`, not `docker-compose`); tested with Compose 5.7. The pull follows the tags in the compose file: if an application uses a moving tag such as `latest` or `release`, an update can jump a major version. For applications with a database (Immich, for instance), pin the version in the compose file or its `.env` and raise it yourself after reading the release notes, or run `docker_pull_only=true` first.

### Checking for newer images

`playbooks/docker_check.yml` tells which projects in `docker_hosts` have a newer image in their registry without pulling or restarting anything: it compares the digest of each local image with the registry's using `docker buildx imagetools`. It checks the same `docker_compose_projects` as `docker_update.yml` and writes `reports/docker-checks/<host>.json` with the state of each image:

| State | Meaning |
|-------|---------|
| `ok` | the local image is the latest for its tag |
| `update` | the registry has a newer image for that tag |
| `pinned` | pinned with `@sha256` in the compose file; not checked |
| `local` | no registry digest |
| `error` | could not be checked; the host ends red |

```bash
ansible-playbook playbooks/docker_check.yml
ansible-playbook playbooks/docker_check.yml --limit photos-01
```

It needs the buildx plugin on the hosts (package `docker-buildx-plugin`). A locally built image that is in no registry is reported as `error`. With the example manifest in the next subsection, the AI can run it and its results go into the scheduled analysis.

### Capabilities: new playbooks for the AI without code changes

Since 1.1.0 the AI can use playbooks it doesn't know in advance. Each one is declared by a YAML manifest in `CAPABILITIES_PATH` (`/etc/patch-manager/capabilities.d` by default). A person writes the manifest, and it is the contract: the AI only picks which capability to use, the target and its parameter values, and all of that is validated against the manifest.

To add one:

1. Write the playbook. If you want the AI to read its results, have it write one JSON file per host under `REPORTS_PATH`, as `docker_check.yml` does with `docker-checks/<host>.json`. If an answer may need a total (packages, lines, updates), put it in the JSON already counted: the model doesn't count on its own.
2. Create the template in Semaphore. If the manifest has `limit_group`, enable the limit override option in the template.
3. Copy the manifest with the right owner and permissions:

   ```bash
   sudo install -o root -g patchai -m 0640 docker_check.yml /etc/patch-manager/capabilities.d/
   ```

4. Reload with `POST /api/capabilities/reload` or by restarting `patch-ai`. `GET /api/capabilities` lists the loaded and rejected ones, with the reason.

The manifest (the commented example is in `config/capabilities.d.example/docker_check.yml`):

```yaml
name: docker_check              # unique name: lowercase letters, digits and _
description: >-                 # goes into the AI prompt: short and precise
  Checks which Docker Compose projects on the docker hosts have a newer image.
template: Docker Check          # exact name of the Semaphore template
risk: read_only                 # read_only | changes
limit_group: docker_hosts       # group it may target; required with changes
params: {}                      # extra vars the AI may set (see below)
run:
  wait: true                    # read-only: wait and answer from the new reports
  timeout: 300                  # seconds, 10 to 3600 (a request stops waiting at REQUEST_WAIT_MAX, 270)
  on_request: false             # read-only: true = runs on any request
reports:
  path: docker-checks/{host}.json   # relative to REPORTS_PATH, with {host}
  max_age_hours: 192            # older is marked "stale"
  max_bytes: 65536              # bigger files are skipped
include_in_analysis: true       # goes into the scheduled analysis and Analyze risk
keywords: [docker, containers]  # to pick it when there is no LLM
```

What the AI does with it:

| Request | `read_only` | `changes` |
|---------|-------------|-----------|
| "how are the dockers?" | answers from the latest reports; with `run.on_request: true`, runs it and answers from the new ones | answers from the latest reports |
| "run the docker check" | runs the template right away; with `wait: true` it answers from the reports just written, with `wait: false` it gives the task number | creates a plan; nothing runs until somebody approves it |

A capability plan is approved like a patch plan: dashboard, API or `/patch approve` in Slack. On approval the manifest is read again, and if it was removed or its template, group or parameters changed, the plan fails and has to be requested again.

**Parameters.**

```yaml
params:
  depth:   {type: int, min: 1, max: 5, default: 2, description: levels to check}
  mode:    {type: enum, values: [fast, full]}
  verbose: {type: bool, default: false}
  version: {type: string, pattern: '[0-9]+(\.[0-9]+){0,2}'}
```

- `default` is sent even when the AI doesn't mention it.
- `required: true`: when the value is missing the request is refused without calling Semaphore. Not combined with `default`.
- `string` needs a `pattern`, which must match the whole value. There is no free text. Patterns are compiled with RE2 (`google-re2`), which matches in linear time, so no pattern can block the service. RE2 has no backreferences (`\1`) or lookarounds (`(?=`): those patterns are refused at load time, as is one over 200 characters or with a quantified group repeated without a bound (`(a+)+`). Without `google-re2` installed only simple patterns are accepted (no repeated group with a quantifier or `|` inside, at most six quantifiers) and the log says so with `re2_missing`.
- No value may contain `{{`, `{%` or `{#`, whatever the pattern allows: Ansible renders those templates on the controller when the variable is used, before the playbook can validate it.
- A parameter that is not in the manifest is dropped with a warning; an invalid value stops the run.
- Names starting with `ansible_` and Ansible magic variables (`hostvars`, `groups`, `playbook_dir`...) are refused when the manifest is loaded.
- What the playbook does with those values is up to the playbook: if one ends up in a command, validate it there too.

**On-demand queries.** For capabilities like "tell me the disk space on Bluma", whose last report may be from another query, set `run.on_request: true`: any request runs it. Without it, a question ("are there new images?") is answered from the latest reports and only "run it" runs it.

**Target.** With `limit_group`, the AI can limit the run to hosts or subgroups of that group, and a target with any host outside it is refused. When no target is asked for, the group itself is sent as the limit. Without `limit_group` no limit is sent and the template runs on its own hosts; capabilities with `risk: changes` must have `limit_group`, so the plan says which hosts it touches.

**Rejected manifests.** A manifest is not loaded, and shows up in `GET /api/capabilities` with the reason, when it doesn't match the schema, when the file or the directory is writable by group or others, when it is a symlink, or when its owner is neither root nor the service user. That way the service can't add capabilities to itself. In Docker, mount the directory into the AI container (commented line in `docker/docker-compose.yml`) with root-owned files. With several uvicorn workers, `reload` only reloads the worker that handles the request; restart the service in that case.

### Updating ISPConfig

Two playbooks for the hosts in the group `ispconfig_servers` (still in `ubuntu_servers` too):

- `playbooks/ispconfig_check.yml` compares `ISPC_APP_VERSION` with the version file the ISPConfig updater itself reads (`https://www.ispconfig.org/downloads/ispconfig3_version.txt`) and writes `reports/ispconfig-checks/<host>.json` with `installed`, `latest`, `state` (`older`, `same` or `newer`) and `update_available`. It changes nothing.
- `playbooks/ispconfig_update.yml` updates, one host at a time:

1. Reads the state of the web stack: Apache, nginx, MariaDB/MySQL active, how many `php*-fpm` run, the HTTP code of the panel and of each `ServerName` in `sites-enabled` (with `curl --resolve` against 127.0.0.1).
2. Downloads the tar.gz of the published version and prepares the answers file. Nothing has changed so far: a failure here leaves nothing to restore.
3. Takes an LXD snapshot when the host has `lxd_host` (below).
4. Runs `php -q update.php --autoinstall=<file>`, with a time limit of `ispconfig_update_timeout` seconds (1800 by default).
5. Checks that the new version is installed and that what worked before still does: a systemd unit that fails and didn't before, a service that was active and no longer is, no php-fpm where there was one, or the panel or a site that answered without a 5xx and now gives a 5xx or nothing. If something is wrong, it waits `post_recheck_delay` seconds (60) and looks again before calling it broken, so a service still starting is no reason to restore. Sites are requested from 127.0.0.1 following redirects, so one that sends everything to https is checked over https too. A site that already failed before doesn't count.
6. If anything fails after the snapshot, restores it.

If a host fails, the run stops there and doesn't go on with the others.

The result goes to `reports/ispconfig-runs/<host>.json` (`updated`, `current`, `check_only`, `refused`, `failed`, `error`), with the end of the updater output and whether it was restored.

**The answers.** By default they are those of the interactive updater (`ispconfig_update.sh`) when you press Enter at every prompt: backup yes, reconfigure permissions in the master database no, reconfigure services yes, same panel port, no new panel certificate, reconfigure crontab yes. To change some, set `ispconfig_update_answers` in the inventory with just those keys (e.g. `{reconfigure_services: false}`): they are merged over the defaults. The file is built on the host from the sample that comes in the tar.gz itself (`docs/autoinstall_samples/autoinstall.ini.sample`): every key of the sample, each yes/no spelled as the sample spells it (`yes`/`no` or `y`/`n`), and an answer for a key the sample doesn't have stops the run. That is on purpose: with a missing key or a value it doesn't expect, `update.php` waits for an answer that never comes (ISPConfig issue 6601). The MariaDB root password goes as `default`, so `update.php` reads it from `server/lib/mysql_clientdb.conf` and it never leaves the host. A value with `;`, `#`, quotes, `=`, brackets or leading/trailing spaces is refused, because it would change the line in the file. The file is not written to the task output (Semaphore keeps it), in case an answer holds a password.

**Integrity.** We found no checksums published by ISPConfig, so the first download of each version pins its sha256 in `reports/ispconfig-sha256.json` and later ones, on any host, must match (turn it off with `ispconfig_sha256_pin: false`). If the file changes on ispconfig.org between two hosts or two runs, the update stops. You can give a version's checksum yourself after checking it (`ispconfig_sha256: {"3.3.3p2": "<sha256>"}`), which wins over the pinned one; with `ispconfig_require_sha256: true` a version with no sum, given or pinned, is not installed. The report has `sha256` and `sha256_source` (`ispconfig_sha256`, `pinned` or `none` for a first download).

```bash
ansible-playbook playbooks/ispconfig_check.yml
ansible-playbook playbooks/ispconfig_update.yml --limit web-01
ansible-playbook playbooks/ispconfig_update.yml --limit web-01 -e ispconfig_force=true   # reinstall the same version
ansible-playbook playbooks/ispconfig_update.yml --check                                 # versions only
```

With an ISPConfig newer than the published one (a development version) it refuses to update. In a multiserver setup the master goes first: run it with `--limit`.

### Moving to a new Ubuntu release

Check Updates asks each Ubuntu host with `do-release-upgrade --check-dist-upgrade-only` which release it can move to and puts it in the report as `release_upgrade_to` (e.g. `26.04.1 LTS`), or `release_check_error` when it couldn't tell. It follows each host's `/etc/update-manager/release-upgrades` (`Prompt=lts` on an LTS server). From one LTS to the next it is only offered once the first point release (the `.1`) is out. It doesn't count in the risk score; the AI mentions it and the email shows it in the notes. Turn it off with `patch_release_check: false`.

`playbooks/release_upgrade.yml` makes the move, one host at a time and one jump per run (22.04 to 26.04 is two runs):

1. Refuses when the host is blocked (below) or the offer isn't an LTS (`patch_release_upgrade_interim: true` to allow it).
2. Installs the pending updates of the current release and reboots if needed, as `do-release-upgrade` requires.
3. Notes the systemd units that already failed and the state of the web stack. Units in `patch_ignored_failed_units` don't count; by default `console-getty.service`, the container's console login, which failed on a freshly upgraded 26.04 while nothing else did.
4. LXD snapshot.
5. `do-release-upgrade -f DistUpgradeViewNonInteractive`, with a time limit of `patch_release_upgrade_timeout` seconds (7200 by default).
6. Reboots and checks that the offered release is running.
7. On hosts in `ispconfig_servers`, reinstalls ISPConfig reconfiguring the services, as a new release needs.
8. Checks that no new unit fails and that the web stack answers as before; if not, looks again `post_recheck_delay` seconds later (60).
9. If anything fails, keeps the end of `/var/log/dist-upgrade/main.log` in the report and restores the snapshot.

Third-party repositories are disabled by `do-release-upgrade`, as always. The report (`reports/release-upgrades/<host>.json`) lists in `disabled_sources` the ones it marked as disabled in this run (those already disabled before are left out), and they stay so until you turn them back on for the new release.

**Hosts blocked by default:**

| Case | To allow it |
|------|-------------|
| `patch_reboot_blocked: true` (LXD hosts, VMs) | `-e patch_reboot_blocked=false` for that run |
| hosts in `ispconfig_servers` | `patch_release_upgrade_blocked: false` on the host |
| `patch_release_upgrade_blocked: true` | remove it |
| no `lxd_host`: no snapshot to go back to | `patch_release_upgrade_without_snapshot: true` |
| more than one host in the run (`--check` is not affected) | `--limit` to one host, or `patch_release_upgrade_many: true` |

The last one is for approved plans: a plan for a whole group doesn't upgrade all its hosts in a row. With `patch_release_upgrade_many: true` they go one at a time and the run stops at the first one that fails.

On an ISPConfig host the new Ubuntu release brings another PHP. After the move, check the PHP paths in ISPConfig (System > Server Config). If the sites stop answering, the run restores the snapshot.

```bash
ansible-playbook playbooks/release_upgrade.yml --limit web-01 --check   # what it would do, changes nothing
ansible-playbook playbooks/release_upgrade.yml --limit web-01
```

### LXD snapshots

`ispconfig_update.yml` and `release_upgrade.yml` take a snapshot before changing anything when the host has `lxd_host` in the inventory: the inventory name of the LXD host it runs on, which Ansible reaches over SSH with sudo. `lxd_instance` is the container's LXD name when it isn't the inventory name in lowercase.

```yaml
ispconfig_servers:
  hosts:
    web-01:
      lxd_host: lxd-host-01
      lxd_instance: web01
```

The snapshot is named `patchmgr-ispconfig-<date>` or `patchmgr-release-<date>`. If the run fails after the snapshot, the container is stopped by force, put back to the snapshot and started, and whatever was written since the snapshot is lost. If it goes well, the older snapshots of the same kind are deleted and the last one stays. Snapshots with other names are never touched. `lxc` is looked up in `/snap/bin` first. With ZFS, LXD only restores the most recent snapshot (unless `zfs.remove_snapshots`): if another one was taken between the snapshot and the failure (a scheduled one, say), the restore fails and the report says so in `restore_error`.

The three capabilities have example manifests in `config/capabilities.d.example/`: `ispconfig_check` (read-only, goes into the scheduled analysis), `ispconfig_update` and `release_upgrade` (need approval). Semaphore templates: "ISPConfig Check" (schedule it like Check Updates), "ISPConfig Update" and "Release Upgrade", all three with "allow overriding the limit".

### Other playbooks

Add a playbook under `playbooks/` and a template in Semaphore:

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

Per-group behaviour lives in `inventory/group_vars/`. Exclude kernels on Rocky:

```yaml
# inventory/group_vars/rocky_servers.yml
patch_excluded_packages:
  - kernel*
```

On Ubuntu, `patch_excluded_packages` puts packages on dpkg hold and records it in `/var/lib/patch-manager/held-packages` on the host. Take a package off the list and the next run releases it; holds set by hand are never touched. Those left by versions before 1.4.1 are not recorded: release them once with `apt-mark unhold <pkg>`. On Rocky the exclusion is `dnf --exclude` and lasts only for the run.

Use `ansible_facts['...']` in new playbooks; the old injected `ansible_*` fact variables are deprecated since ansible-core 2.20 and this repository disables them in `ansible.cfg`.

---

## 22. Managing the Inventory

- One file: `inventory/hosts.yml`. Group variables: `inventory/group_vars/` (Ansible loads them because they sit next to the inventory file).
- Every managed host goes in exactly one of `ubuntu_servers`, `rocky_servers`, `macos_servers`, `windows_servers` (directly or through child groups). Logical groups like `production` are for `--limit` and appear in the dashboard target list.
- `patch_criticality: high | medium | low` per host feeds the risk score (15%). It is the host's priority in the inventory, not its risk class: a host with `high` can be LOW when nothing is pending.
- `patch_reboot_blocked: true` on a host or group means no playbook reboots it, whatever `patch_reboot_allowed` says, including an approved plan without "Prevent reboots". Use it for LXD or VM hosts (a reboot stops their guests) and for the host that runs Semaphore. To reboot one on purpose: `reboot_if_needed.yml --limit <host> -e patch_reboot_blocked=false`.

  ```yaml
  # inventory/hosts.yml, in addition to its OS group
  no_auto_reboot:
    hosts:
      lxd-host-01:
    vars:
      patch_reboot_blocked: true
  ```

- Precedence: `inventory/group_vars/all.yml` wins over group vars written in `hosts.yml`. That is why `patch_reboot_allowed: false` under a group's `vars:` in `hosts.yml` has no effect; put it in `inventory/group_vars/<group>.yml`. `patch_reboot_blocked` is not defined in `all.yml` and works in both places.
- Since 1.0.3 an approved plan only sends `patch_reboot_allowed` when it is `false` ("Prevent reboots"). Before, it sent `true` and overrode whatever the inventory said.
- Secrets: `ansible-vault encrypt_string`. Inline `!vault` values are fine; the AI service ignores them.

For large or cloud fleets, use a dynamic inventory plugin in Semaphore. The AI service reads the YAML file, so keep at least the OS groups there, or point `INVENTORY_PATH` at an exported copy (`ansible-inventory --list -y > inventory/export.yml`).

---

## 23. Maintenance Windows

```yaml
# inventory/group_vars/all.yml
maintenance_window_enabled: true
maintenance_window_start: "22:00"
maintenance_window_end: "04:00"
maintenance_window_days: [5, 6]   # 0=Monday ... 6=Sunday
```

- Evaluated with the clock of the machine running Ansible (the Semaphore container/host), not the managed hosts.
- Windows that cross midnight work: 22:00-04:00 on day 5 means Saturday 22:00 to Sunday 04:00.
- The check needs no connection to the hosts and runs before any change. Hosts outside the window are dropped from the run.
- Override: `-e maintenance_window_enabled=false`.

---

## 24. Security Notes

- **Dashboard/API auth**: HTTP Basic or bearer token, compared in constant time. Ten failed logins from one address within five minutes get that address a 429 for the rest of the window (in-process brake; add network restrictions in nginx if the dashboard is reachable from untrusted networks). nginx passes the service only the address it sees, never the client's `X-Forwarded-For` header. If another proxy in front does not keep the source address (the LXD proxy device, section 4.1), all clients count as one. The service refuses to start without `APP_AUTH_PASSWORD` (or with a placeholder/short one). `APP_AUTH_DISABLED=true` exists for local development only.
- **CSRF**: browser POSTs must carry `X-Requested-With: patch-ai`, which a cross-site form can't add.
- **Human approval**: the agent can only create plans. Execution uses the stored plan parameters, records who approved it (structlog `audit` logger) and can't be triggered by the LLM. On approval the limit is resolved again against the inventory: if it now covers hosts the plan didn't list (the inventory changed meanwhile), the plan is refused.
- **Input to Ansible**: the limit goes to Semaphore's `limit` field, extra vars to `environment` as JSON, and the limit is validated against the inventory. Nothing from the user or the model is concatenated into a command line. The package name of a live query is validated with the same pattern by the service and by `package_query.yml` (letters, digits, `+ . _ - *`) and reaches `dpkg-query`/`rpm` as an argument, with no shell; package lists are never sent to the LLM.
- **Webhooks**: Slack signatures (with replay window) and Teams HMAC are mandatory when the integration is enabled; disabled integrations return 404.
- **Browser hardening**: strict CSP (`script-src 'self'`, no inline handlers), `X-Frame-Options: DENY`, `nosniff`, `no-store` on API responses. The markdown renderer escapes HTML before formatting.
- **SSH host keys**: `host_key_checking = True` with `StrictHostKeyChecking=accept-new`: first contact is trusted and remembered, a changed key fails the run. Pre-seed `known_hosts` if you want stricter control.
- **Secrets on disk**: `ai.env`, `.env`, `/etc/semaphore/config.json` are 0600/0640. The AI container doesn't get `config/` at all.
- **Reports**: they hold package lists and host names. In the native install directories are 2750 and files 0640, group `patchreports` (`patch_report_dir_mode`, `patch_report_file_mode`); `install.sh` fixes those left by earlier versions. Docker uses the same modes, with the group `PATCH_REPORT_GID` (10010), which patch-ai is given too; `volume-init` fixes those left by earlier versions on every start.
- **Client address in Docker**: patch-ai only takes `X-Forwarded-For` from nginx's fixed address (`PATCH_PROXY_IP`, in a fixed subnet `PATCH_NET_SUBNET`), so another container on `patch-net` can't pick its address to get around the failed-login throttle.
- **LLM privacy**: prompts contain your message, host names, groups, OS versions, update counts and CVE IDs. No IPs, package lists, credentials or keys. Use a local model if host names are sensitive, or use OpenRouter with `data_collection: deny`.
- **AI service email**: the subject only carries counts, no host names. The LLM briefing is escaped before it is turned into HTML. With `SMTP_USER` and `SMTP_SECURE=never` the password travels in clear; the service logs a warning at startup. With `SMTP_SECURE=try` and a user, if the server offers no STARTTLS (or someone in the middle strips the offer) there is no login and the mail fails; the playbooks' emails do the same. Only `never` sends the password in clear, and it has to be asked for.
- **Capabilities**: the model only picks a loaded capability, the target and parameter values. Template, group, report path and allowed parameters come from the manifest, which the service can't write (file and directory owned by root or the service user, not writable by group or others, no symlinks). `ansible_*` and Ansible magic variables are refused, because as extra vars they could change the interpreter or the shell used on the hosts. Reports are read only inside `REPORTS_PATH`, with a size cap, and reach the model as host data, with the instruction to ignore anything that looks like an order. Capabilities that change something only create plans, and the manifest is checked again on approval.
- **Semaphore templates**: looked up by exact name; two templates with the same name are an error, not a coin toss.
- **Semaphore install**: `install.sh` checks the `.deb` SHA-256 against values pinned in the script for the default version; with another `SEMAPHORE_VERSION`, against that release's checksums file (which catches a corrupt download, not a tampered release).
- **Semaphore**: put it behind the same TLS proxy, enable TOTP or OIDC/LDAP, and keep the `SEMAPHORE_ACCESS_KEY_ENCRYPTION` key backed up (it encrypts the key store).

---

## 25. Troubleshooting

**`patch-ai` won't start: "Invalid configuration"**
The log lists the problem: `LLM_DEFAULT` empty, weak `APP_AUTH_PASSWORD`, Slack enabled without signing secret.

**Dashboard says "No recent update reports"**
Run the Check Updates template. Check that reports appear in `/var/lib/patch-manager/reports/hosts/` and that the AI service can read them (`REPORTS_PATH`). In Docker both containers share the `reports` volume; `volume-init` gives it to uid 1001. If the task log shows "Permission denied" writing the report, compare with `docker compose exec semaphore id -u` and adjust the `chown` in `volume-init`.

**Approve fails with "SEMAPHORE_API_TOKEN is not set" / "Template ... not found"**
Set the token; make sure the template names match `SEMAPHORE_TEMPLATE_APPLY` / `SEMAPHORE_TEMPLATE_CHECK` exactly (partial names are no longer accepted since 1.0.3). With several projects set `SEMAPHORE_PROJECT_ID`.

**Semaphore: "cross-origin request blocked" when saving anything**
Semaphore compares the browser's `Origin` with the `Host` header. Behind a port other than 443 (LXD proxy device on 9443, Docker published elsewhere) nginx must pass `Host $http_host`, which keeps the port. The 1.0.3 nginx config does; on an older one, change it in the `location /` block and reload nginx. A reverse proxy in front (another nginx) must pass the original `Host` too.

**`lxc config device add ... listen=tcp:0.0.0.0:8443` says the port is in use**
That's the LXD API. Use another port, e.g. 9443 (section 4.1).

**`ansible: command not found` in the container**
Ansible lives in `/opt/ansible-venv`. Run the 1.0.3 `install.sh` again, which creates the links, or use `/opt/ansible-venv/bin/ansible`.

**"No route to host" from the container to the LXD host**
The container uses macvlan (section 4.1).

**"Missing sudo password" on a host that has the sudoers file**
Run `sudo visudo -c` on that host. If it says `/etc/sudoers.d` belongs to a uid such as 100000, sudo ignores the directory. It happens in LXD containers copied from another host with a different user mapping: some system files keep a shifted uid. Fix the owner of `/etc/sudoers.d` and its contents (`chown root:root`), and look for more (`find / -xdev -uid +99999`) before changing anything in bulk, ideally after taking a snapshot of the container.

**ISPConfig Update ends with "Timeout exceeded"**
`update.php` waited for an answer, nearly always a new question of that version that the answers file doesn't cover. The container was restored if it had `lxd_host`. Run `ispconfig_update.sh` by hand on that host to see the question, and add it to `ispconfig_update_answers` with the key the version's `docs/autoinstall_samples/autoinstall.ini.sample` uses.

**`release_check_error` in the Ubuntu reports**
"could not reach the Ubuntu release list": the host can't reach `changelogs.ubuntu.com` (proxy, firewall). "do-release-upgrade not installed": install `ubuntu-release-upgrader-core`, or set `patch_release_check: false` on that host.

**Approve fails with "does not allow overriding the limit"**
Enable the limit override option in the Apply Patches template (section 5). The service checks this because Semaphore would otherwise run the plan on all hosts.

**A capability doesn't show up or the AI doesn't use it**
`GET /api/capabilities` gives the reason for each rejected manifest: permissions, schema or duplicate name. After changing a file, `POST /api/capabilities/reload`. If the AI doesn't pick it, sharpen the `description` and add `keywords` (used when there is no LLM). If running it answers "does not allow overriding the limit", enable that option in its Semaphore template.

**Variables like `patch_windows_categories` are undefined**
Semaphore is using a static inventory. Use a File inventory pointing at `inventory/hosts.yml` so `inventory/group_vars/` is loaded.

**LLM errors / slow answers**
`journalctl -u patch-ai` (native) or `docker logs patch-manager-ai`. Check `curl http://llm-host:8080/v1/models` from the container. First request after a model swap is slow; raise `LLM_TIMEOUT`. The dashboard keeps working with fallback output meanwhile.

**Analyses take long**
NVD throttling without an API key (6 s per lookup). Add `NVD_API_KEY` or lower `NVD_LOOKUP_LIMIT`. Results are cached for 24 h.

**Host unreachable / host key changed**
`ssh -i key ansible@host`. If the key really changed (reinstall), remove the old entry from the semaphore user's `~/.ssh/known_hosts`.

**Windows: "winrm or requests is not installed"**
Docker: `docker/semaphore/requirements.txt` must be mounted; native: `/opt/ansible-venv/bin/pip install pywinrm`.

**Ubuntu: reports carry `cve_error` or `cve_data_warning`**
The controller can't download Canonical's OVAL data. Check from the container with `curl -sI https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2`. With `cve_data_warning` the last cached copy is in use; with `cve_error` there is none. A host without a package list (`patch_collect_packages: false`) can't get CVEs either.

**Rocky: reboot never detected**
Install `dnf-plugins-core` (provides `dnf needs-restarting`). Without the plugin the playbook treats the dnf error as "no reboot pending".

**macOS: OS updates listed but never installed**
Apple silicon without `patch_macos_update_user`/password (section 8).

**Email not sent**
`EMAIL_ENABLED=true`, SMTP variables visible to the Ansible process (Docker: `config/.env`; native: `/etc/semaphore/semaphore.env`), `community.general` installed.

**The AI report doesn't arrive**
Press **Email report now**: if it fails, the dashboard shows the SMTP server's error (port, TLS, a relay that refuses the sender). `GET /api/info` gives the next run and the outcome of the last one; the `patch-ai` log has `report_email_sent` or `auto_analysis_failed`. With `SMTP_SECURE=starttls` and a server without STARTTLS, sending fails on purpose: use `try` or `never` for an internal relay. With a user and password, `try` also fails without STARTTLS (it won't send the password in clear); only `never` allows it.

**nginx 502**
Upstream not ready yet or crashed: `docker compose logs semaphore patch-ai`, or `systemctl status semaphore patch-ai`.

**Verbose Ansible output**
`ansible-playbook ... -vvv`, or enable "debug" in the Semaphore run dialog.

---

## 26. Development and Tests

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest                         # unit, graph and HTTP tests (fake LLM, mocked Semaphore/NVD/KEV)
ruff check app tests
ansible-lint playbooks inventory
ansible-playbook --syntax-check playbooks/*.yml
```

**Dependencies.** `requirements.txt` has the version ranges; `requirements.lock`, the exact versions the tests pass with (Python 3.12 and 3.13), with each file's hash. `install.sh` and the Dockerfile install from the lock with `pip install --require-hashes`; if the lock doesn't fit the system's Python, `install.sh` warns and uses `requirements.txt`. How to regenerate it after testing newer versions is in the file's header.

Run the service locally:

```bash
cp config/ai.env.example config/ai.env   # set APP_AUTH_PASSWORD, LLM_*
uvicorn app.main:app --reload --port 8501
```
