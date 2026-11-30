# Installation Guide

This guide covers every way to install Cygor and the external tools its modules wrap.

## Prerequisites

- Python 3.10 or higher (Linux x86-64 is tested through 3.15)
- Root/sudo privileges for scanning operations (Nmap raw sockets, Masscan)
- Network access for downloading dependencies
- Build toolchain and Kerberos headers — some dependencies (e.g. `gssapi` for Kerberos/WinRM) compile C extensions at install time:

```bash
# Debian/Ubuntu/Kali:
sudo apt install -y build-essential python3-dev libkrb5-dev
```

## Installation Methods

### Method 1: pipx (recommended)

`pipx` installs Cygor into an isolated venv, avoiding dependency conflicts with system Python.

```bash
# From the branch with the optional Aardwolf dependency
git clone --branch dev https://github.com/tjnull/cygor.git
cd cygor
pipx install .

# Update after pulling latest changes
pipx install --force .
```

RDP screenshot capture uses the optional `aardwolf` package. To install it
alongside Cygor from this checkout, use `pipx install '.[rdp]'` (or
`pipx install --force '.[rdp]'` for an existing installation). Cygor can be
installed without this extra; other screenshot modes do not require it.

Verify:

```bash
cygor --help
```

### Method 2: pip / venv

```bash
python3 -m venv cygor-env
source cygor-env/bin/activate
pip install .                # from a source checkout
```

### Method 3: uv

```bash
uv tool install .            # from a source checkout
```

### Method 4: Docker

See **Docker Deployment Guide** for the full Compose setup.

```bash
docker compose up --build
```

## Post-Installation: External Tools

Cygor wraps proven external tools — install only the ones you need.

### Scanning

| Tool | Purpose | Install |
|---|---|---|
| **Nmap** | Service/version detection (the engine `cygor scan` drives) | `sudo apt install nmap` · `sudo dnf install nmap` · `brew install nmap` |
| **Masscan** | High-speed discovery | `sudo apt install masscan` or build from [robertdavidgraham/masscan](https://github.com/robertdavidgraham/masscan) |
| **Naabu** | Fast TCP discovery | Download from [projectdiscovery/naabu releases](https://github.com/projectdiscovery/naabu/releases); Cygor will also attempt a download on first use |

### Web Content Discovery (`webenum` module)

Only the installed tools run — install any subset.

| Tool | Install |
|---|---|
| **ffuf** | `sudo apt install ffuf` or `go install github.com/ffuf/ffuf/v2@latest` |
| **feroxbuster** | [Cargo / release binaries](https://github.com/epi052/feroxbuster) |
| **gobuster** | `sudo apt install gobuster` or `go install github.com/OJ/gobuster/v3@latest` |
| **dirsearch** | `pipx install dirsearch` (only needed for `--tools all`) |

### Screenshot Capture (`lockon` module)

```bash
# Cygor auto-installs Chromium on first web capture; to pre-install:
python -m playwright install chromium

# If the browser fails to launch, also install its system libraries:
sudo python -m playwright install-deps chromium
```

### Enumeration modules (install per-protocol as needed)

| Module | External tool(s) |
|---|---|
| `smbexplorer` | `smbclient`, `smbmap` (impacket bundled) |
| `nfsexplorer` | `nfs-common` (`showmount`) |
| `rpcexplorer` | `rpcclient`, optionally `polenum` |
| `ldapexplorer` | `ldap-utils` (`ldapsearch`), optionally `ldapdomaindump` |
| `snmpexplorer` | `snmp` (`snmpwalk`, `snmpget`), optionally `onesixtyone` |
| `dnsexplorer` | `dnsutils` (`dig`), optionally `dnsrecon` |
| `ftpexplorer` | (Python stdlib — no external tool) |
| `smtpexplorer` | (Python stdlib — no external tool) |
| `dbprobe` | (Python stdlib — no external tool) |

Modules skip cleanly with a clear message if their tool isn't installed.

## Quick Verification

```bash
cygor --help                       # top-level help
cygor scan --help                  # scanner options
cygor enum --list                  # registered modules
cygor plugin list                  # installed plugins
cygor web start --help             # web UI options
```

## Initialize a Workspace (optional)

Workspaces keep per-engagement results, scan files, and databases isolated.

```bash
# Create a new workspace (placed under ~/.cygor/workspaces/<name>/ by
# default and selected immediately)
cygor workspace create my-engagement

# Or pin it to a custom path
cygor workspace create my-engagement --path /mnt/engagements/acme

# `cygor workspace` with no args lists workspaces (* marks active)
cygor workspace
```

## Test the Install

```bash
# Tiny scan on localhost (requires sudo)
sudo cygor scan -i lo --ips 127.0.0.1 --discover naabu --scan-type top-ports

# Start the web UI
cygor web start
# → http://127.0.0.1:8000
```

## Troubleshooting

### `aardwolf` fails to build (`can't find Rust compiler`)

The `v1.1.0` tag requires `aardwolf` for all source installs. The `dev`
branch makes it optional so it is only needed for native RDP screenshots.
To install from a fresh checkout with the fix:

```bash
git clone --branch dev https://github.com/tjnull/cygor.git cygor-dev
cd cygor-dev
pipx install --force .
```

If you need RDP screenshots, install the RDP extra:

```bash
pipx install --force '.[rdp]'
```

On CPython 3.11 and newer, the extra selects `aardwolf` 0.2.17, which has a
Linux x86-64 wheel for glibc 2.28 and newer. On CPython 3.10, the extra can
use the older 0.2.13 wheel where available. Platforms without a matching
wheel need Rust to compile Aardwolf:

```bash
python3 --version
uname -m
sudo apt install -y rustc cargo
pipx install --force '.[rdp]'
```

### Permission errors during scans
Nmap/Masscan need raw-socket privileges:

```bash
sudo -v
which nmap masscan
# Optional: grant capabilities so cygor scan no longer needs sudo
cygor setup-privileges
```

### Python version
Cygor requires Python ≥ 3.10:

```bash
python3 --version
```

If your system Python is older, install a newer one (e.g. `pyenv install 3.12`) and reinstall Cygor against it.

### Dependency conflicts
Use `pipx` (isolated venv). If you need a third-party Python package available to Cygor (e.g. an extra dependency for a plugin):

```bash
pipx inject cygor <package>
```

### Lockon screenshots fail
If `lockon web` produces broken screenshots, the Playwright browser likely isn't installed:

```bash
python -m playwright install chromium
sudo python -m playwright install-deps chromium
```

For RDP, the `[rdp]` extra provides the headless Aardwolf backend. If it
is missing or cannot get a frame, LockOn can use the FreeRDP X11 client with
`Xvfb`. The fallback runs on a temporary display and does not need a desktop
session. Linux AMD64 CI exercises Aardwolf against a FreeRDP server and the
external FreeRDP client against XRDP. Windows RDP is a separate server target
for the live capture check. Aardwolf 0.2.17 on Linux ARM64 requires a source
build. The X11 fallback requires `Xvfb` and `xfreerdp` or `xfreerdp3` on PATH.

### Database
Cygor auto-detects PostgreSQL; if not available it falls back to SQLite. No setup needed for SQLite. For PostgreSQL details see the **Docker Deployment Guide** (Compose ships one) or the README.

The release checks exercise upgrades from Cygor 1.1.0 for SQLite and
PostgreSQL, including persisted hosts, notes, and schedules. MariaDB is
checked with a fresh schema and a read/write round trip. SQL Server and Oracle
are preview backends and require a live schema and read/write check on the
target server before use with production data.

### Platform coverage

The release pipeline builds and checks Linux AMD64 and ARM64 `.deb`, `.rpm`,
tarballs, and Docker images, and checks the Windows x64 executable. macOS ARM64
has source-install and web smoke coverage. It does not have a packaged release.
Windows runs the web server in the foreground. `--daemon` and systemd service
management require a compatible Unix host.
The Windows executable uses native SSPI for SPNEGO and does not require a
separate MIT Kerberos for Windows installation.

## Next Steps

Once installed, see:

- **[Setting Up Workspaces](Setting-Up-Workspaces.md)** — keep engagements isolated
- **[Enumeration Modules](Enumeration-Modules.md)** — the 11 built-in modules
- **[Plugin Development](Plugin-Development.md)** — write your own modules
