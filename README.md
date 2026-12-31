# Oracle Panel

A small, dependency-free web panel for a single Docker host: server
monitoring plus a Compose deploy layer that never gets in the way of manual
CLI deploys. One Python 3 file, standard library only, no build step.

Anyone running Docker Compose projects on a VPS can use it. It was built
for a free-tier ARM VM, so it stays light: background samplers keep an
in-memory cache and the UI switches views instantly from memory.

## Features

- **Dashboard**: storage breakdown (system, Docker images, volumes,
  container layers, build cache, free), memory & swap with
  used/available/cached/buffers, CPU with per-core usage and load average,
  network throughput and totals, container summary, projects summary with
  service status and last deployment, and an API monitoring overview with
  hourly uptime bars.
- **API Monitors & Public Status Page**: Uptime Kuma-style HTTP/HTTPS
  monitoring stored in SQLite (`~/srv/panel-data/monitors.db`). Add, edit,
  pause/resume, delete, and run on-demand checks with custom methods,
  expected status code ranges, keyword matching, headers, request bodies,
  and TLS/redirect options. Each monitor renders CPU Health-style hourly
  uptime bars with interactive tooltips, day filtering (`24h`, `Today`,
  `Yesterday`, `3d`, `7d`, `30d`, plus a date picker), latency sparklines,
  and recent incidents. Publish selected monitors on the unauthenticated
  public status page at `/status` (backed by `/api/public/status`), or on
  an optional read-only listener via `PANEL_PUBLIC_PORT`.
- **Time-series charts with peaks**: CPU, memory/swap, network
  download/upload, and disk usage are graphed with flat tinted fills, a
  marked peak dot, and min/avg/peak captions. A 5m/15m/1h range
  selector slices the cached series locally; hover any chart for a
  crosshair tooltip with time and value. History is kept in memory
  (host/network/containers 1 hour, storage 24 hours) and served from
  `GET /api/history?range=5m|15m|1h` with per-series min/avg/peak.
- **Containers**: every container with state/health, CPU, RAM used vs
  limit, ports, created time, and per-container CPU/RAM sparkline charts
  with peak labels; search filter; start/stop/restart; logs.
- **Projects**: Compose projects auto-discovered under `~/srv`
  (`compose.yaml`, `compose.yml`, `docker-compose.yaml`, `docker-compose.yml`,
  up to 3 levels deep). Create new project directories with a Compose
  editor, clone a Git repository directly into `~/srv`, edit existing
  Compose files with `docker compose config -q` validation, optionally
  write a mode-600 `.env` (write-only, never displayed), and deploy with
  `docker compose pull && docker compose up -d` (or `git pull --ff-only`
  plus redeploy for Git projects). Compose files on disk stay the source
  of truth.
- **Deployments**: history from the panel audit log, newest first.
- **Logs**: pick a container, tail 100 to 1000 lines, auto-refresh, copy,
  download.
- **Settings**: panel and server info, read-only.
- **Light and dark mode**: toggle in the sidebar, stored per browser,
  follows your system preference on first visit.
- **Confirmation before consequential actions**: project redeploy and
  down, container stop and restart open a modal showing the target and
  the exact command that will run. Start and Up stay one-click.
- **Mobile layout**: on phones the sidebar becomes a bottom navigation
  bar with safe-area padding, cards stack in one column, tap targets are
  at least 44px, and modals become bottom sheets. Server info, theme,
  and sign out live in Settings.
- **Fast view switching**: host metrics sample every 2s, containers every
  5s, projects every 15s, storage every 60s, all in background threads.
  API responses serve the cache instantly with `updated_at`/`stale`
  metadata; the frontend renders from memory and refreshes behind you.

## Security: read this first

> **This panel controls Docker, which is root-equivalent on the host.**
> Anyone who can sign in can start/stop containers and redeploy projects.

- Bind it to **127.0.0.1 or a private VPN/Tailscale address only**. The
  installer refuses `0.0.0.0` and offers your Tailscale IP when detected.
  Never expose it to the public internet.
- Use a **strong admin password** (12+ characters enforced; stored only as
  a PBKDF2 hash in `/etc/oracle-panel.env`, mode 600).
- Sessions are HMAC-signed, HttpOnly, SameSite=Strict cookies; all actions
  require a CSRF token; login attempts are rate-limited; every action is
  written to the audit log (`~/srv/panel-data/audit.log`).
- The panel never displays `.env` file contents.

## Install

Requirements: Linux with systemd, Python 3, Docker, and a user in the
`docker` group. Compose projects are expected under `~/srv/<name>/`.

```bash
git clone https://github.com/Eka-Raharjo-Labs/oracle-panel.git ~/srv/panel
sudo bash ~/srv/panel/install-panel-oracle-batam-1.sh
```

The installer prompts for an admin password, detects your Tailscale IP and
offers to bind to it (otherwise localhost), writes the systemd unit, starts
the service, and verifies the health endpoint. Then open
`http://<bind-address>:8080` from your private network.

Non-default user or bind address:

```bash
sudo PANEL_USER=alice PANEL_BIND=100.x.y.z bash ~/srv/panel/install-panel-oracle-batam-1.sh
```

## Update

```bash
cd ~/srv/panel && ./update.sh
```

That pulls fast-forward only, syntax-checks, restarts the service, and
verifies health. Plain `git pull` plus `sudo systemctl restart
oracle-panel` works too. Audit data lives outside the checkout
(`~/srv/panel-data/`), so updates never conflict with runtime files.
Upgrading from v1: the installer migrates the old in-checkout audit log and
rewrites the audit path in `/etc/oracle-panel.env` automatically.

## Configuration

Environment variables, normally in `/etc/oracle-panel.env`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PANEL_BIND` | `127.0.0.1` | Bind address. Set to your Tailscale/VPN IP. |
| `PANEL_PORT` | `8080` | Bind port. |
| `PANEL_PASSWORD_HASH` | none | PBKDF2 hash (required). |
| `PANEL_SESSION_SECRET` | none | Session signing secret (required). |
| `PANEL_SRV_DIR` | `~/srv` | Compose projects root. |
| `PANEL_AUDIT_LOG` | `~/srv/panel-data/audit.log` | Audit log path. |
| `PANEL_MONITORS_DB` | `~/srv/panel-data/monitors.db` | SQLite database for API monitors and hourly history. |
| `PANEL_PUBLIC_BIND` | `127.0.0.1` | Bind address for optional dedicated public status listener. |
| `PANEL_PUBLIC_PORT` | `0` (disabled) | Optional read-only port serving only `/status` and `/api/public/status`. |
| `PANEL_DOCKER_SOCK` | `/var/run/docker.sock` | Docker socket. |

Change the admin password with
`sudo bash ~/srv/panel/install-panel-oracle-batam-1.sh --reset-password`.

## How it works

- `panel.py`: the whole app: threaded stdlib HTTP server, Docker Engine
  API over the unix socket, background cache samplers, embedded frontend
  (hash-routed views, light/dark themes, no external assets).
- `install-panel-oracle-batam-1.sh`: first-time systemd install.
- `update.sh`: git pull + restart + health check.

Manual deploys are unaffected: if the panel is down, your containers and
`docker compose` workflow keep working exactly as before.

## Changelog

- **2.5.0**: API Monitoring and Public Status Page.
  - **Hourly API uptime monitoring**: SQLite-backed HTTP/HTTPS monitor
    scheduler (`~/srv/panel-data/monitors.db`) with CRUD management
    (add, edit, pause/resume, delete, check now), custom methods,
    expected status ranges, keyword checks, custom headers/body, and
    TLS/redirect controls.
  - **CPU Health-style hourly bar cards & day filtering**: displays
    hourly uptime bars with hover tooltips, latency sparklines, recent
    incidents, and day filters (`24h`, `Today`, `Yesterday`, `3d`, `7d`,
    `30d`, plus a calendar day picker) in both the Dashboard Overview and
    the dedicated Monitors view.
  - **Public status page**: standalone unauthenticated status page at
    `/status` (and `/api/public/status`) showing only monitors marked
    public (with secret headers stripped and URLs hidden by default),
    configurable title/description/toggle, and an optional dedicated
    read-only listener (`PANEL_PUBLIC_PORT`).

- **2.4.1**: Custom macOS-style dropdowns and pill switch on Container
  Logs. Replaced native browser select menus with custom popovers showing
  container status dots, image names, state badges, and active checkmarks,
  plus a clean toggle switch for auto-refresh.

- **2.4.0**: Direct Compose project management, Git clone/deploy, and
  layout + typography overhaul.
  - **Projects create, edit, and Git deploy**: create new project
    directories under `~/srv` with a Compose YAML editor or clone a Git
    repository (`https://`, `http://`, `ssh://`, or `git@host:org/repo`),
    validate Compose syntax with `docker compose config -q`, edit
    existing Compose files, write optional mode-600 `.env` files
    (write-only, never read back or displayed), and run `Git Pull &
    Deploy` (`git pull --ff-only && docker compose pull && docker compose
    up -d`) for Git-backed projects.
  - **Layout alignment & responsive fix**: fixed non-scrolling desktop
    sidebar with zero horizontal overflow, clean bottom bar below 1024px,
    compact balanced Storage & Volumes and Memory & Swap cards, aligned
    Row 2 hero metrics and charts, structured 4-column metric strip on
    Containers with a solid red Stop button, and balanced 2x2 Settings.
  - **macOS SF Pro typography, zero mono, zero gradients**: replaced all
    monospace fonts with SF Pro plus tabular numbers, removed CSS/canvas
    gradients and glyph icons.

- **2.3.0**: Balanced dashboard layout on a dense 12-column grid.
  Storage card gains per-category breakdown rows with mini bars, a
  largest-volumes list, and a totals footer. Disk Usage card gains mount,
  device, filesystem, inode usage, and read/write throughput. Project
  redeploy/down and container stop/restart now require confirmation in a
  modal that shows the exact command. Mobile gets a bottom navigation
  bar, single-column cards, 44px tap targets, and bottom-sheet modals.

- **2.2.1**: Professional connection status in the page header: status
  dot with a subtle pulse while data is fresh, Connected / Reconnecting /
  Data delayed states, and a 24-hour Last updated clock with tabular
  numbers. Replaces the old live indicator text.

- **2.2.0**: Layout polish. Dashboard drops the Recommendations card for a
  balanced Projects summary card, sidebar gets macOS-style SVG icons and a
  redesigned server card at the bottom (status, specs, address, uptime,
  idle-watch memory bar, theme toggle, sign out), and emdash characters
  are removed from UI and docs.

- **2.1.2**: Fix browser tab spinner spinning forever: refresh cycles no
  longer overlap, each data source refreshes on its own interval (host 5s,
  containers 10s, history 15s, storage 30s), refresh pauses while the tab
  is hidden, history payloads are downsampled to at most ~300 points per
  series, responses are gzip-compressed, and a real favicon is served.
- **2.1.1**: Fix dashboard stuck on skeleton: each data source now renders
  independently as it arrives, fetches time out after 4s with automatic
  retry, and a failed host fetch shows an error state instead of an
  endless skeleton.
- **2.1.0**: Time-series charts with peaks (5m/15m/1h), dark mode,
  background cache so view switching never waits on Docker.

## License

MIT, see [LICENSE](LICENSE).
