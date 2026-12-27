# Ferrox — release build

No installer: the engine, the one-command CLI or desktop frontend, and the full manual (`USAGE.md`). Nothing here needs cargo, a repository, or a config by hand.

```
ferrox-app            the lane engine: serves SOCKS5/HTTP/mixed fronts, dials every implemented lane
ferrox-cli.exe        Windows launcher; no Bash, WSL or Python
ferrox-cli.cmd        cmd.exe wrapper for ferrox-cli.exe
ferrox-cli.sh         macOS/Linux launcher; Git Bash fallback on Windows
ferrox-gui-slint      Slint desktop frontend (ferrox-gui-slint.exe on Windows)
ferrox-gui-native     native GTK 4 (Linux) or AppKit (macOS) frontend
USAGE.md              the manual: every lane, every port, what to do when it does not work
```

Only the binaries for your package are present; the base platform package carries the CLI, `-slint` carries the Slint frontend, and `-gtk`/`-native` carries the native desktop frontend.

## Desktop apps

Run the frontend from the unpacked folder, beside `ferrox-app`: it starts and stops the engine itself, and the engine finds its data files next to the binary.

```bash
./ferrox-gui-slint          # Slint desktop frontend (Linux or macOS package)
./ferrox-gui-native         # native GTK 4 frontend on Linux, AppKit frontend on macOS
```

```powershell
.\ferrox-gui-slint.exe      # Slint desktop frontend, Windows
```

The native Linux build needs the GTK 4 runtime (`libgtk-4-1` on Debian/Ubuntu, `gtk4` on Fedora). The native macOS build is unsigned; if Gatekeeper blocks the first launch, right-click the binary and choose Open. The GUI and CLI are alternate controls for the same engine and version; use one at a time for the same instance.

## Pick the launcher for your platform

**Windows:** unpack the zip and run `ferrox-cli.exe`. Do not run `bash ./ferrox-cli.sh` from PowerShell: PowerShell may resolve `bash` to WSL, which fails with `execvpe(/bin/bash)` when no WSL distribution is installed. If you see that error, use `.\ferrox-cli.exe`; it needs no shell. `ferrox-cli.cmd` forwards to the same binary from `cmd.exe`; the zip's `ferrox-cli.sh` is for Git Bash only and runs ports-only commands.

```powershell
Expand-Archive ferrox-*-x86_64-pc-windows-msvc.zip -DestinationPath .
cd ferrox-*-x86_64-pc-windows-msvc
.\ferrox-cli.exe up --foxy --vpn    # TUN: run this from an elevated terminal
.\ferrox-cli.exe status
.\ferrox-cli.exe down
```

**macOS and Linux:** run `ferrox-cli.sh`, as shown below. The shell launcher needs `python3` and `curl` on `PATH`: Python writes and plans the config even for `ports`, and curl proves the connection before traffic is routed. The native Windows launcher needs neither.

`--vpn` opens a TUN device on all three platforms: root on macOS/Linux (only the app process runs under `sudo`; the CLI and its files stay user-owned), Administrator plus the bundled `wintun.dll` on Windows. `--vpn-proxy` keeps the old system-proxy behaviour.

## 30-second start — the Foxy lane

The Foxy lane needs a Firefox account: an email and a password, nothing else. There is no server to configure — the edge is chosen for you from Mozilla's catalogue, and `--country` moves the exit. One command connects, and the first run asks you for the two facts right there:

```bash
tar xzf ferrox-*-aarch64-apple-darwin.tar.gz   # or your platform's package
cd ferrox-*-aarch64-apple-darwin
./ferrox-cli.sh up --foxy --vpn    # asks email + password, then opens the TUN device
./ferrox-cli.sh up --foxy          # same lane, ports only; point apps at the fronts
./ferrox-cli.sh status             # uptime, carrier, quota left, exit IP and country
./ferrox-cli.sh down               # stop and restore the routes
```

`--vpn` is the same command on macOS and Linux: the launcher starts the app through `sudo`, which opens a TUN device, installs the default routes and restores them on `down` (or on SIGTERM/Ctrl-C). The prompts are identical on Windows; use `.\ferrox-cli.exe` in place of `./ferrox-cli.sh`, from an elevated terminal.

On Windows the native launcher keeps config and account files under `%APPDATA%\ferrox` and pid/log/system-proxy state under `%LOCALAPPDATA%\ferrox`, owner-only through NTFS ACLs. The `~/.config/ferrox` paths below describe macOS and Linux.

The answer is stored once, in `~/.config/ferrox/credentials`, mode 0600, outside every repository; a copy inside a git repository is refused on purpose. Later runs read it silently and never ask again. The first launch also saves the FxA session it signed in with — access token, refresh token, account — to `~/.config/ferrox/foxy-token.json` (0600), so every launch after it resumes that grant instead of calling `/account/login`: Mozilla sends one new-sign-in mail, not one per connect, and the password is only asked for again when the plane refuses the grant. The browser challenge is solved locally: proof-of-work in the binary, and an image captcha through an OpenAI-compatible endpoint named by `VISION_API_BASE_URL`, `VISION_API_KEY` and `VISION_MODEL`, or at the terminal when no endpoint is configured. A 64-hex FxA session token already minted by a browser can skip the password instead: put it in the foxy outbound as `settings.sessionToken`, or point `settings.sessionTokenFile` at a 0600 file; the lane exchanges it once and stores the refresh grant in `foxy-token.json`. Prefer to save the account up front, or pass it non-interactively:

```bash
./ferrox-cli.sh login --email you@example.com   # prompts for the password, hidden
./ferrox-cli.sh login --email you@example.com --password 'the-password'
./ferrox-cli.sh up --foxy --country DE          # any exit country; omit --vpn for ports-only
./ferrox-cli.sh logout                          # forget the account and the saved session
```

Pick an exit before connecting — the catalogue is public, so this needs no account:

```bash
./ferrox-cli.sh locations --foxy    # every country and its cities, remembered one marked *
./ferrox-cli.sh locations --ping    # nearest exit first: one handshake per edge, in ms
./ferrox-cli.sh locations --foxy US # one country in detail
./ferrox-cli.sh locations --veepn   # VeePN region ids from its public list
./ferrox-cli.sh locations --psiphon # regions in the signed Psiphon server list
./ferrox-cli.sh location --foxy DE  # remember Germany for every foxy up
./ferrox-cli.sh location --foxy US SFO
./ferrox-cli.sh location --veepn nl # remember a VeePN region
./ferrox-cli.sh location --psiphon US
./ferrox-cli.sh up --foxy --exclude-ports 22 --exclude-domains printer.lan   # these leave the tunnel
./ferrox-cli.sh up --warp                       # the WARP (Aether) lane by itself
./ferrox-cli.sh up --warp --warp-mode wireguard       # WireGuard
./ferrox-cli.sh up --warp --warp-mode masque          # MASQUE
./ferrox-cli.sh up --warp --warp-mode gool-classic   # WARP in WARP
./ferrox-cli.sh up --warp --vpn                 # whole-device capture through WARP
./ferrox-cli.sh up --foxy --udp-via warp        # TCP on foxy, UDP on the WARP outbound
./ferrox-cli.sh up --foxy --vpn --warp          # TUN capture pinned to the WARP edge
./ferrox-cli.sh up --psiphon-cdn --warp         # the CDN-fronted Psiphon lane through WARP
./ferrox-cli.sh up --veepn --warp               # the VeePN plane and edges through WARP
```

Run more than one lane at once — each named instance owns its config, pid, log, ports and remembered exit, while the account and catalogue stay shared; ports left unnamed are the first free ones near the defaults:

```bash
./ferrox-cli.sh up --foxy --instance work --country DE
./ferrox-cli.sh status --instance work
./ferrox-cli.sh down --all
```

`up` prints the port map, then proves one real flow through a front before it routes anything: a lane that carries nothing never takes the machine's traffic with it. If it says NOT CONNECTED it also prints why, from the lane's own log, with the fix to run, and stops the lane it started so nothing is left running and no `down` is needed; an interrupted start is cleaned up the same way. `--exclude-domains`/`--exclude-ports` take targets out of the lane for that launch: they dial directly and unencrypted.

## 30-second start — the VeePN lane

VeePN needs nothing typed in: no account, no server. The plane launches this device anonymously, names a region, and lists the upstreams that answer for the pair it printed, so one command starts the lane:

```bash
./ferrox-cli.sh up --veepn --vpn    # anonymous, no account, no server; TUN (sudo)
./ferrox-cli.sh up --veepn          # same lane, ports only; point apps at the fronts
./ferrox-cli.sh status
./ferrox-cli.sh down
```

`--region us-va` pins the exit; the plane's free pool spells its regions in lowercase (`nl`, `us-va`, `us-or`, `gb-lnd`, `fr-prs`, `sg`, `ru-spb`), and anything typed is lowered for it. Without `--region` the plane picks the fastest region it has, which is the no-friction path. The device id it sees is kept in `~/.config/ferrox/veepn.udid` (0600), so a restart is the same device, and `--domains` replaces the seven API origins this build ships with.

## The other lanes

Every share link this build dials goes through the same one command; anything beyond the link shapes rides `--config` (any config the binary serves is used verbatim — see USAGE.md §5 for the full inbound/outbound list):

```bash
./ferrox-cli.sh up --vless 'vless://uuid@host:443?type=ws&security=tls&sni=host&path=/ws'
./ferrox-cli.sh up --vmess host:443 --uuid ID
./ferrox-cli.sh up --trojan host:443 --password PW
./ferrox-cli.sh up --ss host:8388 --method aes-256-gcm --password PW
./ferrox-cli.sh up --link 'snell://psk@host:8388?version=5'
./ferrox-cli.sh up --config mine.json
```

Add `--vpn` on any platform to capture the whole host (it needs root/Administrator); without it, point apps at the fronts.

Here the server is in the link or the `HOST:PORT` — unlike Foxy, these lanes dial the server you name. `--link` takes any scheme the apps accept: `vless`, `vmess`, `trojan`, `ss`/`ss2022`, `hysteria`/`hysteria2`, `tuic`, `juicity`, `anytls`, `shadowtls`, `snell`, `ssh`, `naive`, `wireguard`, `socks` and `http`. An invocation that cannot start the lane it names is refused before anything runs: `up --vless` with no link prints the example, `up --vmess` without `--uuid` names the missing id, and a rejected `up` leaves a lane that is already carrying traffic untouched.

The Psiphon lane is native: `./ferrox-cli.sh up --psiphon-cdn --vpn` (or without `--vpn` for the fronts) fetches the signed server list and speaks OSSH/SSH itself, with no `psiphon-tunnel-core` and no account. Use `--psiphon-cdn` in restricted networks: it requests CDN fronting and beast mode, while plain `--psiphon` dials Psiphon servers directly and commonly fails where those servers are blocked. `--psiphon-conduit-mode private` and `--psiphon-cdn-profile fronted` name the same two settings directly. A fronted entry is dialled through its CDN front with the version-4 meek cookie; a list with no fronted entry falls back to SSH/OSSH with one line, and conduit still needs volunteer relays. The public private-compartment id is the default; `--psiphon-compartment ID` overrides it.

## Ports, on every platform

The fronts are loopback-only: SOCKS5 `127.0.0.1:10808`, HTTP+HTTPS `127.0.0.1:8080`, mixed `127.0.0.1:10809` (`--socks`/`--http`/`--mixed` move them, `./ferrox-cli.sh ports` prints the map).

- **macOS** — `--vpn` opens a TUN device and routes the whole host; `--vpn-proxy` arms the system proxy instead.
- **Linux** — `--vpn` opens a TUN device (the app runs under `sudo`); or point apps at the fronts: `ALL_PROXY=socks5h://127.0.0.1:10808 <app>`, or set GNOME/KDE network proxy to `127.0.0.1:8080`.
- **Windows** — `.\ferrox-cli.exe up --foxy --vpn` from an elevated terminal opens a TUN device (the zip ships `wintun.dll` beside the binary) and `down` restores the routes. `--vpn-proxy` arms the WinINET system proxy that Chrome, Edge and most desktop apps read. `ferrox-cli.cmd` forwards to the same launcher.

Use `socks5h://` (the `h`) so names resolve at the exit, not on your machine.

## What VPN mode is, and is not

`--vpn` opens a TUN device and captures the whole host: TCP, UDP and ICMP, including apps that ignore proxies. It needs root on macOS/Linux or Administrator on Windows. Pick the engine with `--vpn-engine`: `native` (default, the `hev` translator), `userspace` (smoltcp/gvisor), `system` (Linux kernel stack) or `hybrid` (Linux kernel TCP plus userspace UDP). `--vpn-ipv6`, `--vpn-mtu`, `--vpn-name` and `--vpn-dns` tune it. `--vpn-proxy` is the old behaviour: only apps that honour the system proxy, and no UDP.

## Verify the download

Every release includes `SHA256SUMS` beside the packages. To check just the package you downloaded:

```bash
# Linux
grep 'ferrox-.*-linux-gnu.tar.gz' SHA256SUMS | sha256sum --check -
# macOS
grep 'ferrox-.*-apple-darwin.tar.gz' SHA256SUMS | shasum -a 256 -c -
# all packages present
sha256sum --check --ignore-missing SHA256SUMS
```

On Windows, compare the zip's hash with the matching line:

```powershell
Get-FileHash .\ferrox-*-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

## When it does not work

USAGE.md §8 is the table: rate-limited sign-ins (429), a refused account or a 2FA code (`--code 123456`), an edge blocked by your network (`--upstream socks5://127.0.0.1:PORT`), a port already taken. `up` diagnoses all of these itself and prints the one-line fix.
