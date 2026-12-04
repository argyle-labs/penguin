# Setup & Restore Runbook

How to bring a Linux gaming machine to the known-good state, on **Bazzite** and
**CachyOS**. Each section is idempotent — safe to re-run when restoring.

> Conventions: `~` is the gaming user's home. On Bazzite the user session runs at
> `XDG_RUNTIME_DIR=/run/user/$(id -u)`. Replace display/IPs as needed.

---

## 0. Base packages

### Bazzite (Fedora atomic)
Steam, gamescope, mangohud, and `umu-launcher` ship preinstalled. Add the
launchers via Flatpak:

```bash
flatpak install -y flathub \
  com.heroicgameslauncher.hgl \
  net.lutris.Lutris \
  com.vysp3r.ProtonPlus          # GE-Proton manager
# Layered packages (only if a CLI tool is missing):
# rpm-ostree install <pkg>
```

### CachyOS (Arch)
```bash
sudo pacman -S --needed \
  steam lutris mangohud gamescope umu-launcher
# Heroic: from CachyOS/AUR or Flatpak
sudo pacman -S --needed heroic-games-launcher  # or: flatpak install flathub com.heroicgameslauncher.hgl
# GE-Proton manager:
flatpak install -y flathub net.davidotek.pupgui2   # ProtonUp-Qt
```

---

## 1. Proton-GE
Install the latest **GE-Proton** with ProtonPlus (Bazzite) or ProtonUp-Qt
(CachyOS) into Steam's `compatibilitytools.d`. It's the runner with the widest
compatibility (and the Battle.net fix). Set it per-game in Steam → Properties →
Compatibility, and as Heroic's default Wine version.

> umu auto-downloads its own GE-Proton on first use, so NSL/umu installs don't
> need this — but Steam games do.

---

## 2. Steam launchers — Epic / GOG / Amazon (Heroic)

1. Launch **Heroic**, log into Epic / GOG / Amazon.
2. Settings → default Wine = **GE-Proton**; enable **Add to Steam** and **HDR**
   (defaults below):

```jsonc
// ~/.var/app/com.heroicgameslauncher.hgl/config/heroic/config.json -> defaultSettings
"addSteamShortcuts": true,   // auto-add installed games to Steam
"enableHDR": true,
"autoInstallDxvk": true, "autoInstallVkd3d": true,
"useGameMode": true
```
3. Install games (they land in `~/Games/Heroic/<Game>`). With `addSteamShortcuts`
   on, they appear as Steam tiles automatically.

> Heroic only downloads while it's **open**. If a download "stalls," reopen Heroic.

---

## 3. Wine-only launchers — Battle.net / EA / Ubisoft (NSL)

Use **NonSteamLaunchers**. It installs GE-Proton + the launcher under one prefix
in `compatdata/NonSteamLaunchers` and auto-adds to Steam.

```bash
# Reliable launch = transient systemd user service (survives SSH; see NOTES.md)
systemd-run --user --collect --unit=nsl \
  --setenv=DISPLAY=:0 --setenv=WAYLAND_DISPLAY=wayland-0 \
  --setenv=XDG_RUNTIME_DIR=/run/user/$(id -u) \
  --setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus \
  bash -c 'curl -Ls https://raw.githubusercontent.com/moraroy/NonSteamLaunchers-On-Steam-Deck/main/NonSteamLaunchers.sh | bash -s -- "Battle.net"'
# Multiple: ... -s -- "Battle.net" "EA App" "Ubisoft Connect"
```
Or just `./scripts/install-blizzard.sh`. Log into the launcher when its window
appears; NSL's `NSLGameScanner.service` adds installed games as Steam tiles on
each Steam restart. **NSL restarts Steam at the end** — don't run it mid-game.

---

## 4. Gaming Mode display — 4K@120 + high refresh (Bazzite)

Bazzite's gamescope session reads two things:

```ini
# ~/.config/gamescope/modes.cfg  — per-display forced output (set in Gaming Mode -> Display)
<Display Name>:3840x2160@120
```
```ini
# ~/.config/environment.d/10-gamescope-refresh.conf  — expose high refresh to ALL games
STEAM_DISPLAY_REFRESH_LIMITS=60,120
CUSTOM_REFRESH_RATES=60,120
```
Apply with `./scripts/setup-gamescope-refresh.sh`, then **restart Gaming Mode**
(env.d is read at session start). Without `CUSTOM_REFRESH_RATES`, gamescope only
advertises 60 Hz and games cap at 60.

> **Desktop (Plasma) mode** is separate: a 4K panel at `Scale 2` gives a 1080p
> logical desktop, so Xwayland games only see 1080p. For 4K in Desktop mode set
> `kscreen-doctor output.<NAME>.scale.1`, or just game in Gaming Mode.

---

## 5. FPS overlay (MangoHud)
Copy `configs/MangoHud/MangoHud.conf` to `~/.config/MangoHud/MangoHud.conf`.
Toggle the overlay in-game with **Right‑Shift + F12**. In Gaming Mode it also
shows via Quick Access (**Ctrl+2**) → Performance → Overlay level.

---

## 5b. Audio — stop crackle / dropouts (ALSA headroom)
Symptom: audio crackles or briefly cuts out during gameplay, worst on the GPU
HDMI output. Cause: PipeWire defaults ALSA sinks to `api.alsa.headroom = 0`, so
with a small negotiated quantum there is no slack — any late audio-thread wakeup
(GPU under load, powersave CPU governor) underruns and you hear a click/gap.

Fix is the WirePlumber drop-in `configs/wireplumber/51-alsa-headroom.conf`,
which sets `api.alsa.headroom = 2048` (~43ms buffered ahead) on every ALSA sink.
`bootstrap.sh` installs it to
`~/.config/wireplumber/wireplumber.conf.d/51-alsa-headroom.conf` and restarts
wireplumber. It is a user config file, so it **survives reboots** and reapplies
on every login. Verify it's live:

```
pw-dump | grep -c '"api.alsa.headroom": 2048'     # one per ALSA sink
timeout 6 pw-top -b -n 5 | grep hdmi              # ERR column should stay 0
```

`doctor.sh` checks both that the file matches the repo **and** that the running
graph actually shows headroom applied (catches "installed but wireplumber not
restarted"); `--repair` reinstalls and reloads.

### CPU power mode (performance / balanced / powersave)
A downclocking CPU is a secondary cause of crackle/stutter (late audio/frame
wakeups under load). The desired mode is a **runtime orca setting** the machine
owns — `power:cpu {mode}` — just like `display:target`. penguin maps the mode to
a real `tuned` profile (tuned owns the governor + EPP here — bragi is
amd-pstate-epp — and persists the active profile across reboots, all cores):

| mode | tuned profile | effect |
|------|---------------|--------|
| `performance` | `throughput-performance-bazzite` | max clocks — best for latency/audio/gaming |
| `balanced`    | `balanced-bazzite`               | dynamic, slight perf bias |
| `powersave`   | `powersave-bazzite`              | dynamic, biased to save power |

```bash
./scripts/cpu-mode.sh                 # show desired (orca) vs live (tuned)
./scripts/cpu-mode.sh performance     # set orca value + apply (tuned-adm needs sudo)
./scripts/cpu-mode.sh --apply         # apply whatever orca already says (doctor --repair uses this)
# or set the value directly (no sudo; applies on next --apply / reboot enforcement):
orca config set power cpu '{"mode":"performance"}'
```

`doctor.sh` reads the orca mode, compares it to the live tuned profile, and warns
on drift with `sudo ./scripts/cpu-mode.sh --apply` as the (privileged) fix. If no
mode is set for the host it stays quiet.

---

## 6. Controller wake-from-sleep
`./scripts/setup-controller-wake.sh` (needs sudo) installs
`configs/udev/90-usb-wakeup.rules` and arms USB wake. **USB/dongle/wired only —
Bluetooth controllers cannot wake the machine.**

---

## 7. Per-game fixes (examples)
Some games need a tweak. Keep them here as you find them.

- **Detroit: Become Human** caps its in-game framerate menu at 30/60. Unlock via
  `…/steamapps/common/Detroit Become Human/GraphicOptions.JSON`:
  `"FRAME_RATE_LIMIT": 4` (0=30, 1=60, 2=90, 3=144, 4=unlimited), then
  `chmod 444` the file so the game can't overwrite it.

---

## 8. Diagnose & repair (drift check)
Over time a config can drift — Gaming Mode resets the refresh env, a game
rewrites a file you'd locked, GE-Proton goes missing. `doctor.sh` checks the
live machine against this repo's known-good state and reports each gap:

```bash
./doctor.sh              # report (read-only)
./doctor.sh --repair     # re-apply the safe fixes (no sudo, no Steam restart)
./bootstrap.sh --timer   # run it daily via a systemd --user timer (journal)
```

Each issue names the exact repair command. Privileged fixes (e.g. controller
wake, which needs `sudo`) are **printed, not auto-run** — you apply them. Extend
the per-game lock list in `doctor.sh` (`check_locked_game_files`) as §7 grows.

---

## 9. Tune from in-game metrics
When a game feels rough (stutter, low fps), let the frame data say why instead
of guessing. MangoHud logs every frame; `tune.sh` reads the log and reports
findings with concrete tweaks.

```bash
./tune.sh enable      # sets output_folder + live 1%/0.1% low in the overlay
# In-game: Shift_R+F12 shows the overlay; Shift_L+F2 starts/stops a capture.
# Toggle a capture ON during the rough patch, OFF after ~30-60s, then:
./tune.sh analyze     # newest log; or `./tune.sh watch` for a live rolling read
```

It separates **stutter** (high p99 frametime / spikes — hitching) from **low
average fps** (GPU- or CPU-bound) from **thermal throttling** from **VRAM
exhaustion** (peak used vs the card's capacity, read from the driver), because
the fix differs. See [docs/NOTES.md](NOTES.md) → "Diagnosing stutter" for what each
finding means and the DBH example. `--json` emits the same findings in the
Issue shape for orca.

---

## Restore checklist (fresh machine)
1. Base packages (§0) → Proton-GE (§1)
2. `./bootstrap.sh` (applies configs)
3. Heroic: log in, set defaults, reinstall games (§2)
4. NSL: `./scripts/install-blizzard.sh`, log in, reinstall games (§3)
5. Gaming Mode display (§4) + restart Gaming Mode
6. Controller wake (§6); MangoHud (§5)
7. Re-apply per-game fixes (§7)
8. `./doctor.sh` — confirm everything is green (§8)
9. Tune per-game from metrics as needed (§9)
