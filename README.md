# dnscrypt-gui

GTK4/libadwaita app to configure and manage `dnscrypt-proxy`.

![Status page](docs/screenshot.png)

It edits the proxy's config, picks resolvers and relays, manages filter lists, shows logs, and can route system DNS through the proxy.

## Example

```
python3 dnscrypt_gui.py
```

Open Servers, tick the resolvers you want and press Apply. The app checks the config, saves it and restarts the service.

## Install

Needs Python 3.11 or newer, GTK 4, libadwaita 1.5 or newer, PyGObject, systemd, polkit and `dnscrypt-proxy`.

```
# Debian/Ubuntu
sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 policykit-1 dnscrypt-proxy
# Fedora
sudo dnf install python3-gobject gtk4 libadwaita polkit dnscrypt-proxy
# Arch
sudo pacman -S python-gobject gtk4 libadwaita polkit dnscrypt-proxy
```

Optional:
- `python3-cryptography`, PyNaCl or `minisign`: verify resolver list downloads.
- `dig`: lookup tests.

There is no package yet. Clone the repo and run `dnscrypt_gui.py`.

To add it to the application menu, run:

```
python3 dnscrypt_gui.py --install
```

This copies the app to `~/.local/bin/dnscrypt-gui` and writes a menu entry in `~/.local/share/applications`. You can then delete or move the clone. Run `--install` again after an update. `--uninstall` removes both files.

## Usage

Status starts, stops and restarts the service and tests lookups. Servers and Relays choose resolvers and download signed lists. Settings and Advanced edit the config. Filters edit block, allow, cloaking and forwarding lists. Logs show the service journal, and can list every DNS query once you turn the query log on.

## Security

- Changes to the config, the service and system DNS run through `pkexec`. You get a password prompt each time.
- Resolver lists are checked against the `minisign_key` in your config before they are saved. Without a verifier installed, downloads stay off.
- Apply validates the config with `dnscrypt-proxy -check` and keeps the old file as `.bak`. Restore backup puts it back.
- "Use for system DNS" writes `/etc/systemd/resolved.conf.d/99-dnscrypt-gui.conf` and restarts `systemd-resolved`. If lookups fail afterward, the app reverts the change.

## Develop

`dnscrypt_gui.py` is generated. Edit the fragments in `src/`, then run:

```
python3 build.py
```

`python3 build.py --check` fails if the generated file is out of date. The build also checks fragment layering, that `pkexec` appears only in `src/87_window_privileged.py`, and that the file imports. There is no other test suite.

## Limits

- Linux with systemd only.
- System DNS switching works only with `systemd-resolved`.
- It manages one config file at a time.

## License

GPL-3.0-or-later. See `LICENSE`.
