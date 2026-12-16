LAUNCHER_ID = "local.DnscryptGui"


def launcher_path():
    return os.path.join(GLib.get_user_data_dir(), "applications", LAUNCHER_ID + ".desktop")


def command_path():
    return os.path.join(os.path.expanduser("~"), ".local", "bin", "dnscrypt-gui")


def exec_quote(arg):
    # quoting rules from the Desktop Entry spec: Exec is escaped once for the command and once for the file
    arg = arg.replace("%", "%%")
    if not re.search(r"[\s\"'\\<>~|&;$*?#()`]", arg):
        return arg
    return '"' + re.sub(r'(["`$\\])', r"\\\1", arg).replace("\\", "\\\\") + '"'


def install_launcher():
    path, command = launcher_path(), command_path()
    entry = "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        f"Name={APP_NAME}",
        "Comment=Configure and manage dnscrypt-proxy",
        f"Exec={exec_quote(sys.executable)} {exec_quote(command)}",
        "Icon=security-high-symbolic",
        "Terminal=false",
        "Categories=Settings;Security;GTK;",
        "Keywords=dns;dnscrypt;privacy;doh;",
        ""])
    try:
        with open(os.path.abspath(__file__), "rb") as f:
            code = f.read()
        os.makedirs(os.path.dirname(command), exist_ok=True)
        save_atomic(command, code)
        os.chmod(command, 0o755)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        save_atomic(path, entry.encode())
    except OSError as e:
        print(f"Install failed: {e}", file=sys.stderr)
        return 1
    print(f"Copied the app to {command}")
    print(f"Added the menu entry {path}")
    return 0


def uninstall_launcher():
    removed = False
    for path in (launcher_path(), command_path()):
        try:
            os.unlink(path)
        except FileNotFoundError:
            continue
        except OSError as e:
            print(f"Could not remove {path}: {e}", file=sys.stderr)
            return 1
        print(f"Removed {path}")
        removed = True
    if not removed:
        print("Nothing installed")
    return 0
