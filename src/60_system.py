def run(cmd, done=None, timeout=300, stdin=None):
    def work():
        try:
            p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
            rc, out = p.returncode, (p.stdout + p.stderr).strip()
        except (OSError, subprocess.TimeoutExpired) as e:
            rc, out = 1, str(e)
        if done:
            def call():
                done(rc, out)
                return False
            GLib.idle_add(call)

    threading.Thread(target=work, daemon=True).start()


def after(ms, fn):
    def call():
        fn()
        return False
    GLib.timeout_add(ms, call)


def find_config():
    return next((p for p in CONFIG_PATHS if os.path.exists(p)), CONFIG_PATHS[0])

def clear_rows(box):
    # the placeholder is also a child, and remove() would destroy it
    while (row := box.get_row_at_index(0)) is not None:
        box.remove(row)


def list_rows(box):
    i = 0
    while (row := box.get_row_at_index(i)) is not None:
        yield row
        i += 1
