    def choose_config(self):
        dialog = Gtk.FileDialog(title="Choose dnscrypt-proxy.toml")

        def done(d, result):
            try:
                f = d.open_finish(result)
            except GLib.Error:
                return
            self.config_path = f.get_path()
            self.load_config()

        dialog.open(self, None, done)

    def validate(self):
        binary = shutil.which(SERVICE)
        if not binary:
            self.toast("dnscrypt-proxy binary not found in PATH")
            return
        run([binary, "-check", "-config", self.config_path],
            lambda rc, out: self.toast("Config is valid" if rc == 0 else f"Invalid: {out.splitlines()[-1] if out else 'unknown error'}"),
            timeout=30)
    def save_raw(self):
        buf = self.raw_view.get_buffer()
        self.write_main(buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False))

    def load_config(self):
        self.path_row.set_subtitle(GLib.markup_escape_text(self.config_path))
        try:
            with open(self.config_path, encoding="utf-8") as f:
                self.config_text = f.read()
        except OSError as e:
            self.config_text = ""
            self.toast(f"Cannot read {self.config_path}: {e.strerror}. Pick the file on the Advanced page.")
        self.raw_view.get_buffer().set_text(self.config_text)
        self.fill()

    def fill(self):
        try:
            self.cfg = tomllib.loads(self.config_text)
        except tomllib.TOMLDecodeError as e:
            self.cfg = {}
            self.toast(f"Config does not parse: {e}")
        self.loading = True
        for f in self.fields.values():
            f.set(self.cfg.get(f.key, f.default))
            self.original[f.key] = f.get()
        self.selected = set(self.cfg.get("server_names", []))
        self.original_selected = set(self.selected)
        self.relay_sel = set(self.wildcard_via())
        self.original_relay_sel = set(self.relay_sel)
        self.resolvers, self.resolver_note = self.load_resolvers()
        self.rebuild_servers()
        self.rebuild_relays()
        self.load_rule()
        self.listen_row.set_subtitle(", ".join(self.current("listen_addresses")))
        self.loading = False
        self.clear_dirty()
        self.update_warnings()
        self.refresh_queries(True)

    def pending_text(self):
        text = self.config_text
        changed = 0
        for key, f in self.fields.items():
            val = f.get()
            if val != self.original.get(key):
                text = set_key(text, key, f.literal(val))
                changed += 1
        if self.selected != self.original_selected:
            text = set_key(text, "server_names", toml_list(sorted(self.selected)))
            changed += 1
        if self.relay_sel != self.original_relay_sel:
            text = set_routes(text, self.new_routes())
            changed += 1
        return text, changed

    def apply(self):
        text, changed = self.pending_text()
        if not changed:
            self.clear_dirty()
            self.toast("No changes to apply")
            return
        self.write_main(text)

    def write_main(self, text, folder=("", "", "")):
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            self.toast(f"Not saved, invalid TOML: {e}")
            return

        def done(rc, out):
            self.apply_btn.set_sensitive(True)
            if rc:
                self.toast(f"Save failed: {out or 'cancelled'}")
                return
            self.config_text = text
            self.raw_view.get_buffer().set_text(text)
            self.fill()
            self.toast("Saved, service restarted")
            self.after_restart(offer_restore=True)

        def save():
            self.apply_btn.set_sensitive(False)
            self.priv_write(self.config_path, text, done, backup=text != self.config_text, folder=folder)

        self.check_config(text, save)

    def run_check(self, binary, body, done):
        name = os.path.basename(self.config_path)
        tmp = tempfile.mkdtemp(prefix="dnscrypt-gui-")
        # relative paths in the config resolve against its own folder, so mirror that folder
        try:
            for entry in os.listdir(os.path.dirname(self.config_path)):
                if entry != name:
                    os.symlink(os.path.join(os.path.dirname(self.config_path), entry), os.path.join(tmp, entry))
        except OSError:
            pass
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(body)

        def finished(rc, out):
            shutil.rmtree(tmp, ignore_errors=True)
            done(rc, out)

        run([binary, "-check", "-config", path], finished, timeout=20)

    def check_config(self, text, proceed):
        binary = shutil.which(SERVICE)
        if not binary:
            proceed()
            return
        results = {}

        def got(label):
            def cb(rc, out):
                results[label] = (rc, out)
                if len(results) < 2:
                    return
                # Only complain when the current config passes, so a setup that already fails the
                # check (unreadable cache, old binary) doesn't nag on every save
                (old_rc, _), (new_rc, new_out) = results["old"], results["new"]
                if new_rc and not old_rc and "timed out" not in new_out:
                    self.confirm_save(check_problem(new_out), proceed)
                else:
                    proceed()
            return cb

        self.run_check(binary, self.config_text, got("old"))
        self.run_check(binary, text, got("new"))

    def confirm_save(self, problem, proceed):
        dialog = Adw.MessageDialog(transient_for=self, heading="dnscrypt-proxy rejected this config",
                                   body=f"{problem}\n\nYour current config passes the same check, "
                                        "so this change is the likely cause.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("save", "Save anyway")
        dialog.set_response_appearance("save", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: proceed() if r == "save" else None)
        dialog.present()
    def after_restart(self, offer_restore=False):
        def check():
            def got(rc, out):
                self.refresh_status()
                if out != "active":
                    if offer_restore:
                        self.toast("dnscrypt-proxy is not running after that change", "Restore backup", self.restore_backup)
                    else:
                        self.toast("dnscrypt-proxy is not running after that change")

            run(["systemctl", "is-active", SERVICE], got)

        after(2500, check)
