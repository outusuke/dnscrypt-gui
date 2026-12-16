    def build_rules(self):
        page = Adw.PreferencesPage()
        group = Adw.PreferencesGroup(title="Name and IP lists",
                                     description="Plain-text files that dnscrypt-proxy reads from its config folder")
        self.rule_combo = Adw.ComboRow(title="List", model=Gtk.StringList.new([r[0] for r in RULES]))
        self.rule_combo.connect("notify::selected", lambda *_: self.load_rule())
        self.rule_hint = Adw.ActionRow(title="Format", css_classes=["property"], subtitle_lines=0)
        self.rule_state = Adw.ActionRow(title="Status", css_classes=["property"])
        self.rule_enable = Gtk.Button(label="Enable", valign=Gtk.Align.CENTER, css_classes=["suggested-action"])
        self.rule_enable.connect("clicked", lambda _b: self.enable_rule())
        self.rule_state.add_suffix(self.rule_enable)
        for r in (self.rule_combo, self.rule_hint, self.rule_state):
            group.add(r)
        page.add(group)

        editor = Adw.PreferencesGroup(title="Contents")
        self.rule_view = Gtk.TextView(monospace=True, top_margin=8, bottom_margin=8, left_margin=8, right_margin=8)
        scroll = Gtk.ScrolledWindow(min_content_height=320, css_classes=["card"])
        scroll.set_child(self.rule_view)
        editor.add(scroll)
        page.add(editor)

        actions = Adw.PreferencesGroup()
        row = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        discard = Gtk.Button(label="Discard changes")
        discard.connect("clicked", lambda _b: self.load_rule())
        save = Gtk.Button(label="Save and restart", css_classes=["suggested-action"])
        save.connect("clicked", lambda _b: self.save_rule())
        row.append(discard)
        row.append(save)
        actions.add(row)
        page.add(actions)
        return page

    def rule_info(self):
        title, fname, section, key, hint = RULES[self.rule_combo.get_selected()]
        val = self.cfg.get(key) if not section else self.cfg.get(section, {}).get(key)
        path = val or fname
        if not os.path.isabs(path):
            path = os.path.join(os.path.dirname(self.config_path), path)
        return fname, section, key, hint, bool(val), path

    def load_rule(self):
        fname, section, key, hint, enabled, path = self.rule_info()
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except FileNotFoundError:
            text = ""
        except OSError as e:
            text = ""
            self.toast(f"Cannot read {path}: {e}")
        self.rule_view.get_buffer().set_text(text)
        self.rule_hint.set_subtitle(GLib.markup_escape_text(hint))
        self.rule_state.set_subtitle(GLib.markup_escape_text(
            path if enabled else f"Not enabled in the config yet ({path})"))
        self.rule_enable.set_visible(not enabled)

    def save_rule(self):
        path = self.rule_info()[5]
        buf = self.rule_view.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)

        def done(rc, out):
            if rc:
                self.toast(f"Save failed: {out or 'cancelled'}")
                return
            self.toast("List saved, service restarted")
            self.after_restart()

        self.priv_write(path, text, done, backup=False)

    def enable_rule(self):
        fname, section, key, hint, enabled, path = self.rule_info()
        if section:
            if section in self.cfg:
                self.toast(f"[{section}] already exists without {key}; add the key on the Advanced page")
                return
            text = self.config_text.rstrip("\n") + f"\n\n[{section}]\n{key} = {quote(fname)}\n"
        else:
            text = set_key(self.config_text, key, quote(fname))
        self.write_main(text)
