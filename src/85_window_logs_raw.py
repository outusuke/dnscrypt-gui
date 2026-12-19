    def build_service_log(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(12)
        bar = Gtk.Box(spacing=8)
        self.log_search = Gtk.SearchEntry(placeholder_text="Filter log lines", hexpand=True)
        self.log_search.connect("search-changed", lambda _s: self.show_logs())
        self.log_level = Gtk.DropDown.new_from_strings(["All messages", "Warnings and errors"])
        self.log_level.connect("notify::selected", lambda *_: self.show_logs())
        self.follow = Gtk.CheckButton(label="Follow", active=True)
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda _b: self.refresh_logs())
        for w in (self.log_search, self.log_level, self.follow, refresh):
            bar.append(w)
        box.append(bar)
        self.log_view = Gtk.TextView(monospace=True, editable=False, cursor_visible=False,
                                     top_margin=8, bottom_margin=8, left_margin=8, right_margin=8)
        self.log_scroll = Gtk.ScrolledWindow(vexpand=True, css_classes=["card"])
        self.log_scroll.set_child(self.log_view)
        box.append(self.log_scroll)
        return box

    def refresh_logs(self):
        def done(rc, out):
            new = out.splitlines() if out else []
            if rc and not new:
                new = ["Could not read the journal (you may need to be in the systemd-journal group)."]
            self.log_lines = merge_logs(self.log_lines, new)
            self.show_logs()

        run(["journalctl", "-u", SERVICE, "-n", "1000", "--no-pager", "-o", "short-iso"], done, timeout=20)

    def show_logs(self):
        q = self.log_search.get_text().lower()
        only_bad = self.log_level.get_selected() == 1
        bad = ("[WARNING]", "[ERROR]", "[CRITICAL]", "[FATAL]")
        lines = [l for l in self.log_lines
                 if (not q or q in l.lower()) and (not only_bad or any(b in l for b in bad))]
        if lines == self.shown_logs:
            return
        prev, self.shown_logs = self.shown_logs, lines
        buf = self.log_view.get_buffer()
        adj = self.log_scroll.get_vadjustment()
        follow = self.follow.get_active() and adj.get_value() + adj.get_page_size() >= adj.get_upper() - 24

        def scroll_end():
            mark = buf.get_mark("log-end") or buf.create_mark("log-end", buf.get_end_iter(), False)
            buf.move_mark(mark, buf.get_end_iter())
            self.log_view.scroll_to_mark(mark, 0, False, 0, 0)
            return False

        if prev and lines[:len(prev)] == prev:
            buf.insert(buf.get_end_iter(), "\n" + "\n".join(lines[len(prev):]))
            if follow:
                GLib.idle_add(scroll_end)
            return
        anchor = None
        if not follow and prev:
            idx = self.log_view.get_line_at_y(int(self.log_view.get_visible_rect().y))[0].get_line()
            if idx < len(prev):
                top = prev[idx]
                anchor = len(lines) - 1 - lines[::-1].index(top) if top in lines else min(idx, max(len(lines) - 1, 0))
        buf.set_text("\n".join(lines))

        def restore():
            if anchor is None:
                return scroll_end()
            it = buf.get_start_iter()
            it.set_line(anchor)
            self.log_view.scroll_to_iter(it, 0, True, 0, 0)
            return False

        GLib.idle_add(restore)

    def follow_tick(self):
        if self.stack.get_visible_child_name() == "logs":
            if self.log_modes.get_visible_child_name() == "queries":
                if self.q_live.get_active():
                    self.refresh_queries()
            elif self.follow.get_active():
                self.refresh_logs()
        return True

    def build_raw(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(18)

        group = Adw.PreferencesGroup()
        self.path_row = Adw.ActionRow(title="Config file", css_classes=["property"])
        browse = Gtk.Button(label="Browse…", valign=Gtk.Align.CENTER)
        browse.connect("clicked", lambda _b: self.choose_config())
        self.path_row.add_suffix(browse)
        group.add(self.path_row)
        box.append(group)

        self.raw_view = Gtk.TextView(monospace=True, top_margin=8, bottom_margin=8, left_margin=8, right_margin=8)
        scroll = Gtk.ScrolledWindow(vexpand=True, css_classes=["card"])
        scroll.set_child(self.raw_view)
        box.append(scroll)

        row = Gtk.Box(spacing=8)
        validate = Gtk.Button(label="Validate saved file")
        validate.connect("clicked", lambda _b: self.validate())
        restore = Gtk.Button(label="Restore backup")
        restore.connect("clicked", lambda _b: self.restore_backup())
        save = Gtk.Button(label="Save and restart", css_classes=["suggested-action"], halign=Gtk.Align.END, hexpand=True)
        save.connect("clicked", lambda _b: self.save_raw())
        for w in (validate, restore, save):
            row.append(w)
        box.append(row)
        return box
