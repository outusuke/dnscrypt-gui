    def build_logs(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        service = Gtk.ToggleButton(label="Service log", active=True)
        queries = Gtk.ToggleButton(label="DNS queries", group=service)
        modes = Gtk.Box(css_classes=["linked"], halign=Gtk.Align.CENTER, margin_top=12)
        modes.append(service)
        modes.append(queries)
        self.log_modes = Gtk.Stack(vexpand=True)
        self.log_modes.add_named(self.build_service_log(), "service")
        self.log_modes.add_named(self.build_queries(), "queries")
        queries.connect("toggled", lambda b: self.pick_log_mode("queries" if b.get_active() else "service"))
        box.append(modes)
        box.append(self.log_modes)
        return box

    def pick_log_mode(self, name):
        self.log_modes.set_visible_child_name(name)
        if name == "queries":
            self.refresh_queries(True)
        else:
            self.refresh_logs()

    def build_queries(self):
        self.q_all, self.q_shown = [], None
        off = Adw.StatusPage(icon_name="system-search-symbolic", title="Query log is off",
                             description="See every name looked up through dnscrypt-proxy and whether it was "
                                         "blocked. Entries are stored as plain text on this computer.")
        turn_on = Gtk.Button(label="Turn on query log", halign=Gtk.Align.CENTER,
                             css_classes=["pill", "suggested-action"])
        turn_on.connect("clicked", lambda _b: self.confirm_query_log())
        off.set_child(turn_on)
        self.q_empty = Adw.StatusPage(icon_name="system-search-symbolic")
        self.q_fix = Gtk.Button(label="Create folder and restart", halign=Gtk.Align.CENTER, visible=False,
                                css_classes=["pill", "suggested-action"])
        self.q_fix.connect("clicked", lambda _b: self.set_query_log(self.query_log_path()))
        self.q_allow = Gtk.Button(label="Allow reading", halign=Gtk.Align.CENTER, visible=False,
                                  css_classes=["pill", "suggested-action"])
        self.q_allow.connect("clicked", lambda _b: self.allow_query_log(self.query_log_path()))
        fixes = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        fixes.append(self.q_fix)
        fixes.append(self.q_allow)
        self.q_empty.set_child(fixes)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(12)
        bar = Gtk.Box(spacing=8)
        self.q_search = Gtk.SearchEntry(placeholder_text="Filter by name or device", hexpand=True)
        self.q_search.connect("search-changed", lambda _s: self.show_queries())
        self.q_kind = Gtk.DropDown.new_from_strings(["All queries", "Blocked", "Failed"])
        self.q_kind.connect("notify::selected", lambda *_: self.show_queries())
        self.q_live = Gtk.CheckButton(label="Live", active=True)
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda _b: self.refresh_queries(True))
        stop = Gtk.Button(label="Turn off", tooltip_text="Stop recording queries")
        stop.connect("clicked", lambda _b: self.set_query_log(""))
        for w in (self.q_search, self.q_kind, self.q_live, refresh, stop):
            bar.append(w)
        box.append(bar)
        self.q_count = Gtk.Label(xalign=0, css_classes=["dim-label"])
        box.append(self.q_count)
        self.q_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        clamp = Adw.Clamp(maximum_size=900, child=self.q_list)
        for m in ("top", "bottom", "start", "end"):
            getattr(clamp, f"set_margin_{m}")(4)
        self.q_scroll = Gtk.ScrolledWindow(vexpand=True)
        self.q_scroll.set_child(clamp)
        box.append(self.q_scroll)

        self.q_stack = Gtk.Stack(vexpand=True)
        self.q_stack.add_named(off, "off")
        self.q_stack.add_named(box, "list")
        self.q_stack.add_named(self.q_empty, "empty")
        return self.q_stack

    def query_log_path(self):
        section = self.cfg.get("query_log")
        path = str(section.get("file", "")) if isinstance(section, dict) else ""
        if path and not os.path.isabs(path):
            path = os.path.join(os.path.dirname(self.config_path), path)
        return path

    def query_notice(self, title, text):
        self.q_shown = None
        self.q_fix.set_visible(False)
        self.q_allow.set_visible(False)
        self.q_empty.set_title(title)
        self.q_empty.set_description(GLib.markup_escape_text(text))
        self.q_stack.set_visible_child_name("empty")

    def refresh_queries(self, force=False):
        path = self.query_log_path()
        if not path:
            self.q_stack.set_visible_child_name("off")
            return
        if path.startswith("/dev/"):
            self.query_notice("Queries are not saved to a file",
                              f"They go to {path}. Set a log file path on the Advanced page to browse them here.")
            return
        # leave the list alone while someone is reading further down
        if not force and self.q_stack.get_visible_child_name() == "list" \
                and self.q_scroll.get_vadjustment().get_value() > 24:
            return

        def done(rc, out):
            if path != self.query_log_path():
                return
            if rc and "Permission denied" in out:
                self.query_notice("The query log is private",
                                  "Only the service can read it right now. "
                                  + ("Allow your account to read it?" if "dnscrypt" in os.path.dirname(path)
                                     else f"Change the access of {path} to read it here."))
                self.q_allow.set_visible("dnscrypt" in os.path.dirname(path))
            elif rc and "No such file" not in out:
                self.query_notice("Cannot read the query log", f"{path}\n{out}")
            elif rc:
                missing = not os.path.isdir(os.path.dirname(path))
                self.query_notice("Waiting for the first query",
                                  f"{path} does not exist yet. "
                                  + ("Its folder is missing, so the service cannot create it." if missing else
                                     "If it never appears, the service may not be allowed to write there; "
                                     "the Service log should say why."))
                self.q_fix.set_visible(missing)
            else:
                self.q_all = parse_query_log(out.splitlines())[::-1]
                self.show_queries()

        run(["tail", "-n", str(QUERY_TAIL), "--", path], done, timeout=10)

    def show_queries(self):
        if not self.q_all:
            self.query_notice("No queries yet", "Look something up and it will show here.")
            return
        q = self.q_search.get_text().lower()
        only = {1: QUERY_BLOCKED, 2: QUERY_FAILED}.get(self.q_kind.get_selected())
        rows = [e for e in self.q_all
                if (not q or q in e["name"].lower() or q in e["client"].lower())
                and (only is None or e["result"] in only)]
        shown = rows[:QUERY_ROWS]
        self.q_stack.set_visible_child_name("list")
        if shown == self.q_shown:
            return
        self.q_shown = shown
        clear_rows(self.q_list)
        for e in shown:
            self.q_list.append(self.query_row(e))
        blocked = sum(e["result"] in QUERY_BLOCKED for e in rows)
        text = f"{len(rows)} of the last {len(self.q_all)} queries"
        if blocked:
            text += f" · {blocked} blocked"
        if len(rows) > len(shown):
            text += f" · newest {len(shown)} shown"
        self.q_count.set_label(text)

    def query_row(self, e):
        via = "" if e["server"] == "-" else e["server"] + (f" via {e['relay']}" if e["relay"] != "-" else "")
        parts = (e["time"], e["qtype"], e["client"], e["ms"], via)
        row = Adw.ActionRow(title=GLib.markup_escape_text(e["name"]),
                            subtitle=GLib.markup_escape_text(" · ".join(p for p in parts if p and p != "-")))
        kind = "error" if e["result"] in QUERY_BLOCKED else "warning" if e["result"] in QUERY_FAILED else "dim-label"
        label = QUERY_RESULTS.get(e["result"], "Failed" if e["result"] in QUERY_FAILED else e["result"])
        row.add_suffix(Gtk.Label(label=label, css_classes=[kind, "caption"]))
        return row

    def confirm_query_log(self):
        dialog = Adw.MessageDialog(
            transient_for=self, heading="Record DNS queries?",
            body="dnscrypt-proxy will log every name looked up on this computer, with the time and the device "
                 "that asked. The file is plain text and may be readable by other users here. "
                 "You can turn this off again on this page.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("enable", "Turn On")
        dialog.set_response_appearance("enable", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: self.set_query_log(QUERY_LOG_FILE) if r == "enable" else None)
        dialog.present()

    def set_query_log(self, path):
        if self.apply_btn.get_visible():
            self.toast("Apply or revert your other changes first")
            return
        if not self.config_text.strip():
            self.toast("The config is not loaded; pick the file on the Advanced page")
            return
        text = set_section_key(self.config_text, "query_log", "file", quote(path))
        folder = os.path.dirname(path)
        if not path or os.path.isdir(folder):
            self.write_main(text)
            return
        run(["systemctl", "show", SERVICE, "-p", "User", "--value"],
            lambda rc, out: self.write_main(text, (folder, out.strip() if rc == 0 else "", str(os.getuid()))))
