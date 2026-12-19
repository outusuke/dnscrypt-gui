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
        self.q_all, self.q_shown, self.q_type_names = [], None, []
        self.q_stick = self.q_busy = False
        self.q_pin_id = self.q_frames = 0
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
        self.q_banner = Adw.Banner(title="Turn on the block log to see which rule blocked each name",
                                   button_label="Turn on", use_markup=False)
        self.q_banner.connect("button-clicked", lambda _b: self.enable_block_log())
        box.append(self.q_banner)

        top = Gtk.Box(spacing=8)
        self.q_search = Gtk.SearchEntry(placeholder_text="Filter by name or device", hexpand=True)
        self.q_search.connect("search-changed", lambda _s: self.show_queries())
        top.append(self.q_search)
        top.append(self.build_summary())
        box.append(top)

        bar = Gtk.Box(spacing=8)
        self.q_kind = Gtk.DropDown.new_from_strings(["All results", "Blocked", "Failed"])
        self.q_kind.connect("notify::selected", lambda *_: self.show_queries())
        self.q_type = Gtk.DropDown.new_from_strings(["All types"])
        self.q_type.connect("notify::selected", lambda *_: self.q_busy or self.show_queries())
        self.q_live = Gtk.CheckButton(label="Follow", active=True, tooltip_text="Keep the newest query in view")
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda _b: self.refresh_queries(True))
        for w in (self.q_kind, self.q_type, Gtk.Box(hexpand=True), self.q_live, refresh):
            bar.append(w)
        box.append(bar)

        info = Gtk.Box(spacing=8)
        self.q_count = Gtk.Label(xalign=0, hexpand=True, css_classes=["dim-label"])
        self.q_latest = Gtk.Button(icon_name="go-bottom-symbolic", visible=False, css_classes=["flat"],
                                   tooltip_text="Jump to the newest query")
        self.q_latest.connect("clicked", lambda _b: self.refresh_queries(True))
        stop = Gtk.Button(label="Turn off", css_classes=["flat"], tooltip_text="Stop recording queries")
        stop.connect("clicked", lambda _b: self.set_query_log(""))
        for w in (self.q_count, self.q_latest, stop):
            info.append(w)
        box.append(info)

        self.q_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        clamp = Adw.Clamp(maximum_size=900, child=self.q_list)
        for m in ("top", "bottom", "start", "end"):
            getattr(clamp, f"set_margin_{m}")(4)
        self.q_scroll = Gtk.ScrolledWindow(vexpand=True)
        self.q_scroll.set_child(clamp)
        adj = self.q_scroll.get_vadjustment()
        adj.connect("changed", lambda _a: self.q_stick and self.q_to_end())
        adj.connect("value-changed", lambda _a: self.q_latest.set_visible(not self.q_near_end()))
        box.append(self.q_scroll)

        self.q_stack = Gtk.Stack(vexpand=True)
        self.q_stack.add_named(off, "off")
        self.q_stack.add_named(box, "list")
        self.q_stack.add_named(self.q_empty, "empty")
        return self.q_stack

    def q_near_end(self):
        adj = self.q_scroll.get_vadjustment()
        return adj.get_value() + adj.get_page_size() >= adj.get_upper() - 24

    def q_to_end(self):
        adj = self.q_scroll.get_vadjustment()
        adj.set_value(adj.get_upper() - adj.get_page_size())

    def q_pin(self):
        # keep pinning to the end until a few frames have laid out the new rows
        self.q_frames = 4
        if self.q_pin_id:
            return

        def tick(_w, _clock):
            self.q_to_end()
            self.q_frames -= 1
            if self.q_frames > 0:
                return GLib.SOURCE_CONTINUE
            self.q_stick = False
            self.q_pin_id = 0
            return GLib.SOURCE_REMOVE

        self.q_pin_id = self.q_scroll.add_tick_callback(tick)

    def build_summary(self):
        self.q_sum = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, margin_top=8, margin_bottom=8,
                             margin_start=8, margin_end=8)
        scroll = Gtk.ScrolledWindow(propagate_natural_height=True, max_content_height=480, min_content_width=320,
                                    hscrollbar_policy=Gtk.PolicyType.NEVER, child=self.q_sum)
        pop = Gtk.Popover(child=scroll)
        pop.connect("show", lambda p: self.fill_summary(p))
        return Gtk.MenuButton(label="Summary", popover=pop, tooltip_text="Top names, devices and resolver speed")

    def fill_summary(self, pop):
        while (child := self.q_sum.get_first_child()) is not None:
            self.q_sum.remove(child)
        s = summarize_queries(self.q_all)
        self.summary_section(pop, "Top names", s["domains"], self.q_search.set_text)
        self.summary_section(pop, "Top blocked", s["blocked"], self.q_search.set_text)
        self.summary_section(pop, "Top devices", s["devices"], self.q_search.set_text)
        self.summary_section(pop, "Record types", s["types"], self.pick_type)
        self.summary_section(pop, "Resolver speed", [(n, f"{ms} ms · {c}") for n, ms, c in s["servers"]], None)
        if not self.q_sum.get_first_child():
            self.q_sum.append(Gtk.Label(label="Nothing to summarize yet", css_classes=["dim-label"]))

    def summary_section(self, pop, title, pairs, pick):
        if not pairs:
            return
        self.q_sum.append(Gtk.Label(label=title, xalign=0, margin_top=6, css_classes=["heading"]))
        for name, n in pairs:
            row = Gtk.Box(spacing=12)
            row.append(Gtk.Label(label=name if len(name) < 36 else name[:35] + "…", xalign=0, hexpand=True,
                                 tooltip_text=name))
            row.append(Gtk.Label(label=str(n), css_classes=["dim-label"]))
            if pick is None:
                self.q_sum.append(row)
                continue
            btn = Gtk.Button(child=row, css_classes=["flat"])
            btn.connect("clicked", lambda _b, v=name: (pick(v), pop.popdown()))
            self.q_sum.append(btn)

    def pick_type(self, name):
        if name in self.q_type_names:
            self.q_type.set_selected(self.q_type_names.index(name) + 1)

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
        # leave the list alone while someone is reading further up
        if not force and self.q_stack.get_visible_child_name() == "list" and not self.q_near_end():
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
                self.q_all = parse_query_log(out.splitlines())
                self.load_reasons(force)

        run(["tail", "-n", str(QUERY_TAIL), "--", path], done, timeout=10)

    def block_log_path(self):
        section = self.cfg.get("blocked_names")
        path = str(section.get("log_file", "")) if isinstance(section, dict) else ""
        if path and not os.path.isabs(path):
            path = os.path.join(os.path.dirname(self.config_path), path)
        return path

    def load_reasons(self, jump):
        path = self.block_log_path()

        def apply(why):
            for e in self.q_all:
                e["why"] = why.get(e["name"], "") if e["result"] in QUERY_BLOCKED else ""
            self.show_queries(jump)

        if not path or path.startswith("/dev/"):
            apply({})
            return
        run(["tail", "-n", str(QUERY_TAIL), "--", path],
            lambda rc, out: apply(parse_block_log(out.splitlines()) if rc == 0 else {}), timeout=10)

    def sync_type_filter(self):
        names = sorted({e["qtype"] for e in self.q_all})
        if names == self.q_type_names:
            return
        i = self.q_type.get_selected()
        keep = self.q_type_names[i - 1] if 0 < i <= len(self.q_type_names) else None
        self.q_busy = True
        self.q_type_names = names
        self.q_type.set_model(Gtk.StringList.new(["All types", *names]))
        self.q_type.set_selected(names.index(keep) + 1 if keep in names else 0)
        self.q_busy = False

    def show_queries(self, jump=False):
        if not self.q_all:
            self.query_notice("No queries yet", "Look something up and it will show here.")
            return
        self.sync_type_filter()
        q = self.q_search.get_text().lower()
        only = {1: QUERY_BLOCKED, 2: QUERY_FAILED}.get(self.q_kind.get_selected())
        i = self.q_type.get_selected()
        kind = self.q_type_names[i - 1] if 0 < i <= len(self.q_type_names) else None
        rows = [e for e in self.q_all
                if (not q or q in e["name"].lower() or q in e["client"].lower())
                and (only is None or e["result"] in only) and (kind is None or e["qtype"] == kind)]
        shown = rows[-QUERY_ROWS:]
        self.q_stack.set_visible_child_name("list")
        blocked = sum(e["result"] in QUERY_BLOCKED for e in rows)
        text = f"{len(rows)} of the last {len(self.q_all)} queries"
        if blocked:
            text += f" · {blocked} blocked"
        if len(rows) > len(shown):
            text += f" · latest {len(shown)} shown"
        self.q_count.set_label(text)
        section = self.cfg.get("blocked_names")
        names_rule = isinstance(section, dict) and bool(section.get("blocked_names_file"))
        self.q_banner.set_revealed(names_rule and not self.block_log_path()
                                   and any(e["result"] in QUERY_BLOCKED for e in self.q_all))
        prev = self.q_shown
        if shown == prev and not jump:
            return
        grew = prev is not None and shown[:len(prev)] == prev
        stick = jump or not grew or (self.q_live.get_active() and self.q_near_end())
        today = time.strftime("%Y-%m-%d")
        if not grew:
            clear_rows(self.q_list)
        for e in shown[len(prev):] if grew else shown:
            self.q_list.append(self.query_row(e, today))
        self.q_shown = shown
        self.q_stick = stick
        if stick:
            self.q_pin()

    def query_row(self, e, today):
        via = "" if e["server"] == "-" else e["server"] + (f" via {e['relay']}" if e["relay"] != "-" else "")
        when = e["time"][11:] if e["time"].startswith(today) else e["time"]
        why = f"blocked by {e['why']}" if e.get("why") else ""
        parts = (when, e["qtype"], e["client"], e["ms"], via, why)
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
        self.save_log_path("query_log", "file", path)

    def enable_block_log(self):
        folder = os.path.dirname(self.query_log_path() or QUERY_LOG_FILE)
        self.save_log_path("blocked_names", "log_file", os.path.join(folder, "blocked-names.log"))

    def save_log_path(self, section, key, path):
        if self.apply_btn.get_visible():
            self.toast("Apply or revert your other changes first")
            return
        if not self.config_text.strip():
            self.toast("The config is not loaded; pick the file on the Advanced page")
            return
        text = set_section_key(self.config_text, section, key, quote(path))
        folder = os.path.dirname(path)
        if not path or os.path.isdir(folder):
            self.write_main(text)
            return
        run(["systemctl", "show", SERVICE, "-p", "User", "--value"],
            lambda rc, out: self.write_main(text, (folder, out.strip() if rc == 0 else "", str(os.getuid()))))
