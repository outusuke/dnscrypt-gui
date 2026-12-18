    def build_servers(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        top = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "start", "end"):
            getattr(top, f"set_margin_{m}")(18)

        self.search = Gtk.SearchEntry(placeholder_text="Search resolvers")
        self.search.connect("search-changed", lambda _s: self.server_list.invalidate_filter())
        top.append(self.search)

        chips = Gtk.Box(spacing=6)
        self.chip = {}
        for key, label in (("dnssec", "DNSSEC"), ("nolog", "No logging"), ("nofilter", "No filtering"),
                           ("selected", "Selected only")):
            b = Gtk.ToggleButton(label=label)
            b.connect("toggled", lambda _b: self.server_list.invalidate_filter())
            chips.append(b)
            self.chip[key] = b
        top.append(chips)

        protos = Gtk.Box(spacing=6)
        for name in ("DNSCrypt", "DoH", "ODoH", "DoT", "DoQ"):
            b = Gtk.ToggleButton(label=name, tooltip_text="Show only the selected protocols")
            b.connect("toggled", lambda _b: self.server_list.invalidate_filter())
            protos.append(b)
            self.chip[f"proto:{name}"] = b
        top.append(protos)

        summary = Gtk.Box(spacing=8)
        self.server_summary = Gtk.Label(xalign=0, hexpand=True, wrap=True, css_classes=["dim-label"])
        clear = Gtk.Button(label="Clear selection", css_classes=["flat"])
        clear.connect("clicked", lambda _b: self.set_selection(set()))
        self.refresh_btn = Gtk.Button(label="Download full list", css_classes=["flat"],
                                      tooltip_text="Fetch the signed resolver list so every server can be browsed")
        self.refresh_btn.connect("clicked", lambda _b: self.download_resolvers())
        summary.append(self.server_summary)
        pick = Gtk.Button(label="Select all shown", css_classes=["flat"],
                          tooltip_text="Select every resolver matching the search and filters (Ctrl+A)")
        pick.connect("clicked", lambda _b: self.select_shown(True))
        summary.append(self.refresh_btn)
        summary.append(pick)
        summary.append(clear)
        top.append(summary)
        self.server_source = Gtk.Label(xalign=0, wrap=True, css_classes=["dim-label", "caption"])
        top.append(self.server_source)
        box.append(top)

        self.server_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        self.server_list.set_filter_func(self.server_filter)
        self.server_list.set_placeholder(Gtk.Label(label="No resolvers match your filters", margin_top=24,
                                                   margin_bottom=24, css_classes=["dim-label"]))
        clamp = Adw.Clamp(maximum_size=760, child=self.server_list)
        for m in ("bottom", "start", "end"):
            getattr(clamp, f"set_margin_{m}")(18)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(clamp)

        self.download_btn = Gtk.Button(label="Download resolver list", halign=Gtk.Align.CENTER,
                                       css_classes=["pill", "suggested-action"])
        self.download_btn.connect("clicked", lambda _b: self.download_resolvers())
        empty = Adw.StatusPage(
            icon_name="system-search-symbolic", title="No resolver list found",
            description="dnscrypt-proxy has not downloaded its list yet, or it is not readable by your user. "
                        "A download is checked against the minisign key in your config before it is saved.")
        empty.set_child(self.download_btn)
        if not verification_available():
            empty.set_description("Downloads are checked against the minisign key in your config, which needs "
                                  "python3-cryptography (or the minisign tool). Install one to enable this.")
            for b in (self.download_btn, self.refresh_btn):
                b.set_sensitive(False)
                b.set_tooltip_text("Install python3-cryptography or minisign to verify downloads")

        self.server_stack = Gtk.Stack(vexpand=True)
        self.server_stack.add_named(scroll, "list")
        self.server_stack.add_named(empty, "empty")
        box.append(self.server_stack)
        return box

    def missing_odoh_sources(self):
        have = {os.path.basename(src.get("cache_file", "")) for src in self.cfg.get("sources", {}).values()}
        return [t for t in EXTRA_SOURCES if t[0].startswith("odoh") and t[3] not in have]

    def warnings(self):
        out = []
        by_name = {r["name"]: r for r in self.resolvers}
        protos = {by_name[n]["proto"] for n in self.selected if n in by_name}
        if self.current("odoh_servers"):
            missing = self.missing_odoh_sources()
            if missing:
                names = " or ".join(t[0] for t in missing)
                out.append((f"Oblivious DoH is on, but your config has no {names} source, so it won't work",
                            "Add sources and apply", self.add_odoh_sources))
        if self.relay_sel and protos and not protos & {"DNSCrypt", "ODoH"}:
            out.append((f"Relays only work with DNSCrypt and ODoH resolvers. Your selected resolvers use "
                        f"{', '.join(sorted(protos))}, so they connect directly", None, None))
        if not self.current("listen_addresses"):
            out.append(("No listen address is set, so dnscrypt-proxy has nothing to listen on", None, None))
        if self.cache_missing:
            out.insert(0, (f"{self.cache_missing[0]} doesn't exist, so dnscrypt-proxy can't save its resolver lists",
                           "Create it", self.create_cache_dir))
        elif self.cache_files:
            unused = self.unused_sources()
            if unused:
                out.append((f"{', '.join(unused)} can't be cached and isn't used while Oblivious DoH is off",
                            "Remove", self.confirm_remove_sources))
            else:
                out.append((f"dnscrypt-proxy can't save {', '.join(self.cache_files)}; "
                            "the first download error in the logs shows why", "Open logs",
                            lambda: self.stack.set_visible_child_name("logs")))
        if self.current("cache_min_ttl") > self.current("cache_max_ttl"):
            out.append(("Minimum cache TTL is higher than the maximum", None, None))
        relay_proto = {r["name"]: r["proto"] for r in self.relays}
        own_routes = [r for r in self.routes() if r.get("server_name") != "*"]
        if ("ODoH" in protos and not own_routes
                and not any(relay_proto.get(n, "ODoH relay") == "ODoH relay" for n in self.relay_sel)):
            out.append(("ODoH resolvers need an ODoH relay, and none is selected" if self.relay_sel
                        else "ODoH resolvers need a relay in front of them", "Choose relays",
                        lambda: self.stack.set_visible_child_name("relays")))
        return out

    def update_warnings(self):
        found = self.warnings()
        self.banner_action = found[0][2] if found else None
        if found:
            msg, label, _action = found[0]
            self.banner.set_title(msg + (f" (+{len(found) - 1} more)" if len(found) > 1 else ""))
            self.banner.set_button_label(label or "")
        self.banner.set_revealed(bool(found))

    def unused_sources(self):
        if self.current("odoh_servers"):
            return []
        return [n for n in self.cache_names if n.lower().startswith("odoh")]

    def probe_cache(self):
        def got_log(rc, out):
            paths = sorted(set(re.findall(r"Couldn't (?:write|update) cache file \[([^\]]+)\]", out)))
            files = sorted({os.path.basename(f) for f in paths})
            sources = self.cfg.get("sources", {})
            by_file = {os.path.basename(src.get("cache_file", "")): name for name, src in sources.items()}
            names = [by_file[f] for f in files if f in by_file]
            known = set(CACHE_DIRS) | {os.path.dirname(src["cache_file"]) for src in sources.values()
                                       if os.path.isabs(src.get("cache_file", ""))}
            missing = sorted({d for d in map(os.path.dirname, paths) if d in known and os.path.normpath(d) == d
                       and d.startswith(("/var/cache/", "/var/lib/")) and not os.path.isdir(d)})
            if (files, names, missing) != (self.cache_files, self.cache_names, self.cache_missing):
                self.cache_files, self.cache_names, self.cache_missing = files, names, missing
                self.update_warnings()

        def got_id(rc, out):
            inv = out.strip()
            # only the current run counts, so a fixed config stops warning
            cmd = ["journalctl", f"_SYSTEMD_INVOCATION_ID={inv}"] if rc == 0 and inv else ["journalctl", "-u", SERVICE]
            run(cmd + ["-n", "300", "--no-pager", "-o", "cat"], got_log, timeout=20)

        run(["systemctl", "show", SERVICE, "-p", "InvocationID", "--value"], got_id)
        return True
    def confirm_remove_sources(self):
        names = self.unused_sources()
        if not names:
            return
        dialog = Adw.MessageDialog(
            transient_for=self, heading="Remove unused ODoH sources?",
            body=f"{', '.join(names)} will be removed from your config. dnscrypt-proxy keeps failing to "
                 "cache them and doesn't use them while Oblivious DoH is off. A backup of the config is kept.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("remove", "Remove")
        dialog.set_response_appearance("remove", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: self.remove_unused_sources(names) if r == "remove" else None)
        dialog.present()

    def remove_unused_sources(self, names):
        text, _ = self.pending_text()
        self.cache_files, self.cache_names = [], []
        self.write_main(remove_sources(text, names))
        after(15000, self.probe_cache)

    def add_odoh_sources(self):
        text, _ = self.pending_text()
        cache_dir = next((os.path.dirname(s["cache_file"]) for s in self.cfg.get("sources", {}).values()
                          if os.path.isabs(s.get("cache_file", ""))), "")
        blocks = [f"[sources.{name}]\n  urls = {toml_list(urls[:2])}\n"
                  f"  cache_file = {quote(os.path.join(cache_dir, cf))}\n"
                  f"  minisign_key = {quote(key)}\n  refresh_delay = 24\n  prefix = ''\n"
                  for name, urls, key, cf in self.missing_odoh_sources()]
        self.write_main(text.rstrip("\n") + "\n\n" + "\n".join(blocks))

    def build_relays(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        top = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "start", "end"):
            getattr(top, f"set_margin_{m}")(18)
        self.relay_search = Gtk.SearchEntry(placeholder_text="Search relays")
        self.relay_search.connect("search-changed", lambda _s: self.relay_list.invalidate_filter())
        self.relay_summary = Gtk.Label(xalign=0, wrap=True, css_classes=["dim-label"])
        top.append(self.relay_search)
        top.append(self.relay_summary)
        actions = Gtk.Box(spacing=8)
        pick = Gtk.Button(label="Select all shown", css_classes=["flat"],
                          tooltip_text="Select every relay matching the search (Ctrl+A)")
        pick.connect("clicked", lambda _b: self.select_shown(True))
        clear = Gtk.Button(label="Clear selection", css_classes=["flat"])
        clear.connect("clicked", lambda _b: self.set_relay_selection(set()))
        actions.append(pick)
        actions.append(clear)
        top.append(actions)
        box.append(top)

        self.relay_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        self.relay_list.set_filter_func(self.relay_filter)
        self.relay_list.set_placeholder(Gtk.Label(
            label="No relays match your search", margin_top=24,
            margin_bottom=24, css_classes=["dim-label"]))
        clamp = Adw.Clamp(maximum_size=760, child=self.relay_list)
        for m in ("bottom", "start", "end"):
            getattr(clamp, f"set_margin_{m}")(18)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(clamp)

        self.relay_download_btn = Gtk.Button(label="Download relay lists", halign=Gtk.Align.CENTER,
                                             css_classes=["pill", "suggested-action"])
        self.relay_download_btn.connect("clicked", lambda _b: self.download_resolvers())
        empty = Adw.StatusPage(
            icon_name="network-workgroup-symbolic", title="No relay list found",
            description="The relay lists have not been downloaded yet, or are not readable by your user. "
                        "Each download is checked against the minisign key in your config before it is saved.")
        empty.set_child(self.relay_download_btn)
        if not verification_available():
            self.relay_download_btn.set_sensitive(False)
            self.relay_download_btn.set_tooltip_text("Install python3-cryptography or minisign to verify downloads")

        self.relay_stack = Gtk.Stack(vexpand=True)
        self.relay_stack.add_named(scroll, "list")
        self.relay_stack.add_named(empty, "empty")
        box.append(self.relay_stack)
        return box

    def relay_filter(self, row):
        q = self.relay_search.get_text().lower()
        return not q or q in row.res["name"].lower() or q in row.res["desc"].lower()

    def rebuild_relays(self):
        clear_rows(self.relay_list)
        for r in self.relays:
            row = Adw.ActionRow(title=GLib.markup_escape_text(r["name"]),
                                subtitle=GLib.markup_escape_text(r["desc"]), subtitle_lines=2,
                                tooltip_text=r["desc"] or None)
            row.res = r
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER, active=r["name"] in self.relay_sel)
            check.connect("toggled", self.on_relay_toggled, r["name"])
            row.add_prefix(check)
            row.set_activatable_widget(check)
            row.add_suffix(Gtk.Label(label=r["proto"], css_classes=["dim-label", "caption"]))
            self.relay_list.append(row)
        self.update_relay_summary()

    def on_relay_toggled(self, check, name):
        if self.loading:
            return
        (self.relay_sel.add if check.get_active() else self.relay_sel.discard)(name)
        self.update_relay_summary()
        self.mark_dirty()

    def set_relay_selection(self, names):
        self.relay_sel = set(names)
        self.loading = True
        for row in list_rows(self.relay_list):
            row.get_activatable_widget().set_active(row.res["name"] in self.relay_sel)
        self.loading = False
        self.update_relay_summary()
        self.mark_dirty()

    def update_relay_summary(self):
        n = len(self.relay_sel)
        self.relay_stack.set_visible_child_name("list" if self.relays else "empty")
        self.relay_summary.set_text(
            "No relays selected: resolvers see your IP address directly" if not n
            else f"{n} selected. DNSCrypt and ODoH resolvers connect through these; DoH resolvers always connect directly")

    def routes(self):
        return self.cfg.get("anonymized_dns", {}).get("routes", [])

    def wildcard_via(self):
        return next((r.get("via", []) for r in self.routes() if r.get("server_name") == "*"), [])

    def new_routes(self):
        # Per-server routes are left alone; the GUI only manages the "*" route
        keep = [r for r in self.routes() if r.get("server_name") != "*"]
        if self.relay_sel:
            keep.append({"server_name": "*", "via": sorted(self.relay_sel)})
        return keep

    def server_filter(self, row):
        r = row.res
        q = self.search.get_text().lower()
        if q and q not in r["name"].lower() and q not in r["desc"].lower() and q not in r["proto"].lower():
            return False
        wanted = [k[6:] for k, b in self.chip.items() if k.startswith("proto:") and b.get_active()]
        if wanted and r["proto"] not in wanted:
            return False
        for key in ("dnssec", "nolog", "nofilter"):
            if self.chip[key].get_active() and not r[key]:
                return False
        return not (self.chip["selected"].get_active() and r["name"] not in self.selected)

    def load_resolvers(self):
        cfg_dir = os.path.dirname(self.config_path)
        dirs = [cfg_dir] + CACHE_DIRS + [USER_CACHE]
        candidates = []
        for src in self.cfg.get("sources", {}).values():
            cf = src.get("cache_file")
            if cf:
                candidates += [cf] if os.path.isabs(cf) else [os.path.join(d, cf) for d in dirs]
        for d in dirs:
            candidates += sorted(glob.glob(os.path.join(d, "*.md")))

        seen_files, seen, out, used = set(), set(), [], []
        for p in candidates:
            real = os.path.realpath(p)
            if real in seen_files or not os.path.isfile(real) or not os.access(real, os.R_OK):
                continue
            seen_files.add(real)
            try:
                with open(real, encoding="utf-8", errors="replace") as f:
                    found = parse_resolvers(f.read())
            except OSError:
                continue
            fresh = [r for r in found if r["name"] not in seen]
            for r in fresh:
                if r["name"] not in seen:
                    seen.add(r["name"])
                    out.append(r)
            if any(r["proto"] not in RELAY_PROTOS for r in fresh):
                used.append(real)

        for name, entry in self.cfg.get("static", {}).items():
            r = make_entry(name, "Static entry from your config", entry.get("stamp", ""))
            if r and name not in seen:
                seen.add(name)
                out.append(r)
                used.append("[static]")

        self.relays = sorted((r for r in out if r["proto"] in RELAY_PROTOS), key=lambda r: r["name"].lower())
        out = [r for r in out if r["proto"] not in RELAY_PROTOS]
        unreadable = [d for d in CACHE_DIRS if os.path.isdir(d) and not os.access(d, os.R_OK | os.X_OK)]
        if out:
            note = f"{len(out)} resolvers from {', '.join(dict.fromkeys(used))}"
        elif unreadable:
            note = f"No list found; {unreadable[0]} is not readable by your user"
        else:
            note = "No resolver list found on this system"
        return sorted(out, key=lambda r: r["name"].lower()), note

    def fetch_targets(self):
        out = []
        for name, src in self.cfg.get("sources", {}).items():
            urls = src.get("urls") or ([src["url"]] if src.get("url") else [])
            urls = [u for u in urls if u.startswith(("https://", "http://"))]
            key = src.get("minisign_key")
            cache_file = os.path.basename(src.get("cache_file", ""))
            if urls and key and cache_file:
                out.append((name, urls, key, cache_file))
        have = {t[3] for t in out}
        out += [d for d in (DEFAULT_SOURCE, *EXTRA_SOURCES) if d[3] not in have]
        return out

    def set_download_busy(self, busy):
        usable = verification_available() and not busy
        for b in (self.download_btn, self.refresh_btn, self.relay_download_btn):
            b.set_sensitive(usable)
        self.download_btn.set_label("Downloading…" if busy else "Download resolver list")
        self.relay_download_btn.set_label("Downloading…" if busy else "Download relay lists")

    def download_resolvers(self):
        if not verification_available():
            self.toast("Install python3-cryptography or minisign to verify downloads")
            return
        sources = self.fetch_targets()
        self.set_download_busy(True)

        def work():
            try:
                ok, errors = fetch_sources(sources, USER_CACHE)
            except (OSError, VerifyUnavailable) as e:
                ok, errors = [], [str(e) or "no signature verifier available"]

            def finish():
                self.set_download_busy(False)
                if ok:
                    self.resolvers, self.resolver_note = self.load_resolvers()
                    self.rebuild_servers()
                    self.rebuild_relays()
                if errors:
                    self.toast(f"Not saved, verification failed — {errors[0]}")
                elif ok:
                    self.toast(f"Downloaded and verified: {', '.join(ok)}")
                return False

            GLib.idle_add(finish)

        threading.Thread(target=work, daemon=True).start()

    def rebuild_servers(self):
        clear_rows(self.server_list)
        for r in self.resolvers:
            row = Adw.ActionRow(title=GLib.markup_escape_text(r["name"]),
                                subtitle=GLib.markup_escape_text(r["desc"]), subtitle_lines=2,
                                tooltip_text=r["desc"] or None)
            row.res = r
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER, active=r["name"] in self.selected)
            check.connect("toggled", self.on_server_toggled, r["name"])
            row.add_prefix(check)
            row.set_activatable_widget(check)
            tags = [r["proto"]]
            if r["dnssec"]:
                tags.append("DNSSEC")
            if r["nolog"]:
                tags.append("no logs")
            if r["nofilter"]:
                tags.append("unfiltered")
            row.add_suffix(Gtk.Label(label=" · ".join(tags), css_classes=["dim-label", "caption"]))
            self.server_list.append(row)
        # The official lists carry no DoT/DoQ stamps, so those chips end up disabled
        present = {r["proto"] for r in self.resolvers}
        for name in ("DNSCrypt", "DoH", "ODoH", "DoT", "DoQ"):
            b = self.chip[f"proto:{name}"]
            if name not in present:
                b.set_active(False)
            b.set_sensitive(name in present)
            b.set_tooltip_text("Show only the selected protocols" if name in present
                               else f"No {name} resolvers in the loaded lists")
        self.update_server_summary()

    def on_server_toggled(self, check, name):
        if self.loading:
            return
        (self.selected.add if check.get_active() else self.selected.discard)(name)
        self.update_server_summary()
        self.mark_dirty()
        if self.chip["selected"].get_active():
            self.server_list.invalidate_filter()

    def set_selection(self, names):
        self.selected = set(names)
        self.loading = True
        for row in list_rows(self.server_list):
            row.get_activatable_widget().set_active(row.res["name"] in self.selected)
        self.loading = False
        self.update_server_summary()
        self.mark_dirty()
        self.server_list.invalidate_filter()

    def update_server_summary(self):
        n = len(self.selected)
        self.server_stack.set_visible_child_name("list" if self.resolvers else "empty")
        self.server_source.set_text(self.resolver_note)
        self.server_summary.set_text(
            "Automatic: dnscrypt-proxy picks the fastest resolver that matches your filters" if not n
            else f"{n} selected: {', '.join(sorted(self.selected)[:4])}{'…' if n > 4 else ''}")
        self.servers_row.set_subtitle("Automatic (fastest matching your filters)" if not n
                                      else f"{n} chosen — {', '.join(sorted(self.selected)[:3])}{'…' if n > 3 else ''}")

    def build_settings(self):
        page = Adw.PreferencesPage()
        for title, desc, fields in build_groups():
            group = Adw.PreferencesGroup(title=title, description=desc)
            for f in fields:
                self.fields[f.key] = f
                f.connect(self.mark_dirty)
                group.add(f.row)
            page.add(group)
        return page

    def current(self, key):
        f = self.fields.get(key)
        return f.get() if f else self.cfg.get(key, [])
