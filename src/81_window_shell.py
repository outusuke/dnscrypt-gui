    def __init__(self, app):
        super().__init__(application=app, title=APP_NAME, default_width=1200, default_height=740)
        self.set_size_request(480, 400)
        self.config_path = find_config()
        self.config_text = ""
        self.cfg = {}
        self.loading = False
        self.active = False
        self.original = {}
        self.original_selected = set()
        self.selected = set()
        self.resolvers = []
        self.relays = []
        self.relay_sel = set()
        self.original_relay_sel = set()
        self.resolver_note = ""
        self.fields = {}
        self.log_lines = []
        self.shown_logs = None
        self.dns_local = True
        self.conflict = None
        self.resolved_ok = False
        self.hijack = []
        self.cache_files = []
        self.cache_names = []
        self.cache_missing = []

        self.stack = Adw.ViewStack()
        self.toasts = Adw.ToastOverlay()
        self.banner = Adw.Banner(use_markup=False)
        self.banner_action = None
        self.banner.connect("button-clicked", lambda _b: self.banner_action and self.banner_action())

        header = Adw.HeaderBar()
        switcher = Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)
        reload_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Reload config from disk")
        reload_btn.connect("clicked", lambda _b: self.reload())
        header.pack_start(reload_btn)
        about_btn = Gtk.Button(icon_name="help-about-symbolic", tooltip_text="About")
        about_btn.connect("clicked", lambda _b: self.show_about())
        header.pack_end(about_btn)
        self.apply_btn = Gtk.Button(label="Apply", visible=False, css_classes=["suggested-action"],
                                    tooltip_text="Write changes and restart the service (Ctrl+S)")
        self.apply_btn.connect("clicked", lambda _b: self.apply())
        self.revert_btn = Gtk.Button(label="Revert", visible=False)
        self.revert_btn.connect("clicked", lambda _b: self.fill())
        header.pack_end(self.apply_btn)
        header.pack_end(self.revert_btn)

        for page, name, title, icon in (
            (self.build_status(), "status", "Status", "security-high-symbolic"),
            (self.build_servers(), "servers", "Servers", "network-server-symbolic"),
            (self.build_relays(), "relays", "Relays", "network-workgroup-symbolic"),
            (self.build_settings(), "settings", "Settings", "emblem-system-symbolic"),
            (self.build_rules(), "rules", "Filters", "action-unavailable-symbolic"),
            (self.build_logs(), "logs", "Logs", "text-x-generic-symbolic"),
            (self.build_raw(), "raw", "Advanced", "document-edit-symbolic"),
        ):
            self.stack.add_titled_with_icon(page, name, title, icon)
        self.stack.connect("notify::visible-child-name", self.on_page_changed)

        view = Adw.ToolbarView()
        view.add_top_bar(header)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.stack.set_vexpand(True)
        body.append(self.banner)
        body.append(self.stack)
        view.set_content(body)
        switcher_bar = Adw.ViewSwitcherBar(stack=self.stack)
        view.add_bottom_bar(switcher_bar)
        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 1140sp"))
        narrow.add_setter(switcher, "visible", False)
        narrow.add_setter(switcher_bar, "reveal", True)
        self.add_breakpoint(narrow)
        self.toasts.set_child(view)
        self.set_content(self.toasts)
        self.connect("close-request", self.on_close_request)
        keys = Gtk.ShortcutController()
        keys.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string("<Control>s"),
                                           Gtk.CallbackAction.new(self.on_save_shortcut)))
        for combo, on in (("<Control>a", True), ("<Control><Shift>a", False)):
            keys.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string(combo),
                                               Gtk.CallbackAction.new(lambda *_, on=on: self.select_shown(on, True))))
        self.add_controller(keys)

        self.load_config()
        self.refresh_status()
        binary = shutil.which(SERVICE)
        self.version_row.set_subtitle("dnscrypt-proxy not found in PATH")
        if binary:
            run([binary, "-version"], lambda rc, out: self.version_row.set_subtitle(out.splitlines()[0] if out else "unknown"))
        self.probe_cache()
        GLib.timeout_add_seconds(30, self.probe_cache)
        GLib.timeout_add_seconds(4, self.refresh_status)
        GLib.timeout_add_seconds(3, self.follow_tick)

    def toast(self, text, button=None, cb=None):
        long = len(text) > 60
        t = Adw.Toast(title=text, timeout=12 if long else 6)
        t.set_use_markup(False)
        if long:
            t.set_custom_title(Gtk.Label(label=text, wrap=True, max_width_chars=48, xalign=0))
        if button:
            t.set_button_label(button)
            t.connect("button-clicked", lambda _t: cb())
        self.toasts.add_toast(t)

    def mark_dirty(self):
        if not self.loading:
            self.apply_btn.set_visible(True)
            self.revert_btn.set_visible(True)
            self.update_warnings()

    def clear_dirty(self):
        self.apply_btn.set_visible(False)
        self.revert_btn.set_visible(False)

    def on_save_shortcut(self, *_):
        if self.apply_btn.get_visible() and self.apply_btn.get_sensitive():
            self.apply()
        return True

    def select_shown(self, on, shortcut=False):
        page = self.stack.get_visible_child_name()
        if shortcut and (isinstance(self.get_focus(), Gtk.Editable) or page not in ("servers", "relays")):
            return False
        if page == "relays":
            names = {r.res["name"] for r in list_rows(self.relay_list) if self.relay_filter(r)}
            self.set_relay_selection(self.relay_sel | names if on else self.relay_sel - names)
        else:
            names = {r.res["name"] for r in list_rows(self.server_list) if self.server_filter(r)}
            self.set_selection(self.selected | names if on else self.selected - names)
        return True

    def on_close_request(self, _w):
        if not self.apply_btn.get_visible():
            return False
        self.confirm_discard(self.destroy)
        return True

    def reload(self):
        if self.apply_btn.get_visible():
            self.confirm_discard(self.load_config)
        else:
            self.load_config()

    def confirm_discard(self, proceed):
        dialog = Adw.MessageDialog(transient_for=self, heading="Discard unsaved changes?",
                                   body="Changes you have not applied will be lost.")
        dialog.add_response("cancel", "Keep Editing")
        dialog.add_response("discard", "Discard")
        dialog.set_response_appearance("discard", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: proceed() if r == "discard" else None)
        dialog.present()

    def show_about(self):
        about = Adw.AboutDialog(
            application_name=APP_NAME,
            application_icon="security-high-symbolic",
            developer_name=AUTHOR,
            version=VERSION,
            developers=[AUTHOR + " " + AUTHOR_URL],
            comments="GTK4/libadwaita GUI for configuring and managing dnscrypt-proxy",
            website=REPO_URL,
            issue_url=REPO_URL + "/issues",
            copyright="\u00a9 2026 " + AUTHOR,
            license_type=Gtk.License.GPL_3_0,  # GPL_3_0 means "3 or later"; GPL_3_0_ONLY is the strict one
        )
        about.present(self)

    def on_page_changed(self, *_):
        if self.stack.get_visible_child_name() == "logs":
            self.refresh_logs()
            self.refresh_queries(True)
