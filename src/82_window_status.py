    def build_status(self):
        self.status_page = Adw.StatusPage(icon_name="network-offline-symbolic", title="Checking…")
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24)

        buttons = Gtk.Box(spacing=12, halign=Gtk.Align.CENTER)
        self.toggle_btn = Gtk.Button(label="Start", css_classes=["pill", "suggested-action"])
        self.toggle_btn.connect("clicked", lambda _b: self.service_action("stop" if self.active else "start"))
        self.restart_btn = Gtk.Button(label="Restart", css_classes=["pill"])
        self.restart_btn.connect("clicked", lambda _b: self.service_action("restart"))
        buttons.append(self.toggle_btn)
        buttons.append(self.restart_btn)
        body.append(buttons)

        self.fix_btn = Gtk.Button(label="Listen on localhost only", halign=Gtk.Align.CENTER, visible=False,
                                  css_classes=["pill", "suggested-action"])
        self.fix_btn.connect("clicked", lambda _b: self.fix_listen())
        body.append(self.fix_btn)

        self.use_btn = Gtk.Button(label="Use for system DNS", halign=Gtk.Align.CENTER, visible=False,
                                  css_classes=["pill", "suggested-action"],
                                  tooltip_text="Route all lookups on this computer through dnscrypt-proxy")
        self.use_btn.connect("clicked", lambda _b: self.confirm_system_dns())
        self.undo_btn = Gtk.Button(label="Restore previous system DNS", halign=Gtk.Align.CENTER, visible=False,
                                   css_classes=["pill"])
        self.undo_btn.connect("clicked", lambda _b: self.restore_system_dns())
        body.append(self.use_btn)
        body.append(self.undo_btn)

        info = Adw.PreferencesGroup()
        self.boot_row = Adw.SwitchRow(title="Start at boot")
        self.boot_handler = self.boot_row.connect("notify::active", self.on_boot_toggled)
        info.add(self.boot_row)
        self.listen_row = Adw.ActionRow(title="Listening on", css_classes=["property"])
        self.sys_row = Adw.ActionRow(title="System DNS", css_classes=["property"])
        self.sys_fix = Gtk.Button(label="Fix", valign=Gtk.Align.CENTER, visible=False, css_classes=["flat"],
                                  tooltip_text="Stop other connections from overriding dnscrypt-proxy")
        self.sys_fix.connect("clicked", lambda _b: self.confirm_system_dns())
        self.sys_row.add_suffix(self.sys_fix)
        self.servers_row = Adw.ActionRow(title="Resolvers", css_classes=["property"])
        self.version_row = Adw.ActionRow(title="Version", css_classes=["property"])
        for r in (self.listen_row, self.sys_row, self.servers_row, self.version_row):
            info.add(r)
        body.append(info)

        test = Adw.PreferencesGroup(title="Test a lookup")
        self.test_name = Adw.EntryRow(title="Domain name", text="example.com", show_apply_button=True)
        self.test_name.connect("apply", lambda _r: self.run_test())
        self.test_type = Adw.ComboRow(title="Record type", model=Gtk.StringList.new(RECORD_TYPES))
        self.test_via = Adw.ComboRow(title="Ask", model=Gtk.StringList.new(["dnscrypt-proxy", "System resolver"]))
        for r in (self.test_name, self.test_type, self.test_via):
            test.add(r)
        body.append(test)
        self.test_out = Gtk.Label(xalign=0, wrap=True, selectable=True, css_classes=["monospace", "card"],
                                  visible=False)
        for m in ("top", "bottom", "start", "end"):
            getattr(self.test_out, f"set_margin_{m}")(0)
        self.test_out.set_margin_bottom(24)
        body.append(self.test_out)

        self.status_page.set_child(Adw.Clamp(maximum_size=620, child=body))
        return self.status_page

    def refresh_status(self):
        run(["systemctl", "is-active", SERVICE], self.on_active)
        run(["systemctl", "is-enabled", SERVICE], self.on_enabled)
        text = self.system_dns()
        if text:
            self.resolved_ok = False
            self.sys_row.set_subtitle(text)
        else:
            run(["resolvectl", "status", "--no-pager"], self.on_resolved, timeout=15)
        return True

    def on_resolved(self, rc, out):
        if rc:
            self.resolved_ok = False
            self.sys_row.set_subtitle("systemd-resolved is not responding")
            self.update_dns_buttons()
            return
        hosts = {"127.0.0.1", "::1", self.listen_target()[0]}

        def mine(addrs):
            return bool(addrs) and all(is_proxy_addr(a, hosts) for a in addrs)

        secs = parse_resolved(out)
        glob = next((x for x in secs if x["link"] is None), None)
        via = bool(glob) and mine(glob["servers"])
        self.hijack = [x for x in secs if x["link"] and x["servers"] and not mine(x["servers"])
                       and (x["default"] or "~." in x["domains"])]
        self.resolved_ok = True
        self.dns_via = via
        self.dns_local = via and not self.hijack
        if self.dns_local:
            text = "Routed through dnscrypt-proxy"
        else:
            parts = ["Global DNS goes to dnscrypt-proxy" if via else "Global DNS uses other servers"]
            if self.hijack:
                parts.append("overridden by " + ", ".join(x["link"] for x in self.hijack))
            text = "; ".join(parts)
        self.sys_row.set_subtitle(GLib.markup_escape_text(text))
        self.update_dns_buttons()

    def update_dns_buttons(self):
        self.use_btn.set_visible(self.resolved_ok and self.active and not self.dns_via)
        self.sys_fix.set_visible(self.resolved_ok and self.active and self.dns_via and not self.dns_local)
        self.undo_btn.set_visible(os.path.exists(DNS_DROPIN))

    def system_dns_target(self):
        host, port = self.listen_target()
        try:
            ip = ipaddress.ip_address(host)
            port = str(int(port))
            if not 0 < int(port) < 65536 or getattr(ip, "scope_id", None):
                return None
        except ValueError:
            return None
        host = str(ip)
        if port == "53":
            return host
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    def confirm_system_dns(self):
        target = self.system_dns_target()
        if not target:
            self.toast("The listen address has to be a plain IP and port to use it for system DNS")
            return
        lines = [f"All lookups on this computer will go to dnscrypt-proxy ({target}).",
                 "DNS servers set in systemd-resolved are replaced, and DNS-over-TLS is turned off for the "
                 "local hop only."]
        if self.hijack:
            lines.append("DNS from these connections is switched off for general lookups: "
                         + ", ".join(x["link"] for x in self.hijack) + ". Tools such as wg-quick set it "
                         "again when they reconnect.")
        lines.append("If dnscrypt-proxy doesn't answer a test lookup afterwards, the previous settings are "
                     "put back automatically. Stopping it later makes lookups fail until you restore them.")
        dialog = Adw.MessageDialog(transient_for=self, heading="Use dnscrypt-proxy for system DNS?",
                                   body="\n\n".join(lines))
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("apply", "Apply")
        dialog.set_response_appearance("apply", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: self.apply_system_dns() if r == "apply" else None)
        dialog.present()

    def apply_system_dns(self):
        dig = shutil.which("dig")
        if not dig:
            self.run_system_dns()
            return
        host, port = self.listen_target()

        def got(rc, out):
            if rc or not out.strip():
                self.toast("dnscrypt-proxy did not answer a test lookup, so system DNS was left unchanged")
            else:
                self.run_system_dns()

        run([dig, "+time=3", "+tries=1", "+short", "example.com", f"@{host}", "-p", port], got, timeout=15)
    def on_active(self, rc, out):
        self.active = out == "active"
        listen = ", ".join(self.current("listen_addresses"))
        if self.active:
            self.status_page.set_icon_name("security-high-symbolic")
            self.status_page.set_title("Running")
            self.status_page.set_description(
                f"Encrypting DNS queries on {listen}" if self.dns_local
                else f"Running on {listen}" if self.dns_via
                else f"Running on {listen}, but system DNS may not be pointed at it, "
                     "so some queries could bypass it")
            self.conflict = None
            self.fix_btn.set_visible(False)
            self.toggle_btn.set_label("Stop")
            self.toggle_btn.remove_css_class("suggested-action")
            self.toggle_btn.add_css_class("destructive-action")
        else:
            failed = out == "failed"
            if failed:
                self.probe_conflict()
            else:
                self.conflict = None
            self.show_stopped(failed)
            self.toggle_btn.set_label("Start")
            self.toggle_btn.remove_css_class("destructive-action")
            self.toggle_btn.add_css_class("suggested-action")
        self.update_dns_buttons()

    def show_stopped(self, failed):
        icon, title, desc = "network-offline-symbolic", "Stopped", "DNS queries are not being encrypted by this service"
        fixable = False
        if failed:
            icon, title, desc = "dialog-warning-symbolic", "Failed to start", "See the Logs page for details"
            if self.conflict:
                fixable = self.loopback_listen() != self.current("listen_addresses")
                title = "Port already in use"
                desc = (f"{self.conflict} is taken by another program, often systemd-resolved. "
                        + ("Listening on localhost only usually avoids the clash" if fixable
                           else "Pick a different address or port under Settings → General"))
        if os.path.exists(DNS_DROPIN):
            desc += ". System DNS still points at it, so lookups fail until you restore it"
        self.status_page.set_icon_name(icon)
        self.status_page.set_title(title)
        self.status_page.set_description(desc)
        self.fix_btn.set_visible(fixable)

    def probe_conflict(self):
        def got(rc, out):
            m = re.search(r"listen (?:udp|tcp) (\S+): bind: address already in use", out)
            found = m.group(1) if m else None
            if found != self.conflict:
                self.conflict = found
                if not self.active:
                    self.show_stopped(True)

        run(["journalctl", "-u", SERVICE, "-n", "30", "--no-pager", "-o", "cat"], got, timeout=20)

    def loopback_listen(self):
        out = []
        for a in self.current("listen_addresses"):
            host, sep, port = a.rpartition(":")
            if not sep:
                host, port = "", a
            host = host.strip("[]")
            if host in ("", "0.0.0.0"):
                a = f"127.0.0.1:{port}"
            elif host == "::":
                a = f"[::1]:{port}"
            if a not in out:
                out.append(a)
        return out

    def fix_listen(self):
        self.fields["listen_addresses"].set(self.loopback_listen())
        self.apply()

    def on_enabled(self, rc, out):
        self.boot_row.handler_block(self.boot_handler)
        self.boot_row.set_active(out == "enabled")
        self.boot_row.handler_unblock(self.boot_handler)
    def system_dns(self):
        self.dns_local = self.dns_via = True  # unknown or empty shouldn't trigger the warning
        try:
            with open("/etc/resolv.conf") as f:
                ns = [l.split()[1] for l in f if l.startswith("nameserver") and len(l.split()) > 1]
        except OSError:
            return "unknown"
        if not ns:
            return "none configured"
        if ns == ["127.0.0.53"] and shutil.which("resolvectl"):
            return None
        local = any(n in ("127.0.0.1", "::1") for n in ns)
        self.dns_local = self.dns_via = local
        return f"{', '.join(ns)} — " + ("local resolver" if local else "may not be using dnscrypt-proxy")

    def listen_target(self):
        addr = (self.current("listen_addresses") or ["127.0.0.1:53"])[0]
        host, _, port = addr.rpartition(":")
        host = host.strip("[]")
        if host in ("", "0.0.0.0"):
            host = "127.0.0.1"
        elif host == "::":
            host = "::1"
        return host, port or "53"

    def run_test(self):
        name = self.test_name.get_text().strip()
        if not name:
            return
        rtype = RECORD_TYPES[self.test_type.get_selected()]
        local = self.test_via.get_selected() == 0
        self.test_out.set_visible(True)
        self.test_out.set_text("Querying…")
        dig = shutil.which("dig")
        if dig:
            cmd = [dig, "+time=3", "+tries=1", "+noall", "+answer", "+stats", name, rtype]
            if local:
                host, port = self.listen_target()
                cmd += [f"@{host}", "-p", port]
            run(cmd, lambda rc, out: self.test_out.set_text(out or "No answer"), timeout=15)
            return
        if local:
            self.toast("Install dig (dnsutils / bind-utils) to query dnscrypt-proxy directly")

        def work():
            t0 = time.monotonic()
            try:
                infos = socket.getaddrinfo(name, None)
                result = ", ".join(sorted({i[4][0] for i in infos}))
                result += f"\n{(time.monotonic() - t0) * 1000:.0f} ms (system resolver)"
            except OSError as e:
                result = f"Failed: {e}"

            def show():
                self.test_out.set_text(result)
                return False

            GLib.idle_add(show)

        threading.Thread(target=work, daemon=True).start()
