    def run_system_dns(self):
        target = self.system_dns_target()
        if not target:
            return
        snapshot = [{k: x[k] for k in ("link", "servers", "domains", "default")} for x in self.hijack]
        conf = (f"[Resolve]\nDNS=\nDNS={target}\nDomains=~.\nDNSOverTLS=no\nFallbackDNS=\n"
                f"# dnscrypt-gui-links: {json.dumps(snapshot)}\n")
        link_cmds = []
        for x in self.hijack:
            link = shlex.quote(x["link"])
            rest = [d for d in x["domains"] if d != "~."]
            if "~." in x["domains"] and not rest:
                link_cmds.append(f"resolvectl revert {link}")
                continue
            link_cmds.append(f"resolvectl default-route {link} no")
            if "~." in x["domains"]:
                link_cmds.append(f"resolvectl domain {link} " + " ".join(shlex.quote(d) for d in rest))
        # restarting resolved drops runtime link settings, so links are adjusted afterwards
        dropin = shlex.quote(DNS_DROPIN)
        script = "\n".join([
            f"d={shlex.quote(os.path.dirname(DNS_DROPIN))}",
            'install -d -m 755 "$d" && t=$(mktemp "$d/.tmp.XXXXXX") || exit 1',
            f'if cat > "$t" && chmod 644 "$t" && mv -f "$t" {dropin} && systemctl restart systemd-resolved; '
            'then :; else rm -f "$t"; exit 1; fi',
            "sleep 1", *[f"{c} || true" for c in link_cmds],
            "ok=0",
            "for i in 1 2 3 4 5; do getent ahosts example.com >/dev/null 2>&1 && ok=1 && break; sleep 2; done",
            'if [ "$ok" = 0 ]; then',
            f"  rm -f {dropin}; systemctl restart systemd-resolved; sleep 1",
            *[f"  {c} || true" for c in link_restore_cmds(snapshot)],
            "  exit 3",
            "fi"])

        def finished(rc, out):
            if rc == 3:
                self.toast("Lookups failed after the change, so your previous DNS settings were put back")
            elif rc:
                self.toast(f"Could not change system DNS: {out or 'cancelled'}")
            else:
                self.toast("System DNS now goes through dnscrypt-proxy", "Undo", self.restore_system_dns)
            self.refresh_status()

        run(["pkexec", "sh", "-c", script], finished, stdin=conf)

    def restore_system_dns(self):
        def done(rc, out):
            if rc:
                self.toast(f"Restore failed: {out or 'cancelled'}")
            else:
                self.toast("Previous system DNS settings restored")
            self.refresh_status()

        script = "\n".join([f"rm -f {shlex.quote(DNS_DROPIN)} && systemctl restart systemd-resolved || exit 1",
                            "sleep 1", *[f"{c} || true" for c in link_restore_cmds(saved_links())]])
        run(["pkexec", "sh", "-c", script], done)
    def on_boot_toggled(self, row, _p):
        verb = "enable" if row.get_active() else "disable"

        def done(rc, out):
            if rc:
                self.toast(f"Could not {verb}: {out or 'cancelled'}")
                self.refresh_status()
            else:
                self.toast(f"Service {verb}d")

        run(["pkexec", "systemctl", verb, SERVICE], done)

    def service_action(self, action):
        def done(rc, out):
            for b in (self.toggle_btn, self.restart_btn):
                b.set_sensitive(True)
            if rc:
                self.toast(f"systemctl {action} failed: {out or 'cancelled'}")
            self.refresh_status()
            self.refresh_logs()

        for b in (self.toggle_btn, self.restart_btn):
            b.set_sensitive(False)
        run(["pkexec", "systemctl", action, SERVICE], done)
        after(1500, self.refresh_status)
    def create_cache_dir(self):
        dirs = " ".join(shlex.quote(d) for d in self.cache_missing)

        def got_user(rc, out):
            user = out.strip() if rc == 0 else ""
            owner = f"-o {shlex.quote(user)} " if user else ""
            script = (f"install -d -m 755 {owner}{dirs} && (restorecon {dirs} 2>/dev/null || true) "
                      f"&& systemctl restart {shlex.quote(SERVICE)}")

            def done(rc, out):
                if rc:
                    self.toast(f"Could not create the folder: {out or 'cancelled'}")
                    return
                self.cache_files, self.cache_names, self.cache_missing = [], [], []
                self.update_warnings()
                self.toast("Cache folder created, service restarted")
                self.after_restart()
                after(20000, self.probe_cache)

            run(["pkexec", "sh", "-c", script], done)

        run(["systemctl", "show", SERVICE, "-p", "User", "--value"], got_user)
    def restore_backup(self):
        script = 'cp -f "$1.bak" "$1" && systemctl restart "$2"'

        def done(rc, out):
            if rc:
                self.toast(f"Restore failed: {out or 'no backup or cancelled'}")
                return
            self.toast("Previous config restored")
            self.load_config()
            self.after_restart()

        run(["pkexec", "sh", "-c", script, "sh", self.config_path, SERVICE], done)
    def priv_write(self, path, text, done, backup, folder=("", "", "")):
        script = ('f=$1; if [ -n "$4" ]; then install -d -m 755 "$4" && { [ -z "$5" ] || chown "$5" "$4"; } '
                  '&& { restorecon "$4" 2>/dev/null || true; } || exit 1; '
                  'if [ -n "$6" ]; then ' + GRANT_READ.format(u="$6", d="$4") + ' || true; fi; fi; '
                  'if [ "$2" = 1 ] && [ -e "$f" ]; then cp -f --remove-destination "$f" "$f.bak" || exit 1; fi; '
                  't=$(mktemp "$f.XXXXXX") || exit 1; '
                  'if cat > "$t" && chmod 644 "$t" && mv -f "$t" "$f" && systemctl restart "$3"; '
                  'then :; else rm -f "$t"; exit 1; fi')
        run(["pkexec", "sh", "-c", script, "sh", path, "1" if backup else "0", SERVICE, *folder], done, stdin=text)

    def allow_query_log(self, path):
        grant = GRANT_READ.format(u="$3", d="$1")
        script = (f'{grant} && {{ [ ! -e "$2" ] || setfacl -m "u:$3:r" "$2"; }} '
                  '|| { chmod 755 "$1" && { [ ! -e "$2" ] || chmod 644 "$2"; }; }')

        def done(rc, out):
            self.toast("You can read the query log now" if rc == 0 else f"Could not change access: {out or 'cancelled'}")
            self.refresh_queries(True)

        run(["pkexec", "sh", "-c", script, "sh", os.path.dirname(path), path, str(os.getuid())], done)
