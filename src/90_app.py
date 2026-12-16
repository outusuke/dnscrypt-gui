class App(Adw.Application):
    def __init__(self):
        super().__init__(application_id="local.DnscryptGui")

    def do_activate(self):
        (self.props.active_window or Window(self)).present()


if __name__ == "__main__":
    sys.exit(App().run(sys.argv))
