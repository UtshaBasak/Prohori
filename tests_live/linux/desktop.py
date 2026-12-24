# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A desktop that only prints the notifications it gets, for the live tests. It is started with
the system's own Python (``python3-dbus``, ``python3-gi``) on a user's message bus."""

import dbus  # type: ignore[import-not-found,import-untyped,unused-ignore]
import dbus.mainloop.glib  # type: ignore[import-not-found,import-untyped,unused-ignore]
import dbus.service  # type: ignore[import-not-found,import-untyped,unused-ignore]
from gi.repository import (  # type: ignore[import-not-found,import-untyped,unused-ignore]
    GLib,
)

NAME = "org.freedesktop.Notifications"


class Desktop(dbus.service.Object):  # type: ignore[misc,unused-ignore]
    @dbus.service.method(NAME, in_signature="susssasa{sv}i", out_signature="u")  # type: ignore[untyped-decorator,unused-ignore]
    def Notify(self, app, old, icon, title, text, actions, hints, life):  # type: ignore[no-untyped-def]  # noqa: N802
        print(f"{app}|{title}|{text}", flush=True)
        return 1


if __name__ == "__main__":
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    name = dbus.service.BusName(NAME, dbus.SessionBus())
    desktop = Desktop(name, "/org/freedesktop/Notifications")
    assert desktop
    print("ready", flush=True)
    GLib.MainLoop().run()
