# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the app can do about this PC: answer a question, take something back, make a fix, choose how
far Prohori may go. Nothing else can be asked for (ADR-0198).

Each goes the way the command line goes: the installed service's own program is started behind the
administrator prompt of the system, with one of the actions it knows. The app itself never gets
such rights. What an action is about is looked up at the service first; a name it does not know is
refused.
"""

import shutil
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import typer

from prohori.cli import service as service_cli
from prohori.desktop.checks import documents
from prohori.desktop.guardian import Guardian
from prohori.desktop.plans import ActError, Planned
from prohori.desktop.updates import numbers
from prohori.endpoint import neighbours
from prohori.endpoint.checkup.fixes import FIXES
from prohori.endpoint.policy.templates import WHAT, Level
from prohori.endpoint.sensors.sysmon import Plan, plan
from prohori.endpoint.service import ProtocolError, ServiceUnavailableError, admin
from prohori.endpoint.service.layout import DEFAULT_LAYOUT, EXE_NAME
from prohori.reports import clean
from prohori.ui.pc import NotAnsweredError, NotRunningError, ThisPc
from prohori.version import __version__


class Act(StrEnum):
    APPROVE = "approve"
    DECLINE = "decline"
    UNDO = "undo"
    FIX = "fix"
    UNFIX = "unfix"
    LEVEL = "level"
    #: Everything at once, for when something on the PC no longer works.
    RELEASE = "release"
    #: The background service: on, paused, taken away; and Microsoft's tool that tells it more.
    WATCH = "watch"
    UPDATE = "update"
    PAUSE = "pause"
    LEAVE = "leave"
    #: The same, with everything it wrote down.
    ERASE = "erase"
    SYSMON = "sysmon"
    #: The copies of the user's folders, into a new folder.
    BRING = "bring-back"


@dataclass
class Acts:
    pc: ThisPc
    #: The installed service's program, and the way to start it as administrator.
    executable: Callable[[], Path]
    run_admin: Callable[[Path, list[str]], int]
    guardian: Guardian = field(default_factory=Guardian)
    #: Whether the app can stay beside the clock; it then does so with the protection.
    beside: bool = False
    #: Where the service lays the copies out, and where the user gets them.
    handed: Path = field(default_factory=lambda: DEFAULT_LAYOUT.vault_dir / "handed")
    place: Callable[[], Path] = documents
    #: The folder the last copies were brought back to, for the page.
    brought: Path | None = None
    _one: threading.Lock = field(default_factory=threading.Lock)

    def plan(self, act: str, about: str) -> Planned:
        """What ``act`` would do to ``about``.

        Raises:
            ActError: if there is no such act, or the service knows nothing of that name.
        """
        if act not in set(Act):
            raise ActError("There is no such thing to do.")
        chosen = Act(act)
        try:
            if chosen in (Act.APPROVE, Act.DECLINE):
                return self._answer(chosen, about)
            if chosen is Act.UNDO:
                return self._undo(about)
            if chosen is Act.BRING:
                return self._bring(about)
            if chosen is Act.LEVEL:
                return self._level(about)
            if chosen in (Act.WATCH, Act.PAUSE, Act.LEAVE, Act.ERASE, Act.SYSMON):
                return self._service(chosen)
            if chosen is Act.UPDATE:
                return self._update()
            if chosen is Act.RELEASE:
                return self._release()
        except NotRunningError:
            raise ActError("Prohori's service does not run, so nothing can be done here.") from None
        except NotAnsweredError as error:
            raise ActError(str(error)) from None
        return self._fix(chosen, about)

    def _answer(self, act: Act, about: str) -> Planned:
        ask = next((p for p in self.pc.status()["waiting"] if p["id"] == about), None)
        if ask is None:
            raise ActError("That question is no longer open.")
        whom = f": {ask['target']}" if ask["target"] else ""
        if act is Act.DECLINE:
            what = f"Prohori will not {ask['wants']}{whom}. It goes on watching."
            risk = "If the program is harmful, it goes on, and may start again without a question."
            return Planned(act, about, "Leave it alone?", what, risk, "Leave it alone", "/pc")
        what = f"Prohori will {ask['wants']}{whom}. The reason: {ask['title']}."
        risk = "If the program is honest, it stops working until you take this back here."
        return Planned(act, about, "Do what Prohori asks?", what, risk, "Yes, do it", "/pc")

    def _undo(self, about: str) -> Planned:
        done = next((a for a in self.pc.actions() if a["id"] == about and a["undoable"]), None)
        if done is None:
            raise ActError("That is not in effect any more, so there is nothing to take back.")
        what = f"Prohori {done['did']}: {done['target']}. That is taken back."
        risk = "If it was harmful, it goes on. Do this only if you know that it is honest."
        return Planned(Act.UNDO, about, "Take it back?", what, risk, "Take it back", "/pc/actions")

    def _service(self, act: Act) -> Planned:
        state = self.guardian.query()
        if act is Act.WATCH:
            if state.state == "running":
                raise ActError("Prohori watches this PC already.")
            if not state.installed and self.guardian.build() is None:
                raise ActError(
                    "The part that watches did not come with this app. The installer for Windows "
                    "has it; on Linux and a Mac it is set up in a terminal: "
                    "sudo prohori service install."
                )
            what = (
                "Prohori watches this PC in the background, also when this window is closed, and "
                "starts with it. It only tells you what it sees, until you choose another level in "
                "the settings."
            )
            if self.beside:
                what += (
                    " The app then stays beside the clock when you close its window, and starts "
                    "with Windows. Both can be switched off in the settings."
                )
            risk = (
                "It uses a little of the PC. If anything goes wrong, you can pause it or take it "
                "away here. If you want to be able to go back to how the PC is now, make a restore "
                "point of Windows first."
            )
            if not state.installed:
                risk += self.guardian.warning()
            return Planned(act, "pc", "Turn on protection?", what, risk, "Turn it on", "/pc")
        if not state.installed:
            raise ActError("Prohori's protection is not on this PC.")
        if act is Act.PAUSE:
            if state.state != "running":
                raise ActError("It is paused already.")
            what = "Nothing watches this PC until you turn the protection on again."
            risk = "What happens meanwhile is not seen. What Prohori stopped before stays stopped."
            return Planned(act, "pc", "Pause protection?", what, risk, "Pause it", "/pc")
        if act is Act.LEAVE:
            what = (
                "Everything Prohori holds at the moment is let go, and the part that watches is "
                "taken off this PC. Its records and the files it put aside are kept."
            )
            risk = "Nothing of Prohori protects this PC then. The app itself stays."
            title = "Take the protection off this PC?"
            return Planned(act, "pc", title, what, risk, "Take it off", "/pc")
        if act is Act.ERASE:
            what = (
                "Everything Prohori holds at the moment is let go, the part that watches is taken "
                "off this PC, and all it kept is deleted: its records of what happened, the files "
                "it put aside and its copies of your folders."
            )
            risk = (
                "This cannot be undone. Files that were put aside or that are only in the copies "
                "are gone. While a change of Prohori is still in effect, such as a fix of the "
                "checkup, nothing is deleted: the records are needed to take it back."
            )
            title = "Take the protection off and delete its records?"
            return Planned(act, "pc", title, what, risk, "Take it off and delete", "/pc")
        step = plan(self.guardian.sysmon())
        if step not in (Plan.INSTALL, Plan.ENABLE_AND_INSTALL):
            raise ActError("There is nothing to set up: Sysmon is here already, or not available.")
        what = (
            "Sysmon, a free tool of Microsoft that is part of Windows, writes down which programs "
            "start and what they connect to. With it Prohori sees much more. Turning it on accepts "
            f"Microsoft's terms: {service_cli.SYSMON_TERMS}"
        )
        restart = " Windows may need a restart." if step is Plan.ENABLE_AND_INSTALL else ""
        risk = f"It writes more into Windows' logs and uses a little more of the PC.{restart}"
        return Planned(act, "pc", "See more with Sysmon?", what, risk, "Set it up", "/pc")

    def _update(self) -> Planned:
        version = self.pc.status()["runs_version"]
        if not self.guardian.outdated(version):
            raise ActError("The protection is not older than this app, so there is nothing to do.")
        if self.guardian.build() is None:
            raise ActError(
                "The newer protection did not come with this app. Update it where you installed it."
            )
        same = numbers(version) == numbers(__version__)
        which = "Another build of the same version" if same else "The newer one"
        what = (
            f"The part that watches this PC is of version {version}. {which} that came with "
            f"this app, {__version__}, takes its place. Your settings and records stay, and so "
            "does what Prohori stopped."
        )
        risk = (
            "Nothing watches this PC for up to a minute. If the new version does not work, the "
            "one before is put back."
        )
        risk += self.guardian.warning()
        return Planned(Act.UPDATE, "pc", "Update the protection?", what, risk, "Update it", "/pc")

    def _bring(self, about: str) -> Planned:
        run = next((r for r in self.pc.vault()["runs"] if r["id"] == about), None)
        if run is None:
            raise ActError("That copy is not kept any more.")
        what = (
            f"All files as they were on {run['when']} are put into a new folder: "
            f"{self._new_folder(about)}. Nothing you have now is replaced."
        )
        risk = "It needs as much room on your drive as the files have, for a moment twice."
        return Planned(
            Act.BRING, about, "Bring these copies back?", what, risk, "Bring them back", "/files"
        )

    def _new_folder(self, run: str) -> Path:
        return self.place() / f"Prohori brought back {run[:15].replace('T', ' ')}"

    def _fetch(self, run: str) -> None:
        """Copy what the service laid out, as the user and into the user's own folder."""
        to = self._new_folder(run)
        try:
            shutil.copytree(self.handed / run, to, symlinks=True)
        except FileExistsError:
            raise ActError(f"{to} is there already. Rename or move it, and try again.") from None
        except (OSError, shutil.Error) as error:
            raise ActError(f"Not all files could be copied to {to}: {clean(error, 200)}") from None
        self.brought = to

    def _release(self) -> Planned:
        number = sum(a["undoable"] for a in self.pc.actions())
        if not number:
            raise ActError("Nothing that Prohori did is in effect, so there is nothing to undo.")
        actions = "one action" if number == 1 else f"{number} actions"
        what = f"Everything Prohori did and that is still in effect is taken back: {actions}."
        risk = "If something harmful was stopped, it goes on. Files that were put aside come back."
        return Planned(
            Act.RELEASE, "all", "Undo everything?", what, risk, "Undo everything", "/pc/actions"
        )

    def _fix(self, act: Act, about: str) -> Planned:
        fix = neighbours.refuse_fix() if about == neighbours.FIX_ID else FIXES.get(about)
        back = "/network" if about == neighbours.FIX_ID else "/pc/checkup"
        if fix is None:
            raise ActError("Prohori cannot do that by itself. The checkup says how you can.")
        changes = "; ".join(s.label for s in fix.settings)
        later = " It takes effect after a restart." if fix.restart else ""
        if act is Act.UNFIX:
            what = f"What was set before Prohori's fix is put back: {changes}.{later}"
            risk = "The protection is as weak as before."
            return Planned(act, about, "Undo this fix?", what, risk, "Undo the fix", back)
        risk = fix.warning or "None that is known. You can undo it here."
        what = f"{fix.summary} It changes: {changes}.{later}"
        return Planned(act, about, "Make this fix?", what, risk, "Make the fix", back)

    def _level(self, about: str) -> Planned:
        if about not in set(Level):
            raise ActError("There is no such level.")
        _, own = self.pc.level()
        level = Level(about)
        risk = {
            Level.WATCH: "Prohori stops nothing, whatever it sees.",
            Level.ASK: "What Prohori asks about goes on until you answer.",
            Level.PROTECT: "Now and then an honest program is stopped. You can take that back.",
        }[level]
        if own:
            risk += (
                " Prohori follows a policy that you wrote yourself. It is put aside, not deleted, "
                "and this level takes its place."
            )
        title = f"Use the level “{LEVEL_NAMES[level]}”?"
        return Planned(Act.LEVEL, about, title, WHAT[level], risk, "Use it", "/settings")

    def look_again(self) -> None:
        """Let the service run its checkup now. If it does so already, or did a moment ago, that
        is as good.

        Raises:
            ActError: if there is no service to ask.
        """
        try:
            client = self.pc.connect()
            if client is None:
                raise ActError("Prohori's service does not run, so nothing can be done here.")
            client.send("checkup_run")
        except (ImportError, OSError, ServiceUnavailableError, ProtocolError) as error:
            raise ActError(f"The service does not answer: {clean(error)}") from None

    # ------------------------------------------------------------------ doing it

    def do(self, planned: Planned) -> None:
        """Do it behind the system's prompt, one at a time.

        Raises:
            ActError: if the user said no there, or it did not work.
        """
        if not self._one.acquire(blocking=False):
            raise ActError("Another question of the system is still open. Answer that one first.")
        try:
            try:
                program = self._program(planned)
            except typer.Exit:
                raise ActError(
                    "The service on this PC is not there, or does not run Prohori's own program, "
                    "so nothing was started. `prohori service status` says more."
                ) from None
            code = self.run_admin(program, self._words(planned))
        except typer.Exit:
            msg = (
                "This needs an administrator, and the app cannot ask for one here. In a terminal: "
                f"sudo {self.command(planned)}"
            )
            raise ActError(msg) from None
        except OSError as error:
            raise ActError(f"It could not be started: {clean(error)}") from None
        finally:
            self._one.release()
        if code == admin.AdminExit.RESTART_NEEDED:
            raise ActError("Windows has to be restarted first. Then do this once more.")
        if code == admin.AdminExit.DECLINED:
            raise ActError("You said no to the system's question, so nothing was changed.")
        if planned.act == Act.LEVEL and code == admin.AdminExit.NOT_CONTAINED:
            raise ActError(
                "The level was not changed: the service refused it. Look at the settings again."
            )
        if code != admin.AdminExit.OK:
            raise ActError(f"It was not done: {admin.message(code)}.")
        if planned.act == Act.BRING:
            self._fetch(planned.about)

    def _program(self, planned: Planned) -> Path:
        """The installed service's own program, or, to install it, the one that came along."""
        build = self.guardian.build()
        if planned.act == Act.UPDATE and build is not None:
            return build / EXE_NAME
        if planned.act == Act.WATCH and not self.guardian.query().installed and build is not None:
            return build / EXE_NAME
        return self.executable()

    def _words(self, planned: Planned) -> list[str]:
        if planned.act == Act.WATCH:
            build = self.guardian.build()
            if self.guardian.query().installed or build is None:
                return admin.admin_arguments("start")
            user = self.guardian.user()
            return admin.admin_arguments("install", source=build.resolve(), user_sid=user)
        if planned.act == Act.BRING:
            user = self.guardian.user()
            return admin.admin_arguments("hand-out", action_id=planned.about, user_sid=user)
        if planned.act == Act.UPDATE:
            build = self.guardian.build()
            if build is None:
                raise ActError("The newer protection is no longer beside the app.")
            return admin.admin_arguments("update", source=build.resolve())
        if planned.act == Act.PAUSE:
            return admin.admin_arguments("stop")
        if planned.act == Act.LEAVE:
            return admin.admin_arguments("uninstall")
        if planned.act == Act.ERASE:
            return admin.admin_arguments("uninstall", remove_data=True)
        if planned.act == Act.SYSMON:
            return [*admin.admin_arguments("sysmon"), "--accept-eula"]
        if planned.act in (Act.FIX, Act.UNFIX):
            undo = planned.act == Act.UNFIX
            return admin.admin_arguments("checkup-fix", fix=planned.about, undo=undo)
        if planned.act == Act.LEVEL:
            _, own = self.pc.level()  # the page said that it is put aside
            return admin.admin_arguments("policy-level", level=planned.about, replace=own)
        if planned.act == Act.RELEASE:
            return admin.admin_arguments("release-all")
        return admin.admin_arguments(planned.act, action_id=planned.about)

    @staticmethod
    def command(planned: Planned) -> str:
        """The same on the command line."""
        about = planned.about
        return {
            Act.APPROVE.value: f"prohori respond approve {about}",
            Act.DECLINE.value: f"prohori respond decline {about}",
            Act.UNDO.value: f"prohori respond undo {about}",
            Act.FIX.value: f"prohori checkup fix {about}",
            Act.UNFIX.value: f"prohori checkup fix {about} --undo",
            Act.WATCH.value: "prohori service start",
            Act.UPDATE.value: "prohori service update --from FOLDER",
            Act.PAUSE.value: "prohori service stop",
            Act.LEAVE.value: "prohori service uninstall",
            Act.ERASE.value: "prohori service uninstall --remove-data",
            Act.BRING.value: f"prohori vault restore {about} --to NEW-FOLDER",
            Act.SYSMON.value: "prohori service sysmon --install",
            Act.RELEASE.value: "prohori respond release --all",
            Act.LEVEL.value: f"prohori policy init --level {about}",
        }[planned.act]


LEVEL_NAMES = {
    Level.WATCH: "Watch only",
    Level.ASK: "Ask me",
    Level.PROTECT: "Protect by itself",
}
