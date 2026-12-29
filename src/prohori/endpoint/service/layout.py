# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Where the installed service lives, who may touch each folder, and how clients trust it.

Everything here is plain data and pure checks, so it is tested on every OS; the Windows calls
that apply it are in :mod:`~prohori.endpoint.service.acl` and
:mod:`~prohori.endpoint.service.installer`.

**Folders (R6).**

- ``C:\\Program Files\\Prohori\\<install id>``: the frozen service, its own Python included.
  Users may read and run it, never change it, so no program running as the user can swap the
  code the service loads. Each install gets a new folder: files an uninstall could not delete
  (its own, still in use) are deleted at the next restart, and a reinstall before then never
  shares their folder.
- ``C:\\ProgramData\\Prohori``: the policy, the audit log and its checkpoint copy. Users may read
  them (``prohori audit verify`` works from an ordinary prompt), only SYSTEM and Administrators
  may change them.
- ``keys``, ``quarantine`` and ``snapshots`` under it: SYSTEM and Administrators only. The audit
  key signs checkpoints, so a program running as the user must not read it; quarantined files
  may be malware.

Every folder is owned by Administrators and has a *protected* access list (nothing inherited
from ``C:\\ProgramData``, where any user may create folders). The service applies these lists
again at every start, so a folder a user created before Prohori was installed is taken over.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePath, PureWindowsPath

from prohori.endpoint.audit import FileKeyStore, KeyringKeyStore, KeyStore

SERVICE_NAME = "Prohori"
DISPLAY_NAME = "Prohori protection"
DESCRIPTION = (
    "Watches this PC for attacks and contains them under your policy. "
    "Stopping it leaves the PC unwatched."
)
EXE_NAME = "prohori-service.exe"
#: The service's own registry key for its parameters (administrators only), and the value that
#: names the user admitted to the pipe.
PARAMETERS_KEY = f"SYSTEM\\CurrentControlSet\\Services\\{SERVICE_NAME}\\Parameters"
USER_SID_VALUE = "UserSid"

#: Read and run (``FILE_GENERIC_READ | FILE_GENERIC_EXECUTE``), no write.
READ_EXECUTE = "0x1200a9"
#: SYSTEM and Administrators in full; users may read and run. Owner Administrators, protected.
SHARED_SDDL = f"O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;{READ_EXECUTE};;;BU)"
#: SYSTEM and Administrators only.
PRIVATE_SDDL = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


def handed_sddl(user_sid: str) -> str:
    """For copies laid out for one user: that user may read them, and nobody else may."""
    return f"{PRIVATE_SDDL}(A;OICI;{READ_EXECUTE};;;{user_sid})"


#: The service object: SYSTEM and Administrators control it; signed-in users may only query it
#: (which the client needs to check who serves the pipe), never stop or reconfigure it.
SERVICE_SDDL = (
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)"
)

#: A local or domain user's SID; the only kind the pipe's access list admits besides SYSTEM and
#: Administrators. Well-known groups (Everyone, Users, ...) never match.
_USER_SID = re.compile(r"S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}")


def valid_user_sid(text: object) -> str | None:
    """``text`` if it is a single user's SID, else ``None``."""
    if isinstance(text, str) and _USER_SID.fullmatch(text):
        return text
    return None


@dataclass(frozen=True)
class ServiceState:
    """What the service control manager says about the service (readable by any user)."""

    installed: bool
    state: str = "not installed"
    pid: int = 0
    command_line: str = ""


@dataclass(frozen=True)
class Layout:
    """The installed folders. Tests pass their own; the service uses :data:`DEFAULT_LAYOUT`."""

    install_dir: Path
    data_dir: Path

    def executable(self, install_id: str) -> Path:
        """The service executable of one install."""
        return self.install_dir / install_id / EXE_NAME

    def installed(self, command_line: str) -> Path | None:
        """The executable the service runs, if it is a Prohori executable in the install folder
        (one level down, where :meth:`executable` puts it), else ``None``."""
        binary = PureWindowsPath(binary_of(command_line))
        if binary.name.casefold() != EXE_NAME.casefold() or not is_under(binary, self.install_dir):
            return None
        if not same_path(binary.parent.parent, self.install_dir):
            return None
        return Path(binary)

    @property
    def audit_dir(self) -> Path:
        return self.data_dir / "audit"

    @property
    def audit_lock(self) -> Path:
        """Users may read the audit folder, and whoever may read a file may lock it: this one lies
        where they may not."""
        return self.state_dir / "audit.lock"

    @property
    def checkpoint_dir(self) -> Path:
        return self.data_dir / "checkpoints"

    @property
    def policy_file(self) -> Path:
        return self.data_dir / "policy.yml"

    @property
    def keys_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def key_file(self) -> Path:
        return self.keys_dir / "audit.key"

    @property
    def notify_file(self) -> Path:
        """Where the service sends messages. It holds passwords, so it lies with the keys."""
        return self.keys_dir / "notify.env"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def snapshot_dir(self) -> Path:
        return self.data_dir / "snapshots"

    @property
    def vault_dir(self) -> Path:
        """Protected copies of users' files: private, since they are read as SYSTEM."""
        return self.data_dir / "vault"

    @property
    def state_dir(self) -> Path:
        """What the service keeps between runs (the event channels' bookmarks): only SYSTEM and
        administrators may write it, or a user could make Prohori skip events."""
        return self.data_dir / "state"

    @property
    def bookmark_file(self) -> Path:
        return self.state_dir / "bookmarks.json"

    def folders(self) -> list[tuple[Path, str]]:
        """Each folder the service keeps, with its access list, parents first."""
        return [
            (self.data_dir, SHARED_SDDL),
            (self.audit_dir, SHARED_SDDL),
            (self.checkpoint_dir, SHARED_SDDL),
            (self.keys_dir, PRIVATE_SDDL),
            (self.quarantine_dir, PRIVATE_SDDL),
            (self.snapshot_dir, PRIVATE_SDDL),
            (self.vault_dir, PRIVATE_SDDL),
            (self.state_dir, PRIVATE_SDDL),
        ]


DEFAULT_LAYOUT = Layout(
    install_dir=Path("C:\\Program Files\\Prohori"),
    data_dir=Path("C:\\ProgramData\\Prohori"),
)
#: Linux: the service runs from the Python environment that installed it.
LINUX_LAYOUT = Layout(install_dir=Path("/opt/prohori"), data_dir=Path("/var/lib/prohori"))
#: The same on a Mac.
MACOS_LAYOUT = Layout(
    install_dir=Path("/opt/prohori"), data_dir=Path("/Library/Application Support/Prohori")
)


def _key(path: PurePath | str) -> str:
    """A Windows path compared without case, with either separator, on every OS."""
    text = str(path).replace("/", "\\")
    while "\\\\" in text[1:]:
        text = text[0] + text[1:].replace("\\\\", "\\")
    return text.rstrip("\\").casefold()


def same_path(a: PurePath | str, b: PurePath | str) -> bool:
    return _key(a) == _key(b)


def is_under(path: PurePath | str, root: PurePath | str) -> bool:
    """Whether ``path`` is ``root`` or inside it (case and separators ignored, no ``..`` games)."""
    if ".." in PureWindowsPath(str(path)).parts:
        return False
    child, parent = _key(path), _key(root)
    return child == parent or child.startswith(parent + "\\")


def keys_for(audit_dir: Path, layout: Layout | None = None) -> KeyStore:
    """The key store that signed ``audit_dir``: the service's key file for the installed log,
    the user's credential store for any other folder."""
    layout = layout or DEFAULT_LAYOUT
    for known in (layout, LINUX_LAYOUT, MACOS_LAYOUT):
        if same_path(audit_dir, known.audit_dir):
            return FileKeyStore(known.key_file)
    return KeyringKeyStore()


def lock_for(audit_dir: Path) -> Path | None:
    """The lock of the installed log lies apart from it; that of any other log beside it."""
    for known in (DEFAULT_LAYOUT, LINUX_LAYOUT, MACOS_LAYOUT):
        if same_path(audit_dir, known.audit_dir):
            return known.audit_lock
    return None


def binary_of(command_line: str) -> str:
    """The executable of a service's command line (quoted or not), without its arguments."""
    text = command_line.strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 0 else text[1:]
    lowered = text.casefold()
    at = lowered.find(".exe")
    return text[: at + 4] if at >= 0 else text.split(" ", 1)[0]


def server_problem(
    pipe_pid: int,
    service_pid: int | None,
    command_line: str | None,
    layout: Layout = DEFAULT_LAYOUT,
) -> str | None:
    """Why the process serving the pipe is not the installed service, or ``None`` if it is.

    The service control manager knows which process runs the ``Prohori`` service and from which
    file; only an administrator can install or change a service. So the pipe is trusted only if
    its server is that very process and the file is the one under ``C:\\Program Files\\Prohori``.
    This works from an ordinary prompt, where Windows will not show a SYSTEM process's path.
    """
    if service_pid is None or command_line is None:
        return (
            f"the Prohori pipe is served by process {pipe_pid}, but no Prohori service is installed"
        )
    if service_pid != pipe_pid:
        return (
            f"the Prohori pipe is served by process {pipe_pid}, not by the installed service "
            f"(process {service_pid or 'none: it is not running'})"
        )
    if layout.installed(command_line) is None:
        binary = binary_of(command_line)
        return f"the Prohori service runs {binary}, not {EXE_NAME} under {layout.install_dir}"
    return None


def outside(paths: Iterable[str], root: Path | str) -> list[str]:
    """The entries of ``paths`` that are not under ``root`` (used to prove where code came from)."""
    return sorted({p for p in paths if p and not is_under(p, root)})
