# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The operating-system interface and ``FakeOS``, the in-memory machine tests run on.

The real Windows backend is :mod:`prohori.endpoint.os.windows`, imported only where it is meant
to act (unit tests use it only with every machine-facing part replaced); nothing imported here
touches the machine.
"""

from prohori.endpoint.os.base import (
    FIREWALL_GROUP,
    SKIPPED_FOLDERS,
    Device,
    Direction,
    FirewallRule,
    NotPermittedError,
    OperatingSystem,
    OSActionError,
    PathError,
    Priority,
    ProcessChangedError,
    ProcessEntry,
    ProcessNotFoundError,
    ProcessRef,
    RegistryData,
    ResourceUse,
)
from prohori.endpoint.os.fake import DEFAULT_START, Call, FakeFile, FakeOS

__all__ = [
    "DEFAULT_START",
    "FIREWALL_GROUP",
    "SKIPPED_FOLDERS",
    "Call",
    "Device",
    "Direction",
    "FakeFile",
    "FakeOS",
    "FirewallRule",
    "NotPermittedError",
    "OSActionError",
    "OperatingSystem",
    "PathError",
    "Priority",
    "ProcessChangedError",
    "ProcessEntry",
    "ProcessNotFoundError",
    "ProcessRef",
    "RegistryData",
    "ResourceUse",
]
