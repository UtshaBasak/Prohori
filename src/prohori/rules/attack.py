# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""ATT&CK techniques and tactics used by the built-in rules, verified against a pinned release.

Every entry was checked against the official Enterprise ATT&CK STIX bundle named below (id, name,
tactics, and neither revoked nor deprecated). ``scripts/verify_attack.py`` repeats the check; it
needs network access and is run by hand, never by the test suite.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation.
"""

from typing import NamedTuple

ATTACK_VERSION = "20.0"
ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "20664a889568dce884a1dac0ec7b12ae3a199f51/enterprise-attack/enterprise-attack-20.0.json"
)
ATTACK_STIX_SHA256 = "81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352"


class Technique(NamedTuple):
    """An ATT&CK technique: its name and the tactic tags it belongs to."""

    name: str
    tactics: tuple[str, ...]


#: Tactic tag (``attack.<shortname>`` with ``-`` replaced by ``_``) -> tactic name.
TACTICS: dict[str, str] = {
    "attack.reconnaissance": "Reconnaissance",
    "attack.resource_development": "Resource Development",
    "attack.initial_access": "Initial Access",
    "attack.execution": "Execution",
    "attack.persistence": "Persistence",
    "attack.privilege_escalation": "Privilege Escalation",
    "attack.stealth": "Stealth",
    "attack.defense_impairment": "Defense Impairment",
    "attack.credential_access": "Credential Access",
    "attack.discovery": "Discovery",
    "attack.lateral_movement": "Lateral Movement",
    "attack.collection": "Collection",
    "attack.command_and_control": "Command and Control",
    "attack.exfiltration": "Exfiltration",
    "attack.impact": "Impact",
}

#: Technique tag -> technique. Only techniques that rules use are listed.
TECHNIQUES: dict[str, Technique] = {
    "attack.t1003": Technique("OS Credential Dumping", ("attack.credential_access",)),
    "attack.t1485": Technique("Data Destruction", ("attack.impact",)),
    "attack.t1098.003": Technique(
        "Additional Cloud Roles", ("attack.persistence", "attack.privilege_escalation")
    ),
    "attack.t1530": Technique("Data from Cloud Storage", ("attack.collection",)),
    "attack.t1204.004": Technique("Malicious Copy and Paste", ("attack.execution",)),
    "attack.t1219.002": Technique("Remote Desktop Software", ("attack.command_and_control",)),
    "attack.t1574.001": Technique("DLL", ("attack.stealth", "attack.execution")),
    "attack.t1056.001": Technique("Keylogging", ("attack.collection", "attack.credential_access")),
    "attack.t1571": Technique("Non-Standard Port", ("attack.command_and_control",)),
    "attack.t1565.001": Technique("Stored Data Manipulation", ("attack.impact",)),
    "attack.t1648": Technique("Serverless Execution", ("attack.execution",)),
    "attack.t1003.001": Technique("LSASS Memory", ("attack.credential_access",)),
    "attack.t1014": Technique("Rootkit", ("attack.stealth",)),
    "attack.t1021": Technique("Remote Services", ("attack.lateral_movement",)),
    "attack.t1021.001": Technique("Remote Desktop Protocol", ("attack.lateral_movement",)),
    "attack.t1021.004": Technique("SSH", ("attack.lateral_movement",)),
    "attack.t1027.010": Technique("Command Obfuscation", ("attack.stealth",)),
    "attack.t1036.005": Technique(
        "Match Legitimate Resource Name or Location", ("attack.stealth",)
    ),
    "attack.t1046": Technique("Network Service Discovery", ("attack.discovery",)),
    "attack.t1047": Technique("Windows Management Instrumentation", ("attack.execution",)),
    "attack.t1048": Technique("Exfiltration Over Alternative Protocol", ("attack.exfiltration",)),
    "attack.t1053.005": Technique(
        "Scheduled Task",
        ("attack.execution", "attack.persistence", "attack.privilege_escalation"),
    ),
    "attack.t1055": Technique(
        "Process Injection", ("attack.stealth", "attack.privilege_escalation")
    ),
    "attack.t1055.001": Technique(
        "Dynamic-link Library Injection", ("attack.stealth", "attack.privilege_escalation")
    ),
    "attack.t1059": Technique("Command and Scripting Interpreter", ("attack.execution",)),
    "attack.t1059.001": Technique("PowerShell", ("attack.execution",)),
    "attack.t1068": Technique(
        "Exploitation for Privilege Escalation", ("attack.privilege_escalation",)
    ),
    "attack.t1071": Technique("Application Layer Protocol", ("attack.command_and_control",)),
    "attack.t1071.001": Technique("Web Protocols", ("attack.command_and_control",)),
    "attack.t1078": Technique(
        "Valid Accounts",
        (
            "attack.stealth",
            "attack.persistence",
            "attack.privilege_escalation",
            "attack.initial_access",
        ),
    ),
    "attack.t1078.004": Technique(
        "Cloud Accounts",
        (
            "attack.stealth",
            "attack.persistence",
            "attack.privilege_escalation",
            "attack.initial_access",
        ),
    ),
    "attack.t1087.004": Technique("Cloud Account", ("attack.discovery",)),
    "attack.t1098": Technique(
        "Account Manipulation", ("attack.persistence", "attack.privilege_escalation")
    ),
    "attack.t1098.001": Technique(
        "Additional Cloud Credentials", ("attack.persistence", "attack.privilege_escalation")
    ),
    "attack.t1098.004": Technique(
        "SSH Authorized Keys", ("attack.persistence", "attack.privilege_escalation")
    ),
    "attack.t1098.007": Technique(
        "Additional Local or Domain Groups", ("attack.persistence", "attack.privilege_escalation")
    ),
    "attack.t1123": Technique("Audio Capture", ("attack.collection",)),
    "attack.t1125": Technique("Video Capture", ("attack.collection",)),
    "attack.t1134.002": Technique(
        "Create Process with Token", ("attack.stealth", "attack.privilege_escalation")
    ),
    "attack.t1176.001": Technique("Browser Extensions", ("attack.persistence",)),
    "attack.t1080": Technique("Taint Shared Content", ("attack.lateral_movement",)),
    "attack.t1091": Technique(
        "Replication Through Removable Media",
        ("attack.lateral_movement", "attack.initial_access"),
    ),
    "attack.t1105": Technique("Ingress Tool Transfer", ("attack.command_and_control",)),
    "attack.t1110": Technique("Brute Force", ("attack.credential_access",)),
    "attack.t1110.001": Technique("Password Guessing", ("attack.credential_access",)),
    "attack.t1110.003": Technique("Password Spraying", ("attack.credential_access",)),
    "attack.t1110.004": Technique("Credential Stuffing", ("attack.credential_access",)),
    "attack.t1190": Technique("Exploit Public-Facing Application", ("attack.initial_access",)),
    "attack.t1197": Technique(
        "BITS Jobs", ("attack.stealth", "attack.persistence", "attack.execution")
    ),
    "attack.t1204.002": Technique("Malicious File", ("attack.execution",)),
    "attack.t1210": Technique("Exploitation of Remote Services", ("attack.lateral_movement",)),
    "attack.t1218": Technique("System Binary Proxy Execution", ("attack.stealth",)),
    "attack.t1218.005": Technique("Mshta", ("attack.stealth",)),
    "attack.t1218.007": Technique("Msiexec", ("attack.stealth",)),
    "attack.t1218.010": Technique("Regsvr32", ("attack.stealth",)),
    "attack.t1218.011": Technique("Rundll32", ("attack.stealth",)),
    "attack.t1220": Technique("XSL Script Processing", ("attack.stealth",)),
    "attack.t1486": Technique("Data Encrypted for Impact", ("attack.impact",)),
    "attack.t1490": Technique("Inhibit System Recovery", ("attack.impact",)),
    "attack.t1496.001": Technique("Compute Hijacking", ("attack.impact",)),
    "attack.t1498.001": Technique("Direct Network Flood", ("attack.impact",)),
    "attack.t1499.002": Technique("Service Exhaustion Flood", ("attack.impact",)),
    "attack.t1505.003": Technique("Web Shell", ("attack.persistence",)),
    "attack.t1528": Technique("Steal Application Access Token", ("attack.credential_access",)),
    "attack.t1200": Technique("Hardware Additions", ("attack.initial_access",)),
    "attack.t1674": Technique("Input Injection", ("attack.execution",)),
    "attack.t1542.001": Technique("System Firmware", ("attack.stealth", "attack.persistence")),
    "attack.t1542.002": Technique("Component Firmware", ("attack.stealth", "attack.persistence")),
    "attack.t1542.003": Technique("Bootkit", ("attack.stealth", "attack.persistence")),
    "attack.t1543.003": Technique(
        "Windows Service", ("attack.persistence", "attack.privilege_escalation")
    ),
    "attack.t1547.001": Technique(
        "Registry Run Keys / Startup Folder", ("attack.persistence", "attack.privilege_escalation")
    ),
    "attack.t1539": Technique("Steal Web Session Cookie", ("attack.credential_access",)),
    "attack.t1548.002": Technique("Bypass User Account Control", ("attack.privilege_escalation",)),
    "attack.t1550.001": Technique("Application Access Token", ("attack.lateral_movement",)),
    "attack.t1552.001": Technique("Credentials In Files", ("attack.credential_access",)),
    "attack.t1552.004": Technique("Private Keys", ("attack.credential_access",)),
    "attack.t1555.003": Technique("Credentials from Web Browsers", ("attack.credential_access",)),
    "attack.t1556.006": Technique(
        "Multi-Factor Authentication",
        ("attack.defense_impairment", "attack.persistence", "attack.credential_access"),
    ),
    "attack.t1557": Technique(
        "Adversary-in-the-Middle", ("attack.credential_access", "attack.collection")
    ),
    "attack.t1557.002": Technique(
        "ARP Cache Poisoning", ("attack.credential_access", "attack.collection")
    ),
    "attack.t1557.004": Technique("Evil Twin", ("attack.credential_access", "attack.collection")),
    "attack.t1553.004": Technique("Install Root Certificate", ("attack.defense_impairment",)),
    "attack.t1564.003": Technique("Hidden Window", ("attack.stealth",)),
    "attack.t1566.001": Technique("Spearphishing Attachment", ("attack.initial_access",)),
    "attack.t1568.002": Technique("Domain Generation Algorithms", ("attack.command_and_control",)),
    "attack.t1570": Technique("Lateral Tool Transfer", ("attack.lateral_movement",)),
    "attack.t1580": Technique("Cloud Infrastructure Discovery", ("attack.discovery",)),
    "attack.t1595": Technique("Active Scanning", ("attack.reconnaissance",)),
    "attack.t1595.002": Technique("Vulnerability Scanning", ("attack.reconnaissance",)),
    "attack.t1595.003": Technique("Wordlist Scanning", ("attack.reconnaissance",)),
    "attack.t1620": Technique("Reflective Code Loading", ("attack.stealth",)),
    "attack.t1059.004": Technique("Unix Shell", ("attack.execution",)),
    "attack.t1095": Technique("Non-Application Layer Protocol", ("attack.command_and_control",)),
    "attack.t1564.001": Technique("Hidden Files and Directories", ("attack.stealth",)),
    "attack.t1685.004": Technique(
        "Disable or Modify Linux Audit System Log", ("attack.defense_impairment",)
    ),
    "attack.t1685.006": Technique("Clear Linux or Mac System Logs", ("attack.defense_impairment",)),
    "attack.t1070.003": Technique("Clear Command History", ("attack.stealth",)),
    "attack.t1548.001": Technique("Setuid and Setgid", ("attack.privilege_escalation",)),
    "attack.t1136.001": Technique("Local Account", ("attack.persistence",)),
    "attack.t1003.008": Technique("/etc/passwd and /etc/shadow", ("attack.credential_access",)),
    "attack.t1685": Technique("Disable or Modify Tools", ("attack.defense_impairment",)),
    "attack.t1685.001": Technique(
        "Disable or Modify Windows Event Log", ("attack.defense_impairment",)
    ),
    "attack.t1685.002": Technique("Disable or Modify Cloud Log", ("attack.defense_impairment",)),
    "attack.t1685.005": Technique("Clear Windows Event Logs", ("attack.defense_impairment",)),
    "attack.t1686": Technique("Disable or Modify System Firewall", ("attack.defense_impairment",)),
    "attack.t1686.001": Technique("Cloud Firewall", ("attack.defense_impairment",)),
}


def is_verified(tag: str) -> bool:
    """Return whether ``tag`` is a verified ATT&CK tactic or technique tag."""
    return tag in TACTICS or tag in TECHNIQUES
