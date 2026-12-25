# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What to do, in order, for each situation (step 61a, ADR-0114).

Only the structure is here; the words, in English and Bangla, are in :mod:`.words`. Every step
names the public guidance it comes from: Prohori gives no advice of its own in an emergency. A step
that depends on an answer is left out only after a clear "no"; without an answer it is shown, and
its words say whom it is for.
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum

from prohori.endpoint.helpme.linux import SOURCES as LINUX


class Situation(StrEnum):
    SCAM = "scam"
    RANSOMWARE = "ransomware"
    ACCOUNT = "account"
    PROGRAM = "program"
    LOST = "lost"
    UNSURE = "unsure"


class Phase(StrEnum):
    NOW = "now"
    NEXT = "next"
    LATER = "later"


class Question(StrEnum):
    #: A stranger controlled the PC, or had a program installed.
    ACCESS = "access"
    PAID = "paid"
    #: A password or a one-time code was given away.
    PASSWORD = "password"  # noqa: S105 - the name of a question
    #: Something was typed on the PC since the trouble began.
    TYPED = "typed"
    #: A bank, card or wallet is saved on it, or is the account itself.
    SAVED = "saved"
    WORK = "work"


@dataclass(frozen=True)
class Source:
    publisher: str
    title: str
    url: str


@dataclass(frozen=True)
class Contact:
    """Whom to tell in Bangladesh. Each number is on the organisation's own page."""

    id: str
    number: str
    url: str


@dataclass(frozen=True)
class Step:
    id: str
    phase: Phase
    #: Keys of :data:`SOURCES`.
    sources: tuple[str, ...]
    #: Shown when one of these was answered with yes, or not at all. Empty: always.
    only_if: tuple[Question, ...] = ()


@dataclass(frozen=True)
class Plan:
    questions: tuple[Question, ...]
    steps: tuple[Step, ...]
    #: Whether looking at this PC can help. Not for a PC that is gone.
    checks: bool = True


#: When the sources and the numbers were last looked up.
REVIEWED = "2026-12-23"

SOURCES: dict[str, Source] = {
    "cisa-ransomware": Source(
        "CISA (United States)",
        "I've Been Hit By Ransomware!",
        "https://www.cisa.gov/stopransomware/ive-been-hit-ransomware",
    ),
    "ncsc-account": Source(
        "NCSC (United Kingdom)",
        "Recovering a hacked account",
        "https://www.ncsc.gov.uk/guidance/recovering-a-hacked-account",
    ),
    "ncsc-infected": Source(
        "NCSC (United Kingdom)",
        "How to recover an infected device",
        "https://www.ncsc.gov.uk/guidance/hacked-device-action-to-take",
    ),
    "ncsc-ransomware": Source(
        "NCSC (United Kingdom)",
        "Ransomware attack",
        "https://www.ncsc.gov.uk/section/respond-recover/sole-ransomware-attack",
    ),
    "ncsc-work": Source(
        "NCSC (United Kingdom)",
        "Advice for End Users",
        "https://www.ncsc.gov.uk/guidance/end-user-devices-advice-end-users",
    ),
    "ncsc-found": Source(
        "NCSC (Switzerland)",
        "Lost iPhone: the phishing trap that follows",
        "https://www.ncsc.admin.ch/ncsc/en/home/aktuell/im-fokus/2025/wochenrueckblick_44.html",
    ),
    "traficom-calls": Source(
        "Traficom (Finland)",
        "Scam calls: how to recognise a scam and what to do",
        "https://www.traficom.fi/en/everyday-information-security/"
        "scam-calls-how-recognise-scam-and-what-do",
    ),
    "no-more-ransom": Source(
        "No More Ransom (Europol and partners)",
        "Advice for regular users",
        "https://www.nomoreransom.org/en/prevention-advice-for-users.html",
    ),
    "oag-scams": Source(
        "Attorney General of California",
        "Tech Support Scams",
        "https://oag.ca.gov/consumers/general/tech-support-scams",
    ),
    "ms-scams": Source(
        "Microsoft",
        "Protect yourself from online scams and attacks",
        "https://support.microsoft.com/en-us/support/protect-yourself-from-online-scams-and-attacks",
    ),
    "ms-offline": Source(
        "Microsoft",
        "Microsoft Defender Offline scan in Windows",
        "https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-offline",
    ),
    "ms-unwanted": Source(
        "Microsoft",
        "Unwanted software",
        "https://learn.microsoft.com/en-us/defender-endpoint/malware/unwanted-software",
    ),
    "ms-account": Source(
        "Microsoft",
        "How to recover a hacked or compromised Microsoft account",
        "https://support.microsoft.com/en-us/accounts-billing/manage/"
        "how-to-recover-a-hacked-or-compromised-microsoft-account",
    ),
    "ms-lost": Source(
        "Microsoft",
        "Find and lock a lost Windows device",
        "https://support.microsoft.com/en-us/help/11579/"
        "microsoft-account-find-and-lock-lost-windows-device",
    ),
    "ms-reset": Source(
        "Microsoft",
        "Reset your PC",
        "https://support.microsoft.com/en-us/windows/"
        "reset-your-pc-0ef73740-b927-549b-b7c9-e6f2b48d275e",
    ),
    "ubuntu-remove": Source(
        "Ubuntu",
        "Remove an application",
        "https://ubuntu.com/desktop/docs/en/latest/how-to/software/remove-an-application",
    ),
    "ubuntu-install": Source(
        "Ubuntu",
        "Install Ubuntu Desktop",
        "https://ubuntu.com/desktop/docs/en/26.04/tutorial/install-ubuntu-desktop",
    ),
    "ubuntu-update": Source(
        "Ubuntu",
        "Upgrade Ubuntu Desktop",
        "https://documentation.ubuntu.com/desktop/en/latest/how-to/upgrade-ubuntu-desktop",
    ),
    "debian-compromised": Source(
        "Debian",
        "Dealing with a Compromised Machine",
        "https://www.debian.org/doc/manuals/debian-handbook/"
        "sect.dealing-with-compromised-machine.en.html",
    ),
    "redhat-breached": Source(
        "Red Hat",
        "Recovering a breached Linux system",
        "https://www.redhat.com/en/blog/recovering-breached-system",
    ),
    "cid-report": Source(
        "Criminal Investigation Department (Bangladesh)",
        "Cyber Crime Complain",
        "https://www.cid.gov.bd/hot-line-number-for-cyber-complain",
    ),
    "cirt-report": Source(
        "BGD e-GOV CIRT (Bangladesh)",
        "Report Incident Form",
        "https://www.cirt.gov.bd/report-incident",
    ),
}

CONTACTS: tuple[Contact, ...] = (
    Contact(
        "police",
        "999",
        "https://bangladesh.gov.bd/pages/static-pages/69a55ba386514399668e4e89",
    ),
    Contact("cid", "01320010148", "https://www.cid.gov.bd/cpc"),
    Contact("women", "01320000888", "https://www.police.gov.bd/en/police_cyber_support_for_women"),
    Contact("cirt", "+880255007183", "https://www.cirt.gov.bd/report-incident"),
    Contact("bkash", "16247", "https://www.bkash.com/en/customer-service/avoid-fraud"),
    Contact("bank", "16236", "https://www.bb.org.bd/en/index.php/about/contact"),
)

#: One place to report to in some other countries, by country. Each number was read on the
#: organisation's own page on 2026-12-25.
ABROAD: tuple[Contact, ...] = (
    Contact("au", "1300 292 371", "https://www.cyber.gov.au/report-and-recover/where-get-help"),
    Contact("ca", "1-888-495-8501", "https://reportcyberandfraud.canada.ca/"),
    Contact("gb", "0300 123 2040", "https://www.reportfraud.police.uk/contact-us"),
    Contact("in", "1930", "https://cybercrime.gov.in/"),
    Contact("pk", "1799", "https://nccia.gov.pk/helpline.html"),
    Contact("sg", "1799", "https://www.scamshield.gov.sg/check-for-scams/scamshield-helpline"),
    Contact("us", "1-877-382-4357", "https://www.ftc.gov/about-ftc/contact"),
)

_Q = Question
_WORK = Step("work", Phase.NOW, ("ncsc-work",), (_Q.WORK,))
_BANK = Step("bank", Phase.NOW, ("ms-scams", "traficom-calls"), (_Q.PAID, _Q.SAVED, _Q.TYPED))
_PASSWORDS = Step(
    "passwords",
    Phase.NOW,
    ("traficom-calls", "ms-account"),
    (_Q.PASSWORD, _Q.ACCESS, _Q.TYPED),
)
_EVIDENCE = Step("evidence", Phase.NEXT, ("traficom-calls",))
_SCAN = Step("scan", Phase.NEXT, ("ms-scams", "ms-offline"))
_EXTENSIONS = Step("extensions", Phase.NEXT, ("ms-unwanted",))
_UPDATE = Step("update", Phase.LATER, ("ncsc-infected",))
_WIPE = Step("wipe", Phase.LATER, ("ncsc-infected", "ms-reset"))
_REPORT = Step("report", Phase.LATER, ("cirt-report", "cid-report"))

PLANS: Mapping[Situation, Plan] = {
    Situation.SCAM: Plan(
        (_Q.ACCESS, _Q.PAID, _Q.PASSWORD, _Q.WORK),
        (
            Step("hang-up", Phase.NOW, ("ms-scams", "traficom-calls")),
            Step("offline", Phase.NOW, ("traficom-calls",), (_Q.ACCESS,)),
            _BANK,
            _PASSWORDS,
            _WORK,
            _EVIDENCE,
            Step("remove-tool", Phase.NEXT, ("ms-scams", "traficom-calls"), (_Q.ACCESS,)),
            _SCAN,
            Step("refund", Phase.LATER, ("oag-scams",)),
            Step("reset", Phase.LATER, ("ms-scams", "ms-reset"), (_Q.ACCESS,)),
            _REPORT,
        ),
    ),
    Situation.RANSOMWARE: Plan(
        (_Q.WORK,),
        (
            Step("offline-ransom", Phase.NOW, ("cisa-ransomware", "no-more-ransom")),
            Step("photo", Phase.NOW, ("no-more-ransom",)),
            Step("no-pay", Phase.NOW, ("no-more-ransom", "ncsc-ransomware")),
            _WORK,
            Step("clean", Phase.NEXT, ("no-more-ransom", "ms-offline")),
            Step("free-key", Phase.NEXT, ("no-more-ransom",)),
            Step("ransom-passwords", Phase.NEXT, ("ncsc-ransomware",)),
            Step("ransom-wipe", Phase.LATER, ("ncsc-ransomware",)),
            Step("restore", Phase.LATER, ("ncsc-ransomware",)),
            _REPORT,
        ),
    ),
    Situation.ACCOUNT: Plan(
        (_Q.SAVED, _Q.WORK),
        (
            _BANK,
            Step("get-in", Phase.NOW, ("ncsc-account",)),
            Step("mail-rules", Phase.NOW, ("ncsc-account",)),
            Step("new-password", Phase.NOW, ("ncsc-account", "ms-account")),
            _WORK,
            Step("sign-out", Phase.NEXT, ("ncsc-account",)),
            Step("two-step", Phase.NEXT, ("ncsc-account",)),
            _SCAN,
            Step("tell-contacts", Phase.LATER, ("ncsc-account",)),
            _REPORT,
        ),
    ),
    Situation.PROGRAM: Plan(
        (_Q.TYPED, _Q.WORK),
        (
            Step("offline-program", Phase.NOW, ("no-more-ransom",)),
            _BANK,
            _PASSWORDS,
            _WORK,
            _EVIDENCE,
            _SCAN,
            Step("remove-program", Phase.NEXT, ("ms-unwanted",)),
            _EXTENSIONS,
            _WIPE,
            _UPDATE,
            _REPORT,
        ),
    ),
    Situation.LOST: Plan(
        (_Q.SAVED, _Q.WORK),
        (
            Step("find", Phase.NOW, ("ms-lost",)),
            Step("lost-passwords", Phase.NOW, ("ms-lost", "ncsc-account")),
            _BANK,
            _WORK,
            Step("lost-sign-out", Phase.NEXT, ("ncsc-account",)),
            Step("police", Phase.NEXT, ("ms-lost",)),
            Step("found-trap", Phase.LATER, ("ncsc-found",)),
        ),
        checks=False,
    ),
    Situation.UNSURE: Plan(
        (_Q.WORK,),
        (
            Step("careful", Phase.NOW, ("traficom-calls",)),
            _WORK,
            Step("signs", Phase.NEXT, ("ncsc-infected",)),
            _SCAN,
            _EXTENSIONS,
            _UPDATE,
            _WIPE,
        ),
    ),
}


def steps_for(
    situation: Situation, answers: Mapping[Question, bool], *, linux: bool = False
) -> tuple[Step, ...]:
    """The steps to show, in order. What was not answered counts as a yes: a step too many is
    better than one that is missing. ``linux``: with the sources for a Linux PC."""
    plan = PLANS[situation]
    return tuple(
        replace(step, sources=LINUX[step.id]) if linux and step.id in LINUX else step
        for step in plan.steps
        if not step.only_if
        or any(answers.get(q, True) for q in step.only_if if q in plan.questions)
    )
