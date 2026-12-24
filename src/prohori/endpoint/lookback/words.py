# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The words of ``prohori check-pc`` in English and Bangla (step 60c, ADR-0113).

The English text of a finding is written where the finding is made; its Bangla is here, by the
finding's kind. Names a reader has to find on the screen (menus, programs) stay as Windows writes
them in English. A test makes sure that nothing is missing in either language.
"""

from datetime import datetime
from enum import StrEnum

from prohori.endpoint.lookback.logs import Finding


class Language(StrEnum):
    EN = "en"
    BN = "bn"


WORDS: dict[Language, dict[str, str]] = {
    Language.EN: {
        "title": "Has my PC been hacked?",
        "signs": "There are signs of an attack.",
        "look": "Nothing certain, but there are things worth a look.",
        "nothing": "Nothing suspicious was found.",
        "head-signs": "Signs of an attack",
        "head-look": "Worth a look",
        "once": "once",
        "times": "{count} times",
        "on": "on {day}",
        "between": "between {first} and {last}",
        "far": "How far back this looks ({days} days were asked for)",
        "places": "Places where attackers hide",
        "looked-at": "looked at",
        "needs administrator rights": "needs administrator rights",
        "could not be read": "could not be read",
        "denied": "not read: needs administrator rights",
        "missing": "not on this PC",
        "disabled": "turned off in Windows",
        "failed": "could not be read",
        "empty": "empty",
        "back-to": "back to {day}",
        "cut": "more records than can be read",
        "no-older": "Windows kept no older records",
        "admin": "To include what needs administrator rights, run this in an administrator prompt.",
        "limits": (
            "This cannot prove that a PC is clean: attackers can empty logs, and Windows does not "
            "record everything."
        ),
        "made": "Made by Prohori on {day}",
    },
    Language.BN: {
        "title": "আমার পিসি কি হ্যাক হয়েছে?",
        "signs": "আক্রমণের লক্ষণ পাওয়া গেছে।",
        "look": "নিশ্চিত কিছু নয়, তবে কিছু বিষয় একবার দেখে নেওয়া ভালো।",
        "nothing": "সন্দেহজনক কিছু পাওয়া যায়নি।",
        "head-signs": "আক্রমণের লক্ষণ",
        "head-look": "একবার দেখে নিন",
        "once": "একবার",
        "times": "{count} বার",
        "on": "{day} তারিখে",
        "between": "{first} থেকে {last} এর মধ্যে",
        "far": "কত দিন আগে পর্যন্ত দেখা হয়েছে (চাওয়া হয়েছিল {days} দিন)",
        "places": "আক্রমণকারীরা যেসব জায়গায় লুকায়",
        "looked-at": "দেখা হয়েছে",
        "needs administrator rights": "অ্যাডমিনিস্ট্রেটরের অনুমতি লাগবে",
        "could not be read": "পড়া যায়নি",
        "denied": "পড়া হয়নি: অ্যাডমিনিস্ট্রেটরের অনুমতি লাগবে",
        "missing": "এই পিসিতে নেই",
        "disabled": "Windows-এ বন্ধ করা আছে",
        "failed": "পড়া যায়নি",
        "empty": "খালি",
        "back-to": "{day} পর্যন্ত",
        "cut": "এত বেশি রেকর্ড যে সব পড়া যায়নি",
        "no-older": "Windows এর চেয়ে পুরোনো রেকর্ড রাখেনি",
        "admin": (
            "যেগুলোর জন্য অ্যাডমিনিস্ট্রেটরের অনুমতি লাগে, সেগুলোও দেখতে চাইলে PowerShell বা "
            "Command Prompt-এ ডান ক্লিক করে Run as administrator বেছে নিয়ে এটি আবার চালান।"
        ),
        "limits": (
            "এই ফলাফল দিয়ে প্রমাণ হয় না যে পিসিটি নিরাপদ: আক্রমণকারীরা রেকর্ড মুছে ফেলতে পারে, আর "
            "Windows সবকিছু লিখে রাখে না।"
        ),
        "made": "Prohori দিয়ে {day} তারিখে তৈরি",
    },
}

#: The Bangla of each finding: what, advice.
BANGLA: dict[str, tuple[str, str]] = {
    "PRH-WIN-003": (
        "একই জায়গা থেকে অনেকবার ভুল পাসওয়ার্ডের পর কেউ সাইন ইন করেছে",
        "অনুমান করে পাসওয়ার্ড বের করতে পারলে এমনটাই দেখা যায়। আপনি নিজে ভুল টাইপ না করে থাকলে পিসিটির "
        "ইন্টারনেট সংযোগ খুলে দিন, আর অন্য একটি ডিভাইস থেকে অ্যাকাউন্টের পাসওয়ার্ড বদলান।",
    ),
    "PRH-PROC-004": (
        "Windows যেখানে আপনার পাসওয়ার্ড রাখে, একটি প্রোগ্রাম সেখানে ঢুকেছে",
        "ভালো প্রোগ্রাম সাধারণত এটা করে না। পিসিটির ইন্টারনেট সংযোগ খুলে দিন, অন্য ডিভাইস থেকে পাসওয়ার্ডগুলো "
        "বদলান, আর Microsoft Defender Offline দিয়ে স্ক্যান করুন।",
    ),
    "PRH-WIN-001": (
        "এক জায়গা থেকে অনেকবার ভুল পাসওয়ার্ড দেওয়া হয়েছে",
        "কেউ পাসওয়ার্ড অনুমান করার চেষ্টা করে থাকতে পারে; পুরোনো পাসওয়ার্ড রাখা ফোন বা নেটওয়ার্ক ড্রাইভ থেকেও "
        "এমন হয়। Remote Desktop চালু থাকলে আর আপনি তা ব্যবহার না করলে বন্ধ করে দিন।",
    ),
    "PRH-WIN-002": (
        "এক জায়গা থেকে অনেকগুলো অ্যাকাউন্টে ভুল পাসওয়ার্ড দেওয়া হয়েছে",
        "একসঙ্গে অনেক অ্যাকাউন্টের পাসওয়ার্ড অনুমান করলে এমন দেখা যায়। Remote Desktop চালু থাকলে আর আপনি তা "
        "ব্যবহার না করলে বন্ধ করে দিন।",
    ),
    "PRH-WIN-004": (
        "একটি অ্যাকাউন্টকে অ্যাডমিনিস্ট্রেটরের অনুমতি দেওয়া হয়েছে",
        "নতুন পিসি বা অ্যাকাউন্ট তৈরি করলে এটা হয়। অ্যাকাউন্টটি না চিনলে Settings > Accounts > Other users "
        "দেখুন।",
    ),
    "PRH-WIN-005": (
        "Windows-এর নিরাপত্তার রেকর্ড (security log) মুছে ফেলা হয়েছে",
        "আক্রমণকারীরা চিহ্ন লুকাতে এটা করে; কিছু ক্লিনিং প্রোগ্রামও করে। এর আগে কী ঘটেছে, তা এই ফলাফলে নেই।",
    ),
    "PRH-WIN-006": (
        "ভুল পাসওয়ার্ডের কারণে কয়েকটি অ্যাকাউন্ট লক হয়েছে",
        "কেউ হয়তো পাসওয়ার্ড অনুমান করার চেষ্টা করছে।",
    ),
    "PRH-WIN-007": (
        "Microsoft Defender-এর সার্বক্ষণিক সুরক্ষা (real-time protection) বন্ধ করা হয়েছিল",
        "অন্য অ্যান্টিভাইরাস ইনস্টল করলে এটা হয়। আপনি নিজে না করে থাকলে Windows Security থেকে আবার চালু করুন এবং "
        "একটি Full scan চালান।",
    ),
    "PRH-PROC-001": (
        "একটি লুকানো কমান্ড চালানো হয়েছে (encoded PowerShell)",
        "ম্যালওয়্যার এভাবে নিজের কমান্ড লুকায়; কিছু ইনস্টলার ও অফিসের ব্যবস্থাপনার প্রোগ্রামও এটা করে।",
    ),
    "PRH-PROC-002": (
        "একটি Office ফাইল বা ব্রাউজার থেকে কমান্ড চালানোর প্রোগ্রাম খুলেছে",
        "ক্ষতিকর ম্যাক্রো থাকা ফাইল এমন করে। ওই সময়ে আপনি কী খুলেছিলেন, মনে করে দেখুন।",
    ),
    "PRH-PROC-003": (
        "Windows-এ একটি নতুন service ইনস্টল হয়েছে",
        "ইনস্টলার দিয়ে বসানো বেশির ভাগ প্রোগ্রামই এটা করে। প্রোগ্রামটি চেনেন কি না দেখুন।",
    ),
    "defender-found": (
        "Microsoft Defender এই পিসিতে ম্যালওয়্যার পেয়েছে",
        "Defender যা পায়, সাধারণত নিজেই সরিয়ে দেয়। Windows Security > Virus & threat protection > "
        "Protection history খুলে দেখুন কিছু বাকি আছে কি না, আর একটি Full scan চালান।",
    ),
    "odd-service": (
        "সব সময় চলে এমন একটি প্রোগ্রাম অস্বাভাবিক জায়গা থেকে ইনস্টল হয়েছে",
        "Windows-এর service সাধারণত Program Files বা Windows ফোল্ডার থেকে চলে। "
        "প্রোগ্রামটি চেনেন কি না দেখুন।",
    ),
    "hidden-autostart": (
        "একটি স্ক্রিপ্ট বা লুকানো কমান্ড নিজে নিজে চালু হয়",
        "পিসি রিস্টার্ট করলেও যেন থেকে যায়, সে জন্য ম্যালওয়্যার এটা করে। কিছু ড্রাইভার ও অফিসের প্রোগ্রামও করে। "
        "নামটি চেনেন কি না দেখুন।",
    ),
    "unsigned-autostart": (
        "যার পরিচয় যাচাই করা যায় না, এমন একটি প্রোগ্রাম নিজে নিজে চালু হয়",
        "এতে বিশ্বস্ত স্বাক্ষর (signature) নেই, আর এটি এমন জায়গায় আছে যেখানে যেকোনো প্রোগ্রাম ফাইল রাখতে পারে। "
        "ছোট ভালো প্রোগ্রামও এমন হতে পারে। না চিনলে Task Manager > Startup apps থেকে বন্ধ করুন এবং "
        "ফোল্ডারটি Microsoft Defender দিয়ে স্ক্যান করুন।",
    ),
    "remote-desktop": (
        "Remote Desktop চালু আছে",
        "পাসওয়ার্ড জানলে অন্য কেউ নেটওয়ার্ক দিয়ে এই পিসিতে সাইন ইন করতে পারবে। ব্যবহার না করলে Settings > "
        "System > Remote Desktop থেকে বন্ধ করুন।",
    ),
    "administrators": (
        "এই পিসিতে কয়েকটি অ্যাকাউন্ট অ্যাডমিনিস্ট্রেটর",
        "অ্যাডমিনিস্ট্রেটর এখানে সবকিছু করতে পারে। Windows-এর নিজের Administrator (বন্ধ থাকে) আর আপনার একটি "
        "অ্যাকাউন্ট থাকা স্বাভাবিক। এর কোনোটি না চিনলে Settings > Accounts > Other users থেকে সরিয়ে দিন।",
    ),
    "hosts-file": (
        "এই পিসিতে একটি পরিচিত সাইটের ঠিকানা বদলে দেওয়া আছে",
        "hosts ফাইল দিয়ে আপনাকে নকল সাইটে নেওয়া যায়, বা নিরাপত্তার প্রোগ্রামের আপডেট আটকানো যায়। ডেভেলপার ও কিছু "
        "প্রতিষ্ঠান ইচ্ছা করেও এটা বদলায়।",
    ),
    "remote-tool": (
        "অন্য কেউ ইন্টারনেট দিয়ে এই পিসি চালাতে পারে, এমন একটি প্রোগ্রাম এখানে আছে",
        "সাপোর্টের লোকেরা এসব প্রোগ্রাম ব্যবহার করে, আবার প্রতারকেরাও মানুষকে দিয়ে এগুলো ইনস্টল করায়। আপনি না চেয়ে "
        "থাকলে পিসির ইন্টারনেট সংযোগ খুলে দিন, তারপর Settings > Apps > Installed apps থেকে "
        "প্রোগ্রামটি সরান।",
    ),
    "unsigned-running": (
        "যার পরিচয় যাচাই করা যায় না, এমন একটি প্রোগ্রাম এখন চলছে",
        "এতে বিশ্বস্ত স্বাক্ষর (signature) নেই, আর এটি এমন জায়গায় আছে যেখানে যেকোনো প্রোগ্রাম ফাইল রাখতে পারে। "
        "ছোট ভালো প্রোগ্রামও এমন হতে পারে। না চিনলে ফোল্ডারটি Microsoft Defender দিয়ে স্ক্যান করুন।",
    ),
    "protection-off": (
        "Windows-এর কিছু সুরক্ষা বন্ধ আছে",
        "ম্যালওয়্যার এগুলো বন্ধ করে দেয়; কিছু প্রোগ্রাম ও মানুষও করে। প্রতিটি কী আর কীভাবে চালু করবেন, "
        "`prohori checkup` তা বলে দেয়।",
    ),
    "defender-exclusions": (
        "Microsoft Defender-কে কিছু জায়গা না দেখতে বলা আছে",
        "ম্যালওয়্যার নিজের জন্য এমন জায়গা যোগ করে; ডেভেলপার আর গেমও করে। Windows Security > Virus & threat "
        "protection > Manage settings > Exclusions দেখুন।",
    ),
}

_MONTHS = (
    "জানুয়ারি", "ফেব্রুয়ারি", "মার্চ", "এপ্রিল", "মে", "জুন", "জুলাই", "আগস্ট", "সেপ্টেম্বর", "অক্টোবর",
    "নভেম্বর", "ডিসেম্বর",
)  # fmt: skip
_ENGLISH_MONTHS = (
    "January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December",
)  # fmt: skip
_DIGITS = str.maketrans("0123456789", "০১২৩৪৫৬৭৮৯")


def number(value: int, language: Language) -> str:
    return str(value).translate(_DIGITS) if language is Language.BN else str(value)


def day(moment: datetime, language: Language) -> str:
    local = moment.astimezone()
    months = _MONTHS if language is Language.BN else _ENGLISH_MONTHS
    return f"{number(local.day, language)} {months[local.month - 1]} {number(local.year, language)}"


def finding_words(finding: Finding, language: Language) -> tuple[str, str]:
    """What was found and what to do; in English when it has no Bangla."""
    if language is Language.BN:
        return BANGLA.get(finding.kind, (finding.what, finding.advice))
    return finding.what, finding.advice
