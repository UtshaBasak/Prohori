# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The steps of ``prohori help-me`` that are done differently on a Linux PC (step 91c, ADR-0181).

Only what names a program or menu of Windows is here; the other steps are the same everywhere. The
steps about a lost laptop stay as they are: nobody runs this on the laptop that is gone. The menus
are Ubuntu's, which most people with a Linux desktop have, and the words say what to look for
elsewhere.
"""

from prohori.endpoint.lookback.language import Language

#: By step: the sources it comes from, instead of those for Windows.
SOURCES: dict[str, tuple[str, ...]] = {
    "remove-tool": ("traficom-calls", "ubuntu-remove"),
    "scan": ("redhat-breached",),
    "reset": ("debian-compromised", "ubuntu-install"),
    "clean": ("no-more-ransom", "redhat-breached"),
    "ransom-wipe": ("ncsc-ransomware", "ubuntu-install"),
    "remove-program": ("ubuntu-remove",),
    "wipe": ("debian-compromised", "ubuntu-install"),
    "update": ("ncsc-infected", "ubuntu-update"),
}

STEPS: dict[Language, dict[str, tuple[str, str]]] = {
    Language.EN: {
        "remove-tool": (
            "If they had you install a program: remove it",
            "Open the App Center (or the software program of your system), choose Manage, and "
            "uninstall what they had you install (often AnyDesk, TeamViewer or RustDesk). Then "
            "connect to the internet again.",
        ),
        "scan": (
            "Look for what they left behind",
            "Linux has no antivirus of its own. `prohori check-pc` looks at what starts by itself, "
            "at keys and at accounts; run it with `sudo` to see everything. To look for known "
            "malware too, install ClamAV from your system's own software source and run "
            "`clamscan -r -i ~`. It finds only what it knows.",
        ),
        "reset": (
            "If strange things go on, install the system anew",
            "Copy your own files first, but no programs or scripts. Then start the PC from an "
            "installation drive that you made on another PC, and choose to erase the disk. Ask "
            "somebody you trust if you have not done it before.",
        ),
        "clean": (
            "Find the malware, but do not wipe the PC yet",
            "Run `prohori check-pc` with `sudo`: it names what starts by itself. This does not "
            "unlock the files. Do not delete them: the next step may still open them.",
        ),
        "ransom-wipe": (
            "Then wipe the PC and install the system again",
            "This is the safest way to be rid of it, but it deletes the locked files and "
            "everything else on the PC. Copy the locked files to an empty drive first; without a "
            "backup they are all you have. Make the installation drive on another PC, and ask an "
            "expert if you have not done it before.",
        ),
        "remove-program": (
            "Uninstall what you do not know",
            "Open the App Center (or the software program of your system) and choose Manage. Look "
            "at what came when the trouble began. `prohori startup list --new` shows what started "
            "to run by itself. If you are not sure about a name, ask before you remove it.",
        ),
        "wipe": (
            "If somebody got full rights on it, start afresh",
            "After that nobody can say what they left behind. Install the system again from a "
            "drive made on another PC, then bring back your files, but no programs, from a backup "
            "made before the trouble. What is not backed up is lost. Ask an expert if you have "
            "not done it before.",
        ),
        "update": (
            "Bring the system and your programs up to date",
            "Open the Software Updater, or run `sudo apt update` and then `sudo apt upgrade` (on "
            "Fedora `sudo dnf upgrade`). `prohori checkup` shows which protections are off.",
        ),
    },
    Language.BN: {
        "remove-tool": (
            "তারা কোনো প্রোগ্রাম ইনস্টল করিয়ে থাকলে: সেটি সরান",
            "App Center (বা আপনার সিস্টেমের সফটওয়্যার প্রোগ্রাম) খুলে Manage বেছে নিন, আর তারা যা ইনস্টল "
            "করিয়েছে তা Uninstall করুন (প্রায়ই AnyDesk, TeamViewer বা RustDesk)। তারপর আবার ইন্টারনেটে "
            "যুক্ত হোন।",
        ),
        "scan": (
            "তারা কিছু রেখে গেছে কি না দেখুন",
            "Linux-এ নিজস্ব অ্যান্টিভাইরাস থাকে না। `prohori check-pc` দেখে কী নিজে নিজে চালু হয়, আর কোন কোন "
            "চাবি (key) ও অ্যাকাউন্ট আছে; সব দেখতে `sudo` দিয়ে চালান। পরিচিত ম্যালওয়্যারও খুঁজতে চাইলে আপনার "
            "সিস্টেমের নিজস্ব জায়গা থেকে ClamAV ইনস্টল করে `clamscan -r -i ~` চালান। এটি শুধু চেনা ম্যালওয়্যারই "
            "খুঁজে পায়।",
        ),
        "reset": (
            "অস্বাভাবিক কিছু চলতে থাকলে সিস্টেম নতুন করে ইনস্টল করুন",
            "আগে নিজের ফাইলগুলো কপি করে রাখুন, তবে কোনো প্রোগ্রাম বা স্ক্রিপ্ট নয়। তারপর অন্য পিসিতে তৈরি করা "
            "ইনস্টলেশন ড্রাইভ দিয়ে পিসি চালু করুন, আর ডিস্ক মুছে ফেলার (Erase disk) অপশনটি বেছে নিন। "
            "আগে না করে থাকলে বিশ্বস্ত কারও সাহায্য নিন।",
        ),
        "clean": (
            "ম্যালওয়্যারটি খুঁজুন, তবে এখনই পিসি মুছবেন না",
            "`sudo` দিয়ে `prohori check-pc` চালান: কী নিজে নিজে চালু হয়, তা বলে দেবে। "
            "এতে ফাইলের লক খোলে না। লক হওয়া ফাইলগুলো মুছবেন না: পরের ধাপে সেগুলো হয়তো খোলা যাবে।",
        ),
        "ransom-wipe": (
            "তারপর পিসি পুরো মুছে সিস্টেম আবার ইনস্টল করুন",
            "ম্যালওয়্যার থেকে মুক্ত হওয়ার সবচেয়ে নিরাপদ উপায় এটি, কিন্তু এতে লক হওয়া ফাইলসহ পিসির সবকিছু মুছে "
            "যায়। আগে লক হওয়া ফাইলগুলো একটি খালি ড্রাইভে কপি করুন; ব্যাকআপ না থাকলে আপনার কাছে শুধু এগুলোই আছে। "
            "ইনস্টলেশন ড্রাইভটি অন্য পিসিতে তৈরি করুন, আর আগে না করে থাকলে অভিজ্ঞ কারও সাহায্য নিন।",
        ),
        "remove-program": (
            "যা চেনেন না তা আনইনস্টল করুন",
            "App Center (বা আপনার সিস্টেমের সফটওয়্যার প্রোগ্রাম) খুলে Manage বেছে নিন। "
            "সমস্যা শুরুর সময়ে কী এসেছে, দেখুন। "
            "কী নতুন করে নিজে নিজে চালু হচ্ছে, তা `prohori startup list --new` দেখায়। "
            "কোনো নাম নিয়ে নিশ্চিত না হলে সরানোর আগে কাউকে জিজ্ঞেস করুন।",
        ),
        "wipe": (
            "কেউ পিসির পুরো নিয়ন্ত্রণ পেয়ে থাকলে নতুন করে শুরু করুন",
            "এরপর তারা কী রেখে গেছে, তা আর কেউ নিশ্চিত বলতে পারে না। অন্য পিসিতে তৈরি করা ড্রাইভ দিয়ে "
            "সিস্টেম আবার ইনস্টল করুন, তারপর সমস্যা শুরুর আগের ব্যাকআপ থেকে শুধু ফাইল "
            "ফেরত আনুন, প্রোগ্রাম নয়। যার ব্যাকআপ নেই, তা আর ফেরত পাওয়া যাবে না। "
            "আগে না করে থাকলে অভিজ্ঞ কারও সাহায্য নিন।",
        ),
        "update": (
            "সিস্টেম ও প্রোগ্রামগুলো আপডেট করুন",
            "Software Updater খুলুন, বা `sudo apt update` আর তারপর `sudo apt upgrade` চালান (Fedora-তে "
            "`sudo dnf upgrade`)। কোন সুরক্ষা বন্ধ আছে, তা `prohori checkup` দেখায়।",
        ),
    },
}

#: Instead of the words for Windows in :data:`.words.UI`.
UI: dict[Language, dict[str, str]] = {
    Language.EN: {
        "by-hand": (
            "Do it by hand: pull out the network cable or turn on Airplane mode. To end a program, "
            "open System Monitor, choose it, then End Process. (When Prohori's service is "
            "installed and running, Prohori can do both for you.)"
        ),
    },
    Language.BN: {
        "by-hand": (
            "নিজের হাতে করুন: নেটওয়ার্কের তার খুলে ফেলুন বা Airplane mode চালু করুন। কোনো প্রোগ্রাম বন্ধ করতে "
            "System Monitor খুলে সেটি বেছে নিন, তারপর End Process চাপুন। (Prohori-র service ইনস্টল ও চালু "
            "থাকলে Prohori এ দুটিই করে দিতে পারে।)"
        ),
    },
}
