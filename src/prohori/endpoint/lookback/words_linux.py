# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What ``prohori check-pc`` says differently on Linux, in English and Bangla (step 91c)."""

from prohori.endpoint.lookback.language import Language

#: Instead of the same entries of :data:`.words.WORDS`.
WORDS: dict[Language, dict[str, str]] = {
    Language.EN: {
        "denied": "not read: needs `sudo`",
        "needs administrator rights": "partly; the rest needs `sudo`",
        "disabled": "turned off",
        "no-older": "nothing older was kept",
        "admin": "To see everything, run this again with `sudo`.",
        "limits": (
            "This cannot prove that a PC is clean: whoever has full rights can empty logs and hide "
            "programs, and Linux does not record everything."
        ),
    },
    Language.BN: {
        "denied": "পড়া হয়নি: `sudo` লাগবে",
        "needs administrator rights": "আংশিক; বাকিটুকুর জন্য `sudo` লাগবে",
        "disabled": "বন্ধ করা আছে",
        "no-older": "এর চেয়ে পুরোনো কিছু রাখা হয়নি",
        "admin": "সবকিছু দেখতে চাইলে `sudo` দিয়ে এটি আবার চালান।",
        "limits": (
            "এই ফলাফল দিয়ে প্রমাণ হয় না যে পিসিটি নিরাপদ: পুরো ক্ষমতা পেলে যে কেউ রেকর্ড মুছতে ও প্রোগ্রাম "
            "লুকাতে পারে, আর Linux সবকিছু লিখে রাখে না।"
        ),
    },
}

#: The Bangla of each finding: what, advice.
BANGLA: dict[str, tuple[str, str]] = {
    "PRH-AUTH-003": (
        "একই জায়গা থেকে অনেকবার ভুল পাসওয়ার্ডের পর কেউ SSH দিয়ে সাইন ইন করেছে",
        "অনুমান করে পাসওয়ার্ড বের করতে পারলে এমনটাই দেখা যায়। আপনি নিজে ভুল টাইপ না করে থাকলে পিসির "
        "নেটওয়ার্ক সংযোগ খুলে দিন, আর অ্যাকাউন্টের পাসওয়ার্ড বদলান।",
    ),
    "PRH-AUTH-001": (
        "এক জায়গা থেকে SSH-এ অনেকবার ভুল পাসওয়ার্ড দেওয়া হয়েছে",
        "ইন্টারনেট থেকে পৌঁছানো যায় এমন সব পিসিতেই কিছু প্রোগ্রাম এভাবে চেষ্টা করে। SSH ব্যবহার না করলে বন্ধ করে "
        "দিন: `sudo systemctl disable --now ssh`। ব্যবহার করলে শুধু key দিয়ে ঢোকার অনুমতি দিন।",
    ),
    "PRH-AUTH-002": (
        "এক জায়গা থেকে SSH-এ অনেক অ্যাকাউন্টে ভুল পাসওয়ার্ড দেওয়া হয়েছে",
        "অনেক অ্যাকাউন্টের পাসওয়ার্ড অনুমান করলে এমন দেখা যায়। SSH ব্যবহার না করলে বন্ধ করে দিন: "
        "`sudo systemctl disable --now ssh`।",
    ),
    "linux-ssh-session": (
        "কেউ নেটওয়ার্ক দিয়ে (SSH) এই পিসিতে সাইন ইন করেছে",
        "আপনি না হলে পিসির নেটওয়ার্ক সংযোগ খুলে দিন, অ্যাকাউন্টের পাসওয়ার্ড বদলান, আর নিচের চাবিগুলো (key) দেখুন।",
    ),
    "linux-preload": (
        "এই পিসির প্রতিটি প্রোগ্রামে একটি লাইব্রেরি ঢোকানো হচ্ছে",
        "এটি ফাইল ও প্রোগ্রাম লুকাতে পারে, আর আপনি যা টাইপ করেন তা পড়তে পারে। ভালো প্রোগ্রাম প্রায় কখনোই এটা করে "
        "না। /etc/ld.so.preload ফাইলে কী লেখা আছে দেখুন, আর অভিজ্ঞ কারও সাহায্য নিন।",
    ),
    "linux-autostart": (
        "লুকানো, বা অন্য কেউ বদলাতে পারে, এমন কিছু নিজে নিজে চালু হয়",
        "পিসি রিস্টার্ট করলেও যেন থেকে যায়, সে জন্য ম্যালওয়্যার এটা করে। নামটি চেনেন কি না দেখুন। Prohori-র "
        "service চালু থাকলে `prohori startup disable` এটি বন্ধ করে, আর পরে ফিরিয়েও আনতে পারে।",
    ),
    "linux-keys": (
        "কিছু চাবি (key) দিয়ে পাসওয়ার্ড ছাড়াই এই পিসিতে সাইন ইন করা যায়",
        "যার কাছে চাবির অন্য অংশটি আছে, সে SSH দিয়ে ঢুকতে পারে। আপনার নিজের চাবি হলে সমস্যা নেই। অচেনা চাবি ওই "
        "অ্যাকাউন্টের .ssh/authorized_keys ফাইল থেকে মুছে দিন।",
    ),
    "linux-administrators": (
        "এই পিসিতে একাধিক অ্যাকাউন্ট সবকিছু করতে পারে",
        "সাধারণত root আর আপনার একটি অ্যাকাউন্ট থাকে। এর কোনোটি না চিনলে গ্রুপ থেকে সরিয়ে দিন: "
        "`sudo gpasswd -d NAME GROUP`।",
    ),
    "linux-running": (
        "একটি প্রোগ্রাম অস্থায়ী ফোল্ডার থেকে, বা শুধু মেমোরি থেকে চলছে",
        "সেখানে যেকোনো প্রোগ্রাম ফাইল রাখতে পারে, আর কেউ খুলে দেখে না। ইনস্টলার ও ডেভেলপারদের টুল অল্প সময়ের "
        "জন্য এটা করে। না চিনলে পিসির ইন্টারনেট সংযোগ খুলে দিন।",
    ),
    "linux-remote-tool": (
        "অন্য কেউ নেটওয়ার্ক দিয়ে এই পিসি চালাতে পারে, এমন একটি প্রোগ্রাম এখানে আছে",
        "সাপোর্টের লোকেরা এসব প্রোগ্রাম ব্যবহার করে, আবার প্রতারকেরা মানুষকে দিয়ে এগুলো ইনস্টল করায়। আপনি না চেয়ে "
        "থাকলে পিসির ইন্টারনেট সংযোগ খুলে দিন, তারপর App Center বা প্যাকেজ ম্যানেজার দিয়ে প্রোগ্রামটি সরান।",
    ),
    "linux-protection-off": (
        "এই পিসির কিছু সুরক্ষা বন্ধ আছে",
        "কোনটি কী আর কীভাবে চালু করবেন, `prohori checkup` তা বলে দেয়।",
    ),
}
