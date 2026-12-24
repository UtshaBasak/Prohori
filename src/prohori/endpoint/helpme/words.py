# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The words of ``prohori help-me`` in English and Bangla (step 61a, ADR-0114).

Written for somebody who is frightened and does not know Windows: one thing at a time, what to
press, no blame. Menus and programs keep the names the reader sees on the screen. A test makes sure
that nothing is missing in either language.
"""

from prohori.endpoint.helpme.plans import Question, Situation
from prohori.endpoint.lookback.words import Language

UI: dict[Language, dict[str, str]] = {
    Language.EN: {
        "title": "I think I've been hacked",
        "calm": "Take a breath. Do these things in this order; most of them take a few minutes.",
        "which": "What happened?",
        "number": "Type the number and press Enter",
        "answer": "y = yes, n = no, Enter = not sure",
        "here": "Is this the PC with the problem, and may Prohori look at it now? It only reads.",
        "now": "Do this now",
        "next": "Then",
        "later": "After that",
        "contacts": "Whom to call or write to in Bangladesh",
        "elsewhere": (
            "In another country, call your bank and the police there first. Some places to report "
            "to (elsewhere, look up your national cyber security centre):"
        ),
        "doubt": (
            "If you are in doubt, stop and ask a professional or somebody you know and trust. Do "
            "not accept help from strangers who offer it."
        ),
        "sources": "Where this advice comes from",
        "phone": "Open links on your phone or another device, not on the PC with the problem.",
        "reviewed": "The advice and the numbers were last checked on {day}.",
        "looking": "Now Prohori looks at this PC; this can take a minute. It changes nothing.",
        "looked": "What Prohori found on this PC",
        "offer-cut": (
            "If you cannot pull the plug: shall Prohori cut this PC off the network for one hour? "
            "It ends by itself."
        ),
        "offer-freeze": (
            "{name} is running and lets others use this PC. Shall Prohori freeze it? Say no if "
            "your own support uses it."
        ),
        "offer-aside": (
            "Freeze this program and put it in quarantine: {name}? Say yes only if you do not "
            "know it."
        ),
        "by-hand": (
            "Do it by hand: pull out the network cable or turn on Airplane mode. To end a program, "
            "press Ctrl+Shift+Esc, choose it, then End task. (When Prohori's service is installed "
            "and running, Prohori can do both for you.)"
        ),
        "done": "Done:",
        "undo-with": "To take it back:",
        "failed": "Not done:",
        "cut": (
            "The PC is cut off for one hour. If somebody still moves the mouse, pull the cable or "
            "turn the PC off. Updates and web pages do not work in the meantime."
        ),
    },
    Language.BN: {
        "title": "মনে হচ্ছে আমি হ্যাক হয়েছি",
        "calm": "একটু শান্ত হোন। নিচের কাজগুলো এই ক্রমেই করুন; বেশির ভাগ কাজে কয়েক মিনিট লাগে।",
        "which": "কী ঘটেছে?",
        "number": "নম্বরটি লিখে Enter চাপুন",
        "answer": "y = হ্যাঁ, n = না, Enter = নিশ্চিত নই",
        "here": ("সমস্যাটি কি এই পিসিতেই, আর Prohori কি এখন এটি দেখতে পারে? এটি শুধু পড়ে, কিছু বদলায় না।"),
        "now": "এখনই করুন",
        "next": "তারপর",
        "later": "এরপর",
        "contacts": "বাংলাদেশে কাকে জানাবেন",
        "elsewhere": (
            "অন্য দেশে থাকলে আগে আপনার ব্যাংক ও সেখানকার পুলিশকে জানান। কয়েকটি দেশে অভিযোগ জানানোর জায়গা "
            "(অন্য কোথাও থাকলে সে দেশের জাতীয় সাইবার নিরাপত্তা কেন্দ্র খুঁজে নিন):"
        ),
        "doubt": (
            "সন্দেহ থাকলে থামুন, আর একজন পেশাদার বা চেনা বিশ্বস্ত কারও সাহায্য নিন। অপরিচিত কেউ নিজে থেকে "
            "সাহায্য করতে চাইলে নেবেন না।"
        ),
        "sources": "এই পরামর্শ কোথা থেকে নেওয়া",
        "phone": "লিংকগুলো ফোনে বা অন্য ডিভাইসে খুলুন, সমস্যা হওয়া পিসিতে নয়।",
        "reviewed": "পরামর্শ ও নম্বরগুলো সর্বশেষ {day} তারিখে যাচাই করা হয়েছে।",
        "looking": "এখন Prohori এই পিসিটি দেখছে; এক মিনিট লাগতে পারে। এটি কিছু বদলায় না।",
        "looked": "এই পিসিতে Prohori যা পেয়েছে",
        "offer-cut": (
            "নিজে সংযোগ খুলতে না পারলে: Prohori কি এক ঘণ্টার জন্য এই পিসিকে নেটওয়ার্ক থেকে আলাদা করবে? সময় "
            "শেষে এটি নিজেই আবার চালু হবে।"
        ),
        "offer-freeze": (
            "{name} চলছে, আর এটি দিয়ে অন্য কেউ এই পিসি চালাতে পারে। Prohori কি এটি থামিয়ে রাখবে? আপনার "
            "নিজের সাপোর্ট এটি ব্যবহার করলে না বলুন।"
        ),
        "offer-aside": ("এই প্রোগ্রামটি থামিয়ে কোয়ারেন্টাইনে রাখব: {name}? শুধু না চিনলে তবেই হ্যাঁ বলুন।"),
        "by-hand": (
            "নিজে করুন: নেটওয়ার্কের তার খুলে ফেলুন বা Airplane mode চালু করুন। কোনো প্রোগ্রাম বন্ধ করতে "
            "Ctrl+Shift+Esc চেপে সেটি বেছে নিন, তারপর End task চাপুন। (Prohori-র service ইনস্টল ও চালু "
            "থাকলে Prohori এ দুটিই করে দিতে পারে।)"
        ),
        "done": "হয়েছে:",
        "undo-with": "ফিরিয়ে নিতে:",
        "failed": "হয়নি:",
        "cut": (
            "পিসিটি এক ঘণ্টার জন্য নেটওয়ার্ক থেকে আলাদা। তারপরও কেউ মাউস নাড়ালে তার খুলে ফেলুন বা পিসি বন্ধ "
            "করুন। এ সময় আপডেট ও ওয়েব পেজ কাজ করবে না।"
        ),
    },
}

SITUATIONS: dict[Language, dict[Situation, str]] = {
    Language.EN: {
        Situation.SCAM: "A caller, message or pop-up tricked me, or a stranger used my PC",
        Situation.RANSOMWARE: "My files do not open and a note asks for money",
        Situation.ACCOUNT: "Somebody got into my e-mail, Facebook, bank or other account",
        Situation.PROGRAM: "There is a program or pop-up I do not know",
        Situation.LOST: "My laptop was lost or stolen",
        Situation.UNSURE: "Something is strange, but I do not know what",
    },
    Language.BN: {
        Situation.SCAM: "ফোন, মেসেজ বা পপ-আপ দিয়ে আমাকে ঠকানো হয়েছে, বা অপরিচিত কেউ আমার পিসি চালিয়েছে",
        Situation.RANSOMWARE: "আমার ফাইল খুলছে না, আর একটি বার্তায় টাকা চাইছে",
        Situation.ACCOUNT: "কেউ আমার ইমেইল, Facebook, ব্যাংক বা অন্য অ্যাকাউন্টে ঢুকেছে",
        Situation.PROGRAM: "পিসিতে এমন প্রোগ্রাম বা পপ-আপ দেখছি যা আমি চিনি না",
        Situation.LOST: "আমার ল্যাপটপ হারিয়ে গেছে বা চুরি হয়েছে",
        Situation.UNSURE: "কিছু একটা অস্বাভাবিক, কিন্তু কী তা বুঝতে পারছি না",
    },
}

QUESTIONS: dict[Language, dict[Question, str]] = {
    Language.EN: {
        Question.ACCESS: "Did they control your PC, or have you install a program?",
        Question.PAID: "Did you pay, give card, bank or wallet details, or open your bank then?",
        Question.PASSWORD: "Did you tell them a password, a PIN or a code?",
        Question.TYPED: "Did you type a password or bank details on this PC since it began?",
        Question.SAVED: "Is a bank, card or mobile wallet part of it, or saved on it?",
        Question.WORK: "Is it a work or school PC or account?",
    },
    Language.BN: {
        Question.ACCESS: "তারা কি আপনার পিসি নিয়ন্ত্রণ করেছে, বা কোনো প্রোগ্রাম ইনস্টল করিয়েছে?",
        Question.PAID: (
            "আপনি কি টাকা দিয়েছেন, কার্ড, ব্যাংক বা ওয়ালেটের তথ্য দিয়েছেন, বা তখন ব্যাংকে সাইন ইন করেছিলেন?"
        ),
        Question.PASSWORD: "আপনি কি তাদের কোনো পাসওয়ার্ড, পিন বা কোড বলেছেন?",
        Question.TYPED: "এটা শুরু হওয়ার পর কি এই পিসিতে পাসওয়ার্ড বা ব্যাংকের তথ্য লিখেছেন?",
        Question.SAVED: "এতে কি ব্যাংক, কার্ড বা মোবাইল ওয়ালেট জড়িত, বা সেগুলোর তথ্য রাখা আছে?",
        Question.WORK: "এটি কি অফিস বা শিক্ষাপ্রতিষ্ঠানের পিসি বা অ্যাকাউন্ট?",
    },
}

#: By step: what to do, and how.
STEPS: dict[Language, dict[str, tuple[str, str]]] = {
    Language.EN: {
        "hang-up": (
            "End the call, and close the window",
            "You owe them no explanation. Never call a number that a pop-up shows. If a page does "
            "not close, press Alt+F4, or restart the PC.",
        ),
        "offline": (
            "If they got into this PC: take it off the internet",
            "Pull out the network cable, or turn on Airplane mode (click the network icon next to "
            "the clock). This can cut off somebody who is still connected.",
        ),
        "bank": (
            "If money, a card or a wallet is involved: call your bank or wallet now",
            "Use the number on your card or the official one, never one the caller gave you. Ask "
            "them to block the card or account and to stop the payment. Do not open your bank on "
            "the PC with the problem.",
        ),
        "passwords": (
            "Change the passwords they may know, from another device",
            "Use a phone or PC they never touched. Start with e-mail, then bank, then the rest, "
            "each with a new password of its own, and turn on two-step sign-in. If you have no "
            "other device, finish the scan below first.",
        ),
        "work": (
            "If it belongs to work or school: tell their IT help desk now",
            "Early is better, and it is their job. Do what they say before you change anything.",
        ),
        "evidence": (
            "Keep the proof before you remove anything",
            "Photograph the messages, phone numbers, payment receipts, web addresses and the names "
            "of the programs. Write down what happened and when.",
        ),
        "remove-tool": (
            "If they had you install a program: remove it",
            "Open Settings > Apps > Installed apps, sort by date, and uninstall what they had you "
            "install (often AnyDesk, TeamViewer or the like). Then connect to the internet again.",
        ),
        "scan": (
            "Scan the PC with Microsoft Defender",
            "Save your work. Open Windows Security > Virus & threat protection > Scan options. Run "
            "a Full scan, then the Microsoft Defender Offline scan; that one restarts the PC. If "
            "you use another antivirus program, scan with that.",
        ),
        "refund": (
            "Expect them to try again",
            "Somebody may offer a refund, or to get your money back. Asking for your card or bank "
            "details for it is the same scam.",
        ),
        "reset": (
            "If strange things go on, reset the PC",
            "Copy your own files first, then use Settings > System > Recovery > Reset PC. This "
            "removes programs. Ask somebody you trust if you have not done it before.",
        ),
        "report": (
            "Report it",
            "It helps to catch them, and your bank or insurance may ask for the report. The "
            "contacts are below. For a police case, go to the nearest station with your proof.",
        ),
        "offline-ransom": (
            "Take the PC off the network now",
            "Pull out the network cable and turn off Wi-Fi. Unplug USB drives, and do not connect "
            "a backup drive. Only if you cannot disconnect it, turn the PC off.",
        ),
        "photo": (
            "Photograph the note with your phone",
            "The whole screen, with the names, addresses and numbers on it. They help to find out "
            "which kind it is.",
        ),
        "no-pay": (
            "Do not pay",
            "Nobody can promise that you get your files back. The PC stays infected, and those who "
            "pay are more likely to be attacked again.",
        ),
        "clean": (
            "Remove the malware, but do not wipe the PC yet",
            "Run a Microsoft Defender Offline scan (Windows Security > Virus & threat protection "
            "> Scan options). This does not unlock the files. Do not delete them: the next step "
            "may still open them.",
        ),
        "free-key": (
            "Look for a free key, from another device",
            "Open nomoreransom.org and use its Crypto Sheriff with the note. It says whether a "
            "free tool exists for your kind.",
        ),
        "ransom-wipe": (
            "Then wipe the PC and install Windows again",
            "This is the safest way to be rid of it, but it deletes the locked files and "
            "everything else on the PC. Copy the locked files to an empty drive first; without a "
            "backup they are all you have. Ask an expert if you have not done it before.",
        ),
        "ransom-passwords": (
            "Change your passwords, from another device",
            "Start with e-mail and bank. Whoever got into the PC may know them.",
        ),
        "restore": (
            "Bring your files back from a backup, only onto a clean PC",
            "First be sure that the PC is clean and that the backup was made before the attack.",
        ),
        "get-in": (
            "Get back in through the provider's own help page",
            "Type the address yourself, and look for Help or Account recovery. Do not trust "
            "somebody who offers to recover the account for money.",
        ),
        "mail-rules": (
            "In your e-mail, look for forwarding you did not set up",
            "Attackers have copies of your mail sent to them, so that they can reset your other "
            "passwords. In the mail settings, delete filters and forwarding you do not know.",
        ),
        "new-password": (
            "Change the password, from a device you trust",
            "Change it also everywhere you used the same one. If your PC may be infected and you "
            "have no other device, scan it first.",
        ),
        "sign-out": (
            "Sign out all other devices",
            "In the account's security settings, choose to sign out everywhere. Remove devices and "
            "apps you do not know.",
        ),
        "two-step": (
            "Turn on two-step sign-in",
            "Then a password alone is not enough to get in. Never tell anybody the code.",
        ),
        "tell-contacts": (
            "Tell your contacts",
            "Somebody may have written to them in your name, for example to ask for money.",
        ),
        "offline-program": (
            "Take the PC off the internet, and sign in nowhere on it",
            "Pull out the network cable, or turn on Airplane mode (click the network icon next to "
            "the clock). Never call a number that a pop-up shows.",
        ),
        "remove-program": (
            "Uninstall what you do not know",
            "Open Settings > Apps > Installed apps and sort by date. Look at what came when the "
            "trouble began. If you are not sure about a name, ask before you remove it.",
        ),
        "extensions": (
            "Look at your browser's extensions",
            "Many pop-ups come from one. `prohori extensions check` lists them all; remove those "
            "you do not need, in the browser.",
        ),
        "wipe": (
            "If the scan cannot clean it, start afresh",
            "Wipe the PC and install Windows again, then bring back your files from a backup "
            "made before the trouble. What is not backed up is lost. Ask an expert if you have "
            "not done it before.",
        ),
        "update": (
            "Bring Windows and your programs up to date",
            "Settings > Windows Update. `prohori checkup` shows which protections are off.",
        ),
        "find": (
            "Find and lock it",
            "On another device, open account.microsoft.com/devices, sign in, choose Find My "
            "Device, then the laptop, then Lock. It works only if it was turned on before.",
        ),
        "lost-passwords": (
            "Change your passwords",
            "Start with the Microsoft account and e-mail, then everything that was signed in or "
            "saved in the browser.",
        ),
        "lost-sign-out": (
            "Sign the laptop out of your accounts",
            "In the security settings of e-mail, Facebook and others, remove the laptop from the "
            "list of devices, or sign out everywhere.",
        ),
        "police": (
            "Report it to the police",
            "Go to the nearest station. The serial number is at account.microsoft.com/devices, on "
            "the box or on the receipt. Do not try to get it back alone.",
        ),
        "found-trap": (
            "Do not trust messages that say it was found",
            "Thieves send messages in the name of the maker, with a link that asks for your "
            "password. Do not follow it; open the maker's own page yourself.",
        ),
        "careful": (
            "Until it is checked, do not open your bank or e-mail on it",
            "Use your phone for that. If a stranger is moving the mouse or asks for money, run "
            "this again and choose that situation.",
        ),
        "signs": (
            "Know the usual signs",
            "Pop-ups from programs you do not know, programs that open or close by themselves, "
            "friends who get odd messages from you. A slow PC alone is no proof.",
        ),
    },
    Language.BN: {
        "hang-up": (
            "ফোন কেটে দিন, আর উইন্ডোটি বন্ধ করুন",
            "তাদের কিছু বুঝিয়ে বলার দরকার নেই। পপ-আপে দেখানো নম্বরে কখনো ফোন করবেন না। পেজ বন্ধ না হলে "
            "Alt+F4 চাপুন, বা পিসি রিস্টার্ট করুন।",
        ),
        "offline": (
            "তারা এই পিসিতে ঢুকে থাকলে: ইন্টারনেট সংযোগ খুলে দিন",
            "নেটওয়ার্কের তার খুলে ফেলুন, বা Airplane mode চালু করুন (ঘড়ির পাশের নেটওয়ার্ক আইকনে ক্লিক করুন)। "
            "কেউ তখনো যুক্ত থাকলে এতে তার সংযোগ কেটে যেতে পারে।",
        ),
        "bank": (
            "টাকা, কার্ড বা ওয়ালেট জড়িত থাকলে: এখনই ব্যাংক বা ওয়ালেটে ফোন করুন",
            "কার্ডের পেছনের বা অফিসিয়াল নম্বরে ফোন করুন, কলারের দেওয়া নম্বরে নয়। কার্ড বা অ্যাকাউন্ট ব্লক করতে "
            "এবং লেনদেন থামাতে বলুন। সমস্যা হওয়া পিসিতে ব্যাংকের সাইট খুলবেন না।",
        ),
        "passwords": (
            "যেসব পাসওয়ার্ড তারা জানতে পারে, অন্য ডিভাইস থেকে সেগুলো বদলান",
            "এমন ফোন বা পিসি ব্যবহার করুন যা তারা ধরেনি। আগে ইমেইল, তারপর ব্যাংক, তারপর বাকিগুলো; প্রতিটির জন্য "
            "আলাদা নতুন পাসওয়ার্ড দিন, আর দুই ধাপের সাইন-ইন (two-step) চালু করুন। অন্য ডিভাইস না থাকলে আগে "
            "নিচের স্ক্যানটি শেষ করুন।",
        ),
        "work": (
            "অফিস বা শিক্ষাপ্রতিষ্ঠানের হলে: এখনই তাদের আইটি বিভাগকে জানান",
            "যত আগে জানাবেন তত ভালো, আর এটা তাদেরই কাজ। কিছু বদলানোর আগে তারা যা বলে তা-ই করুন।",
        ),
        "evidence": (
            "কিছু মুছে ফেলার আগে প্রমাণ রাখুন",
            "মেসেজ, ফোন নম্বর, টাকা পাঠানোর রসিদ, ওয়েব ঠিকানা আর প্রোগ্রামের নামের ছবি তুলুন। কী ঘটেছে আর কখন, "
            "লিখে রাখুন।",
        ),
        "remove-tool": (
            "তারা কোনো প্রোগ্রাম ইনস্টল করিয়ে থাকলে: সেটি সরান",
            "Settings > Apps > Installed apps খুলে তারিখ অনুযায়ী সাজান, আর তারা যা ইনস্টল করিয়েছে তা "
            "Uninstall করুন (প্রায়ই AnyDesk, TeamViewer বা এ ধরনের কিছু)। তারপর আবার ইন্টারনেটে "
            "যুক্ত হোন।",
        ),
        "scan": (
            "Microsoft Defender দিয়ে পিসি স্ক্যান করুন",
            "খোলা কাজ সেভ করুন। Windows Security > Virus & threat protection > Scan options খুলুন। "
            "আগে Full scan, তারপর Microsoft Defender Offline scan চালান; দ্বিতীয়টিতে পিসি রিস্টার্ট হয়। "
            "অন্য অ্যান্টিভাইরাস থাকলে সেটি দিয়েই স্ক্যান করুন।",
        ),
        "refund": (
            "তারা আবার চেষ্টা করতে পারে",
            "কেউ টাকা ফেরত দেওয়ার বা উদ্ধার করে দেওয়ার কথা বলতে পারে। এর জন্য কার্ড বা ব্যাংকের তথ্য চাইলে সেটিও "
            "একই প্রতারণা।",
        ),
        "reset": (
            "অস্বাভাবিক কিছু চলতে থাকলে পিসি রিসেট করুন",
            "আগে নিজের ফাইলগুলো কপি করে রাখুন, তারপর Settings > System > Recovery > Reset PC ব্যবহার করুন। "
            "এতে প্রোগ্রামগুলো মুছে যায়। আগে না করে থাকলে বিশ্বস্ত কারও সাহায্য নিন।",
        ),
        "report": (
            "অভিযোগ জানান",
            "এতে অপরাধীদের ধরতে সুবিধা হয়, আর ব্যাংক বা বিমা অভিযোগের কপি চাইতে পারে। যোগাযোগের নম্বর নিচে "
            "আছে। মামলা বা জিডি করতে প্রমাণসহ কাছের থানায় যান।",
        ),
        "offline-ransom": (
            "এখনই পিসিটিকে নেটওয়ার্ক থেকে আলাদা করুন",
            "নেটওয়ার্কের তার খুলে ফেলুন আর Wi-Fi বন্ধ করুন। USB ড্রাইভ খুলে নিন, ব্যাকআপ ড্রাইভ লাগাবেন না। "
            "কোনোভাবেই সংযোগ খুলতে না পারলে তবেই পিসি বন্ধ করুন।",
        ),
        "photo": (
            "ফোন দিয়ে বার্তাটির ছবি তুলুন",
            "পুরো স্ক্রিনের ছবি তুলুন, যেন নাম, ঠিকানা আর নম্বর দেখা যায়। এটা কোন ধরনের আক্রমণ, তা বের করতে "
            "এগুলো কাজে লাগে।",
        ),
        "no-pay": (
            "টাকা দেবেন না",
            "টাকা দিলেও ফাইল ফেরত পাওয়ার নিশ্চয়তা নেই। পিসিতে ম্যালওয়্যার থেকেই যায়, আর যারা টাকা দেয় তাদের ওপর "
            "আবার আক্রমণের সম্ভাবনা বেশি।",
        ),
        "clean": (
            "ম্যালওয়্যার সরান, তবে এখনই পিসি মুছবেন না",
            "Microsoft Defender Offline scan চালান (Windows Security > Virus & threat protection "
            "> Scan options)। এতে ফাইলের লক খোলে না। লক হওয়া ফাইলগুলো মুছবেন না: পরের ধাপে "
            "সেগুলো হয়তো খোলা যাবে।",
        ),
        "free-key": (
            "অন্য ডিভাইস থেকে বিনা মূল্যের সমাধান খুঁজুন",
            "nomoreransom.org খুলে সেখানকার Crypto Sheriff-এ বার্তাটি দিন। আপনার ধরনটির জন্য বিনা মূল্যের টুল "
            "আছে কি না, সেটি বলে দেবে।",
        ),
        "ransom-wipe": (
            "তারপর পিসি পুরো মুছে নতুন করে Windows ইনস্টল করুন",
            "ম্যালওয়্যার থেকে মুক্ত হওয়ার সবচেয়ে নিরাপদ উপায় এটি, কিন্তু এতে লক হওয়া ফাইলসহ "
            "পিসির সবকিছু মুছে যায়। আগে লক হওয়া ফাইলগুলো একটি খালি ড্রাইভে কপি করুন; ব্যাকআপ "
            "না থাকলে আপনার কাছে শুধু এগুলোই আছে। আগে না করে থাকলে অভিজ্ঞ কারও সাহায্য নিন।",
        ),
        "ransom-passwords": (
            "অন্য ডিভাইস থেকে পাসওয়ার্ডগুলো বদলান",
            "আগে ইমেইল আর ব্যাংক। যারা পিসিতে ঢুকেছে, তারা পাসওয়ার্ডগুলো জেনে থাকতে পারে।",
        ),
        "restore": (
            "ব্যাকআপ থেকে ফাইল ফেরত আনুন, তবে শুধু পরিষ্কার পিসিতে",
            "আগে নিশ্চিত হোন যে পিসিতে ম্যালওয়্যার নেই, আর ব্যাকআপটি আক্রমণের আগের।",
        ),
        "get-in": (
            "সেবাটির নিজস্ব সাহায্য পেজ দিয়ে অ্যাকাউন্টে ফিরে যান",
            "ঠিকানাটি নিজে টাইপ করুন, আর Help বা Account recovery খুঁজুন। কেউ টাকার বিনিময়ে অ্যাকাউন্ট উদ্ধার "
            "করে দিতে চাইলে বিশ্বাস করবেন না।",
        ),
        "mail-rules": (
            "ইমেইলে এমন ফরওয়ার্ডিং আছে কি না দেখুন যা আপনি চালু করেননি",
            "আক্রমণকারীরা আপনার মেইলের কপি নিজেদের কাছে পাঠানোর ব্যবস্থা করে, যাতে আপনার অন্য পাসওয়ার্ডও বদলাতে "
            "পারে। মেইলের Settings থেকে অচেনা filter ও forwarding মুছে দিন।",
        ),
        "new-password": (
            "বিশ্বস্ত ডিভাইস থেকে পাসওয়ার্ড বদলান",
            "একই পাসওয়ার্ড আর যেখানে ব্যবহার করেছেন, সেখানেও বদলান। পিসিতে ম্যালওয়্যার থাকতে পারে আর অন্য ডিভাইস "
            "না থাকলে আগে স্ক্যান করুন।",
        ),
        "sign-out": (
            "অন্য সব ডিভাইস থেকে সাইন আউট করুন",
            "অ্যাকাউন্টের security settings থেকে সব জায়গায় সাইন আউট করুন। অচেনা ডিভাইস ও অ্যাপ সরিয়ে দিন।",
        ),
        "two-step": (
            "দুই ধাপের সাইন-ইন (two-step) চালু করুন",
            "তাহলে শুধু পাসওয়ার্ড দিয়ে কেউ ঢুকতে পারবে না। কোডটি কখনো কাউকে বলবেন না।",
        ),
        "tell-contacts": (
            "পরিচিতদের জানান",
            "কেউ আপনার নামে তাদের কাছে মেসেজ পাঠিয়ে থাকতে পারে, যেমন টাকা চেয়ে।",
        ),
        "offline-program": (
            "পিসির ইন্টারনেট সংযোগ খুলে দিন, আর এতে কোথাও সাইন ইন করবেন না",
            "নেটওয়ার্কের তার খুলে ফেলুন, বা Airplane mode চালু করুন (ঘড়ির পাশের নেটওয়ার্ক আইকনে ক্লিক করুন)। "
            "পপ-আপে দেখানো নম্বরে কখনো ফোন করবেন না।",
        ),
        "remove-program": (
            "যা চেনেন না তা আনইনস্টল করুন",
            "Settings > Apps > Installed apps খুলে তারিখ অনুযায়ী সাজান। সমস্যা শুরুর সময়ে কী এসেছে, দেখুন। "
            "কোনো নাম নিয়ে নিশ্চিত না হলে সরানোর আগে কাউকে জিজ্ঞেস করুন।",
        ),
        "extensions": (
            "ব্রাউজারের এক্সটেনশনগুলো দেখুন",
            "অনেক পপ-আপ এক্সটেনশন থেকেই আসে। `prohori extensions check` সবগুলোর তালিকা দেয়; যেগুলো দরকার "
            "নেই, ব্রাউজার থেকে সরিয়ে দিন।",
        ),
        "wipe": (
            "স্ক্যানে পরিষ্কার না হলে নতুন করে শুরু করুন",
            "পিসি পুরো মুছে আবার Windows ইনস্টল করুন, তারপর সমস্যা শুরুর আগের ব্যাকআপ থেকে ফাইল "
            "ফেরত আনুন। যার ব্যাকআপ নেই, তা আর ফেরত পাওয়া যাবে না। আগে না করে থাকলে অভিজ্ঞ কারও "
            "সাহায্য নিন।",
        ),
        "update": (
            "Windows ও প্রোগ্রামগুলো আপডেট করুন",
            "Settings > Windows Update। কোন সুরক্ষা বন্ধ আছে, তা `prohori checkup` দেখায়।",
        ),
        "find": (
            "ল্যাপটপটি খুঁজুন ও লক করুন",
            "অন্য ডিভাইসে account.microsoft.com/devices খুলে সাইন ইন করুন, Find My Device, তারপর "
            "ল্যাপটপটি, তারপর Lock বেছে নিন। আগে থেকে চালু করা থাকলে তবেই এটি কাজ করে।",
        ),
        "lost-passwords": (
            "পাসওয়ার্ডগুলো বদলান",
            "আগে Microsoft অ্যাকাউন্ট ও ইমেইল, তারপর ল্যাপটপে যেগুলোতে সাইন ইন করা ছিল বা ব্রাউজারে সেভ করা ছিল।",
        ),
        "lost-sign-out": (
            "আপনার অ্যাকাউন্টগুলো থেকে ল্যাপটপটি সাইন আউট করুন",
            "ইমেইল, Facebook ও অন্যগুলোর security settings থেকে ডিভাইসের তালিকায় ল্যাপটপটি সরান, বা সব জায়গায় "
            "সাইন আউট করুন।",
        ),
        "police": (
            "পুলিশকে জানান",
            "কাছের থানায় যান। সিরিয়াল নম্বর account.microsoft.com/devices-এ, বাক্সে বা রসিদে পাবেন। একা গিয়ে "
            "ল্যাপটপ উদ্ধারের চেষ্টা করবেন না।",
        ),
        "found-trap": (
            "“পাওয়া গেছে” বলে আসা মেসেজ বিশ্বাস করবেন না",
            "চোরেরা কোম্পানির নামে মেসেজ পাঠায়, আর তাতে এমন লিংক থাকে যা আপনার পাসওয়ার্ড চায়। "
            "সেই লিংকে যাবেন না; কোম্পানির নিজস্ব সাইট নিজে খুলে দেখুন।",
        ),
        "careful": (
            "যাচাই না হওয়া পর্যন্ত এই পিসিতে ব্যাংক বা ইমেইল খুলবেন না",
            "সেগুলোর জন্য ফোন ব্যবহার করুন। অপরিচিত কেউ মাউস নাড়ালে বা টাকা চাইলে এটি আবার চালিয়ে সেই "
            "পরিস্থিতিটি বেছে নিন।",
        ),
        "signs": (
            "সাধারণ লক্ষণগুলো জেনে নিন",
            "অচেনা প্রোগ্রামের পপ-আপ, নিজে নিজে প্রোগ্রাম খোলা বা বন্ধ হওয়া, বন্ধুদের কাছে আপনার নামে অদ্ভুত মেসেজ "
            "যাওয়া। শুধু পিসি ধীর হওয়া কোনো প্রমাণ নয়।",
        ),
    },
}

#: Whom to tell, by the contact's id.
CONTACTS: dict[Language, dict[str, str]] = {
    Language.EN: {
        "police": "National emergency service, when you are in danger or it is happening now",
        "cid": "Cyber Police Centre of the CID, for fraud, hacking and blackmail",
        "women": "Police Cyber Support for Women",
        "cirt": "BGD e-GOV CIRT, the national cyber incident team (online form)",
        "bkash": "bKash; other wallets and banks: the number in their own app or on your card",
        "bank": "Bangladesh Bank, when your bank or wallet does not help",
    },
    Language.BN: {
        "police": "জাতীয় জরুরি সেবা, বিপদে থাকলে বা ঘটনা এখনই ঘটতে থাকলে",
        "cid": "সিআইডির সাইবার পুলিশ সেন্টার, প্রতারণা, হ্যাকিং ও ব্ল্যাকমেইলের জন্য",
        "women": "পুলিশ সাইবার সাপোর্ট ফর উইমেন (নারীদের জন্য)",
        "cirt": "BGD e-GOV CIRT, জাতীয় সাইবার ইনসিডেন্ট টিম (অনলাইন ফরম)",
        "bkash": "বিকাশ; অন্য ওয়ালেট ও ব্যাংকের নম্বর তাদের নিজস্ব অ্যাপে বা আপনার কার্ডে আছে",
        "bank": "বাংলাদেশ ব্যাংক, আপনার ব্যাংক বা ওয়ালেট সাহায্য না করলে",
    },
}

#: The same for :data:`~prohori.endpoint.helpme.plans.ABROAD`.
ABROAD: dict[Language, dict[str, str]] = {
    Language.EN: {
        "au": "Australia: Australian Cyber Security Hotline",
        "ca": "Canada: Canadian Anti-Fraud Centre",
        "gb": "United Kingdom: Report Fraud (in Scotland: police, 101)",
        "in": "India: cyber crime helpline, for money lost; report the rest on the page",
        "pk": "Pakistan: National Cyber Crime Investigation Agency",
        "sg": "Singapore: ScamShield helpline",
        "us": "United States: Federal Trade Commission; the FBI takes reports at www.ic3.gov",
    },
    Language.BN: {
        "au": "অস্ট্রেলিয়া: সাইবার সিকিউরিটি হটলাইন",
        "ca": "কানাডা: কানাডিয়ান অ্যান্টি-ফ্রড সেন্টার",
        "gb": "যুক্তরাজ্য: রিপোর্ট ফ্রড (স্কটল্যান্ডে পুলিশ, ১০১)",
        "in": "ভারত: সাইবার অপরাধ হেল্পলাইন, টাকা হারালে; অন্য অভিযোগ ওয়েবসাইটে",
        "pk": "পাকিস্তান: ন্যাশনাল সাইবার ক্রাইম ইনভেস্টিগেশন এজেন্সি",
        "sg": "সিঙ্গাপুর: স্ক্যামশিল্ড হেল্পলাইন",
        "us": "যুক্তরাষ্ট্র: ফেডারেল ট্রেড কমিশন; এফবিআই অভিযোগ নেয় www.ic3.gov ঠিকানায়",
    },
}
