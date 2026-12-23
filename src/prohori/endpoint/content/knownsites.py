# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Names a link is judged by (step 59a): sites that are often imitated, and shared endings.

The lists are Prohori's own choice, not a ranking and not a list of safe sites: a site is here
because people sign in or pay there, so that others imitate its name.
"""


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


#: Sites whose names are often imitated.
KNOWN = _words(
    """
    google.com gmail.com youtube.com microsoft.com live.com outlook.com office.com office365.com
    microsoftonline.com windows.com sharepoint.com onedrive.com skype.com bing.com azure.com
    apple.com icloud.com amazon.com amazonaws.com facebook.com messenger.com instagram.com
    whatsapp.com threads.net linkedin.com twitter.com tiktok.com snapchat.com telegram.org
    discord.com reddit.com pinterest.com netflix.com spotify.com disneyplus.com twitch.tv
    paypal.com stripe.com wise.com revolut.com payoneer.com venmo.com cash.app skrill.com
    westernunion.com moneygram.com visa.com mastercard.com americanexpress.com chase.com
    bankofamerica.com wellsfargo.com citibank.com capitalone.com usbank.com hsbc.com
    barclays.com lloydsbank.com natwest.com santander.com monzo.com ing.com bnpparibas.com
    deutsche-bank.de sparkasse.de postbank.de standardchartered.com hdfcbank.com icicibank.com
    onlinesbi.sbi paytm.com phonepe.com bkash.com nagad.com.bd dutchbanglabank.com coinbase.com
    binance.com kraken.com blockchain.com metamask.io ledger.com trezor.io crypto.com opensea.io
    uniswap.org ebay.com walmart.com target.com bestbuy.com aliexpress.com alibaba.com
    shopify.com etsy.com flipkart.com daraz.com.bd rakuten.co.jp booking.com airbnb.com
    expedia.com uber.com dhl.com fedex.com ups.com usps.com royalmail.com dpd.com
    hermesworld.com github.com gitlab.com bitbucket.org npmjs.com pypi.org python.org docker.com
    nodejs.org stackoverflow.com openai.com chatgpt.com anthropic.com claude.ai huggingface.co
    ollama.com cursor.com jetbrains.com visualstudio.com digitalocean.com cloudflare.com
    heroku.com netlify.com vercel.com godaddy.com namecheap.com hostinger.com wordpress.com
    wordpress.org adobe.com dropbox.com box.com wetransfer.com docusign.com docusign.net zoom.us
    slack.com notion.so atlassian.com trello.com canva.com figma.com salesforce.com zendesk.com
    mailchimp.com sendgrid.com oracle.com intuit.com quickbooks.com dell.com lenovo.com
    samsung.com yahoo.com protonmail.com proton.me zoho.com fastmail.com mozilla.org firefox.com
    brave.com bitwarden.com 1password.com lastpass.com dashlane.com okta.com duosecurity.com
    authy.com norton.com mcafee.com malwarebytes.com kaspersky.com avast.com bitdefender.com
    virustotal.com steampowered.com steamcommunity.com epicgames.com roblox.com minecraft.net
    playstation.com xbox.com nintendo.com blizzard.com ea.com wikipedia.org archive.org
    nvidia.com intel.com putty.org 7-zip.org videolan.org obsproject.com notepad-plus-plus.org
    winrar.com teamviewer.com anydesk.com keepass.info
    """
)

#: Honest sites whose names are close to one above; they are not told apart by anything else.
HONEST = _words(
    """
    wikimedia.org archives.gov pcloud.com windowsupdate.com sharepointonline.com telegra.ph
    ondigitalocean.app tiktokv.com
    """
)

#: Endings of two parts under which names are sold.
SECOND_LEVEL = frozenset(
    f"{second}.{country}"
    for country, seconds in {
        "uk": "co org me ltd plc ac gov nhs net",
        "au": "com net org edu gov id",
        "nz": "co net org govt ac",
        "za": "co org gov net ac",
        "in": "co net org gov ac firm gen ind",
        "bd": "com net org gov edu ac info",
        "pk": "com net org gov edu",
        "lk": "com org gov",
        "np": "com org gov",
        "jp": "co ne or go ac",
        "kr": "co or go ac",
        "cn": "com net org gov edu",
        "tw": "com net org gov edu",
        "hk": "com net org gov edu",
        "sg": "com net org gov edu",
        "my": "com net org gov edu",
        "ph": "com net org gov edu",
        "id": "co or go ac web",
        "th": "co or go ac in",
        "vn": "com net org gov edu",
        "br": "com net org gov edu",
        "ar": "com net org gob edu",
        "mx": "com net org gob edu",
        "co": "com net org gov edu",
        "pe": "com net org gob edu",
        "tr": "com net org gov edu",
        "il": "co org gov ac",
        "sa": "com net org gov edu",
        "ae": "co net org gov ac",
        "eg": "com net org gov edu",
        "ng": "com net org gov edu",
        "ke": "co or go ac",
        "ua": "com net org gov edu",
        "pl": "com net org gov edu",
        "gr": "com net org gov edu",
        "es": "com org gob",
    }.items()
    for second in seconds.split()
)

#: Endings under which anyone gets a name of their own at once, usually for nothing.
SHARED = _words(
    """
    github.io gitlab.io pages.dev workers.dev web.app firebaseapp.com netlify.app vercel.app
    onrender.com herokuapp.com fly.dev glitch.me surge.sh repl.co replit.app azurewebsites.net
    web.core.windows.net blob.core.windows.net cloudfront.net s3.amazonaws.com trycloudflare.com
    ngrok.io ngrok-free.app ngrok.app loca.lt blogspot.com wordpress.com weebly.com wixsite.com
    webflow.io square.site godaddysites.com myshopify.com duckdns.org no-ip.org ddns.net
    hopto.org zapto.org 000webhostapp.com framer.app notion.site r2.dev lovable.app
    """
)

#: Pages of well-known services that anyone can write or upload.
PUBLISHED = _words(
    """
    sites.google.com docs.google.com drive.google.com forms.gle storage.googleapis.com
    script.google.com raw.githubusercontent.com gist.github.com cdn.discordapp.com
    media.discordapp.net forms.office.com 1drv.ms telegra.ph pastebin.com ipfs.io
    """
)

#: Services that hide where a link goes.
SHORTENERS = _words(
    """
    bit.ly bitly.com tinyurl.com t.co goo.gl ow.ly is.gd v.gd buff.ly rebrand.ly cutt.ly
    shorturl.at rb.gy t.ly tiny.cc lnkd.in s.id qrco.de urlz.fr bl.ink soo.gd clck.ru
    """
)

#: Endings that read like a file, and endings bought cheaply in bulk.
FILE_ENDINGS = frozenset({"zip", "mov"})
CHEAP_ENDINGS = _words(
    """
    top xyz icu cyou cfd sbs click link shop online site website live buzz monster quest rest tk
    ml ga cf gq vip win bid loan work support help rocks fun lol pw
    """
)

#: Words that ask for a sign-in, money or haste next to a name.
CUES = _words(
    """
    login signin logon sign-in auth sso account accounts secure security verify verification
    verified confirm update support help helpdesk service services customer billing invoice
    payment payments pay wallet recovery recover unlock unlocked locked suspended alert notice
    refund reward gift prize delivery parcel tracking track redelivery password reset online
    """
)
