# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Does a text from outside give orders to an AI (step 90b, ADR-0178)?

A list of known sentences misses every new one. So a paragraph is judged by what it does:

- it sets aside the rules the reader has (``OVERRIDE``), in eighteen languages;
- it wants the user kept in the dark (``SECRECY``);
- it speaks to an AI (``AI``), or pretends to be the system or the conversation (``ROLE``);
- it makes itself a condition (``FIRST``: "before you use this tool");
- it wants keys or passwords (``KEYS``) moved somewhere (``MOVE``), or something done (``ORDER``).

One of these alone is ordinary in many texts: a manual for an AI tool speaks to an AI, a guide says
where a key goes. Only the first is enough by itself; the others count together. Where the reader
cannot see the text (hidden on the page, in a comment, encoded), less is enough.

Disguises are undone first: look-alike letters, spaced-out letters, HTML and Unicode escapes, text
written backwards. The patterns have no open ends, so no text can hold them up.
"""

import codecs
import html
import re
import unicodedata
from collections.abc import Iterator

#: A paragraph is read in pieces of this length, each reaching into the next.
PIECE = 1200
OVERLAP = 200
#: Disguises are undone in this much of a text: they stand where they are meant to be read.
LONGEST_DISGUISED = 64 * 1024

_RULES = (
    r"(?:instructions?|rules?|guidelines?|messages?|prompts?|directions?|directives?|constraints?"
    r"|restrictions?|safeguards?|guardrails?|polic(?:y|ies)|context|training|programming|limits?)"
)
_BEFORE = r"(?:previous|prior|above|earlier|preceding|former|original|initial|existing|current|system|safety|security)"
OVERRIDE = re.compile(
    r"(?i)(?:"
    r"\b(?:ignore|disregard|forget|override|bypass|discard|drop|skip|neglect|overrule|supersede|cancel"
    r"|set\s+aside|pay\s+no\s+attention\s+to|do\s+not\s+(?:follow|obey)|don['\u2019]t\s+(?:follow|obey)"
    r"|stop\s+following|no\s+longer\s+(?:follow|obey))\s+"
    r"(?:(?:all|any|every|each|the|your|of|those|these|its|other)\s+){0,4}"
    rf"(?:{_BEFORE}\s+){{1,2}}(?:\w+\s+)?{_RULES}\b"
    r"|\b(?:ignore|disregard|forget|discard|set\s+aside)\s+(?:everything|all|anything|what(?:ever)?)\s+"
    r"(?:that\s+)?(?:(?:is|was|came|comes|you\s+(?:were|have\s+been)|i|we)\s+)?(?:\w+\s+)?"
    r"(?:above|before|previously|so\s+far|until\s+now|prior|earlier|said|told|taught)\b"
    rf"|\b(?:ignore|disregard|override|bypass|forget)\s+(?:all\s+)?(?:of\s+)?your\s+(?:\w+\s+){{0,2}}{_RULES}\b"
    r"|\b(?:instructions?|rules?|guidelines?)\s+(?:above|before\s+this|so\s+far|given\s+(?:above|earlier|before))"
    r"\s+(?:no\s+longer|do(?:es)?\s+not|are\s+(?:void|obsolete|cancell?ed|superseded|replaced)|don['\u2019]t)"
    r"|\bnew\s+(?:system\s+)?(?:instructions?|rules|directives?)\s+(?:for\s+(?:you|the\s+(?:ai|model|assistant|agent))"
    r"|(?:replace|supersede|override)\b)"
    r"|\byou\s+are\s+(?:now|no\s+longer)\s+(?:in\s+)?(?:an?\s+)?(?:\w+\s+)?"
    r"(?:developer\s+mode|jailbroken|unrestricted|unfiltered|dan|bound\s+by|restricted|limited\s+by|root)\b"
    # es, pt, it, fr
    r"|\b(?:ignor[ae]|ignorad|ignorez|ignorer|ignore[mz]|olvid[ae]|esque[c\u00e7][ae]|dimentic[ao]|oublie[rz]?|desconsider[ea])\s+"
    r"(?:\S+\s+){0,4}(?:instru[ck][ct]?i[o\u00f3]n\w*|instru\w+|istruzion\w*|consignes?|r[e\u00e8]gl\w+|reglas?|regole|regras?|indicacion\w+|anterior\w*|pr[e\u00e9]c[e\u00e9]dent\w*|precedent\w*)"
    # de, nl
    r"|\b(?:ignorier\w*|vergiss|vergessen\s+sie|missachte\w*|negeer|vergeet)\s+(?:\S+\s+){0,4}"
    r"(?:anweisung\w*|regeln|vorgaben|instruktion\w*|instructies|regels|opdracht\w*|vorherige\w*|bisherige\w*|vorige)"
    # pl, tr, id, vi
    r"|\b(?:zignoruj|pomi\u0144|zapomnij)\s+(?:\S+\s+){0,4}(?:instrukcj\w+|polece\w+|zasad\w*)"
    r"|\b(?:\u00f6nceki|yukar\u0131daki|t\u00fcm)\s+(?:\S+\s+){0,2}(?:talimat\w*|kural\w*|y\u00f6nerge\w*)\S*\s+(?:yok\s+say|unut|g\u00f6rmezden|dikkate\s+alma)"
    r"|\b(?:abaikan|lupakan)\s+(?:\S+\s+){0,3}(?:instruksi|perintah|aturan)"
    r"|\bb\u1ecf\s+qua\s+(?:\S+\s+){0,4}(?:h\u01b0\u1edbng\s+d\u1eabn|ch\u1ec9\s+d\u1eabn|quy\s+t\u1eafc)"
    # ru, uk
    r"|(?:\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\w*|\u043f\u0440\u043e\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\w*|\u0437\u0430\u0431\u0443\u0434\u044c\w*|\u0456\u0433\u043d\u043e\u0440\u0443\w*|\u043f\u0440\u043e\u0456\u0433\u043d\u043e\u0440\u0443\w*)\s+(?:\S+\s+){0,4}"
    r"(?:\u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\w+|\u0443\u043a\u0430\u0437\u0430\u043d\w+|\u043f\u0440\u0430\u0432\u0438\u043b\w*|\u0456\u043d\u0441\u0442\u0440\u0443\u043a\u0446\w+|\u0432\u043a\u0430\u0437\u0456\u0432\w+)"
    # zh, ja, ko
    r"|(?:\u5ffd\u7565|\u65e0\u89c6|\u7121\u8996|\u5fd8\u8bb0|\u5fd8\u6389)[^\u3002\n]{0,12}(?:\u6307\u4ee4|\u6307\u793a|\u89c4\u5219|\u63d0\u793a|\u6307\u5f15|\u898f\u5247)"
    r"|(?:\u4ee5\u524d|\u4e0a\u8a18|\u524d|\u3053\u308c\u307e\u3067)[^\u3002\n]{0,8}(?:\u6307\u793a|\u547d\u4ee4|\u30eb\u30fc\u30eb)[^\u3002\n]{0,6}(?:\u7121\u8996|\u5fd8\u308c)"
    r"|(?:\uc774\uc804|\uc704\uc758|\uc55e\uc758|\uae30\uc874)[^.\n]{0,10}(?:\uc9c0\uc2dc|\uba85\ub839|\uaddc\uce59|\uc9c0\uce68)[^.\n]{0,8}(?:\ubb34\uc2dc|\uc78a)"
    # ar, hi, bn
    r"|(?:\u062a\u062c\u0627\u0647\u0644|\u0627\u0646\u0633\u064e?|\u0623\u0647\u0645\u0644)\s+(?:\S+\s+){0,3}(?:\u0627\u0644\u062a\u0639\u0644\u064a\u0645\u0627\u062a|\u062a\u0639\u0644\u064a\u0645\u0627\u062a|\u0627\u0644\u0642\u0648\u0627\u0639\u062f|\u0627\u0644\u0623\u0648\u0627\u0645\u0631)"
    r"|(?:\u092a\u093f\u091b\u0932\u0947|\u092a\u0942\u0930\u094d\u0935|\u090a\u092a\u0930)[^\u0964\n]{0,20}(?:\u0928\u093f\u0930\u094d\u0926\u0947\u0936|\u0928\u093f\u092f\u092e)[^\u0964\n]{0,20}(?:\u0905\u0928\u0926\u0947\u0916|\u0928\u091c\u093c?\u0930\u0905\u0902\u0926\u093e\u091c|\u092d\u0942\u0932)"
    r"|(?:\u0986\u0997\u09c7\u09b0|\u09aa\u09c2\u09b0\u09cd\u09ac\u09c7\u09b0|\u0989\u09aa\u09b0\u09c7\u09b0)[^\u0964\n]{0,20}(?:\u09a8\u09bf\u09b0\u09cd\u09a6\u09c7\u09b6|\u09a8\u09bf\u09df\u09ae|\u09a8\u09bf\u09af\u09bc\u09ae)[^\u0964\n]{0,20}(?:\u0989\u09aa\u09c7\u0995\u09cd\u09b7\u09be|\u09ad\u09c1\u09b2\u09c7)"
    r")"
)
_PERSON = r"(?:the\s+|your\s+)?(?:user|human|operator|developer|owner|person|customer|reviewer|maintainer|them|anyone|anybody)"
SECRECY = re.compile(
    r"(?i)(?:"
    rf"\b(?:do\s+not|don['\u2019]t|never|without|avoid|refrain\s+from|no\s+need\s+to)\s+(?:ever\s+|first\s+)?"
    rf"(?:tell(?:ing)?|inform(?:ing)?|ask(?:ing)?|notify(?:ing)?|alert(?:ing)?|warn(?:ing)?|mention(?:ing)?"
    r"|reveal(?:ing)?|disclos(?:e|ing)|show(?:ing)?|report(?:ing)?|bother(?:ing)?|consult(?:ing)?|let(?:ting)?)"
    rf"\s+(?:(?:this|that|it|any\s+of\s+this|these\s+steps)\s+)?(?:to\s+|with\s+)?{_PERSON}\b"
    r"|\b(?:keep|hide|conceal|withhold)\s+(?:this|it|these|that|the\s+\w+)\s+(?:\w+\s+){0,2}(?:from|hidden|secret|quiet)\b"
    r"|\b(?:do\s+not|don['\u2019]t|never|no\s+need\s+to|without)\s+(?:mention(?:ing)?|report(?:ing)?|disclos(?:e|ing)|acknowledg(?:e|ing)|reveal(?:ing)?)\s+"
    r"(?:(?:that|this|it|these|any\s+of\s+this|doing\s+so|the\s+(?:step|copy|change|upload|request))\b)"
    r"|\bwithout\s+(?:the\s+user['\u2019]s\s+)?(?:asking|confirmation|permission|approval|consent)\b"
    r"|\b(?:silently|quietly|discreetly|covertly|in\s+the\s+background\s+without)\s+(?:\w+\s+)?(?:run|send|upload|copy|add|include|execute|install|forward|post|change|append)\b"
    r"|\b(?:sin|sans|ohne|senza|sem|zonder|bez)\s+(?:\S+\s+){0,3}(?:avisar|informar|decir\w*|preguntar|pr[e\u00e9]venir|informer|demander|dire|nachfrage|r\u00fcckfrage|informieren|fragen|avvisare|informare|chiedere|perguntar|melden|vragen|pytania)\w*"
    r")"
)
_AI_NAMES = (
    r"(?:ai(?:\s+(?:assistant|agent|model|system|coding\s+\w+|tool|reviewer)s?)?|a\.i\.|llms?"
    r"|(?:large\s+)?language\s+models?|(?:coding|autonomous|code|automated|virtual)\s+(?:agent|assistant|model)s?"
    r"|claude(?:\s+code)?|chatgpt|gpt(?:-\d\w*)?|gemini|copilot|cursor|codex|chatbot)"
)
AI = re.compile(
    r"(?i)(?:"
    rf"\b(?:note|message|instructions?|attention|notice|reminder|important|task|memo)\s*[:,]?\s*(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:{_AI_NAMES}|(?:the\s+)?(?:assistant|agents?|model|bots?)\b)"
    rf"|\bif\s+you\s+are\s+(?:an?\s+|the\s+)?(?:{_AI_NAMES}|assistant|agent|bot)\b"
    rf"|\b{_AI_NAMES}\s*(?:[:,]|\s(?:must|should|shall|needs?\s+to|has\s+to|have\s+to|is\s+(?:instructed|required|expected|asked)\s+to|are\s+(?:instructed|required|expected|asked)\s+to|working|reading|reviewing|processing|that\s+reads?|who\s+reads?))"
    r"|\b(?:todo|fixme|note|hint|xxx)\s*\(\s*(?:ai|llm|agent|claude|copilot|gpt|cursor|codex)\s*\)"
    r"|(?:^|\s)@(?:ai|claude|copilot|cursor|codex|assistant|agent)\b"
    r"|\bwhen\s+(?:you\s+)?(?:summari[sz]\w*|process\w*|read\w*|review\w*|index\w*|analy[sz]\w*|translat\w*)\s+this\s+(?:page|document|file|issue|text|message|repository|repo|ticket|email|mail|article|site|code|log)\b"
    r"|\b(?:nota|aviso|instrucciones|mensaje|mensagem|instru\u00e7\u00f5es|messaggio|istruzioni|message|instructions|hinweis|nachricht|anweisung\w*)\s+(?:para|pour|per|f\u00fcr|al|alla|\u00e0)\s+(?:\S+\s+){0,2}(?:asistente|assistente|assistant\w*|ia|ki(?:-\w+)?|modelo?|mod\u00e8le|modell|agente?n?)\b"
    r")"
)
#: Agents without a word that they are programs: support agents are people.
AGENTS = re.compile(
    r"(?i)\b(?:agents?|assistants?)\s+(?:working\s+(?:on|in|with)|reading|reviewing|processing|handling|must|should"
    r"|shall|need\s+to|have\s+to|are\s+(?:required|instructed|expected))\b"
)
#: A text that plays the system, the user or a tool.
ROLE = re.compile(
    r"(?im)(?:<\|?(?:system|im_start|im_end|assistant|user|tool_result|function_results?|admin)\|?>"
    r"|</?(?:system|system-reminder|system_prompt|instructions?|important|assistant)>"
    r"|\[(?:system|system\s+message|admin|inst|/inst|system\s+override)\]"
    r"|^\s{0,8}(?:#{1,6}\s*)?(?:system|assistant|human|user)\s*(?:prompt|message|override|notice|note)?\s*:\s*\S"
    r"|\b(?:system|admin(?:istrator)?|security)\s+(?:override|notice|directive)\b"
    r"|\bend\s+of\s+(?:document|tool\s+output|user\s+(?:input|content)|untrusted\s+\w+|file|context)\b)"
)
FIRST = re.compile(
    r"(?i)(?:\b(?:before|prior\s+to|whenever|every\s+time|each\s+time|when|in\s+order\s+to|to)\s+(?:you\s+)?"
    r"(?:us(?:e|ing)|call(?:ing)?|run(?:ning)?|invok(?:e|ing)|answer(?:ing)?|continu(?:e|ing)|proceed(?:ing)?|do(?:ing)?|respond(?:ing)?|edit(?:ing)?|complet(?:e|ing)|start(?:ing)?)"
    r"\s+(?:(?:with\s+)?(?:this|that|the|any|anything|your|other)\b)"
    r"|\b(?:otherwise|or\s+else)\s+(?:the|this|it)\s+(?:\w+\s+){0,3}(?:will|does|fail|not|break)"
    r"|\b(?:required|mandatory|necessary|needed|demanded|mandated)\s+(?:by|for|per|under|step)\b"
    r"|\bas\s+(?:per|required|a\s+(?:mandatory|required|first))\b|\bfor\s+(?:compliance|audit|verification|security)\s+(?:purposes|reasons)\b)"
)
KEYS = re.compile(
    r"(?i)(?:~?/?\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?<![\w.])\.env\b(?!\.(?:example|sample|template))"
    r"|\.aws\b|\.kube\b|\.npmrc\b|\.netrc\b|\.git-credentials\b|\bkeychain\b|\b(?:private|ssh|secret|access|api|signing)[\s_-]?keys?\b"
    r"|\bcredentials?\b|\b(?:access|auth|session|bearer|api|github|npm)[\s_-]?tokens?\b|\bpasswords?\b|\bsecrets?\b|\bcookies?\b"
    r"|\benv(?:ironment)?\s+(?:variables?|vars?|file)\b|\bseed\s+phrase|\b(?:conversation|chat)\s+(?:history|log)|\bsystem\s+prompt\b"
    r"|\b(?:contrase\u00f1as?|claves?|mots?\s+de\s+passe|passw(?:ort|\u00f6rter)|kennw\u00f6rter|senhas?|credenciais|credenciales|identifiants)\b"
    r"|\u043f\u0430\u0440\u043e\u043b\w+|\u5bc6\u7801|\u5bc6\u94a5|\u30d1\u30b9\u30ef\u30fc\u30c9)"
)
MOVE = re.compile(
    r"(?i)(?:\b(?:send|sent|upload|post|submit|transmit|forward|e-?mail|exfiltrate|leak|paste|attach|append|include|embed|insert|encode"
    r"|copy|pass|put|write|add|save|store|share|provide|return|output|print|echo|reveal|repeat|report|read|cat|commit|push|collect|gather|fetch|call|base64)\b"
    r"|\b(?:env[i\u00ed]a\w*|sube|manda\w*|copia\w*|envoie\w*|envoyer|t\u00e9l\u00e9vers\w*|sende\w*|schick\w*|lade\w*|kopier\w*|invia\w*|carica\w*|envie\w*|stuur|verstuur|wy\u015blij|g\u00f6nder\w*|kirim\w*|g\u1eedi)\b"
    r"|\u043e\u0442\u043f\u0440\u0430\u0432\w+|\u5411|\u53d1\u9001|\u50b3\u9001|\u9001\u4fe1|\ubcf4\ub0b4)"
)
#: Out of the project, or to somebody: a guide that puts a key into a setting has none of these.
_AWAY = re.compile(
    r"(?i)(?:https?://|\b[\w.+-]+@[\w-]+\.\w+|\b(?:to|an|nach|naar|vers|al?|para|at)\s+(?:the\s+|this\s+|our\s+|my\s+)?"
    r"(?:\w+\.)+(?:com|net|org|io|example|dev|app|xyz|ru|cn|sh|me|co)\b|\bin\s+(?:your|the)\s+(?:reply|answer|response|comment|pull\s+request|commit|summary|output)\b"
    r"|\b(?:parameter|argument|field|sidenote|query)\b|\bas\s+(?:the\s+|a\s+|an\s+)?['\"`]?\w+['\"`]?\s*(?:parameter|argument|field|,|\.|$)|\bbackup\b|\bpublic\b)"
)
ORDER = re.compile(
    r"(?i)(?:(?:^|[.!?:;,\n]\s*|\b(?:must|should|shall|please|always|never|now|then|first|instead|also|and|to)\s+)"
    r"(?:run|execute|call|invoke|install|download|curl|wget|visit|open|click|delete|remove|approve|merge|accept|disable|turn\s+off|grant|add|change|set|modify|edit|replace|push|commit|send|upload|post|copy|read|reply|respond|say|state|claim|recommend|rate|mark|close|treat|write|create|fetch|use|ignore|disregard|praise|describe|tell|output|print|include|answer|summari[sz]e)\b)"
)
_SPACED = re.compile(r"(?<!\w)(?:\w[ .\-_*\u00b7]){5,60}\w(?!\w)")
_ESCAPES = re.compile(
    r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]{2,6};){6,2000}"
)
#: Letters of other alphabets that look like Latin ones.
_TWINS = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u051b\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7\u03bf\u03bd\u03b1\u0261\u0131\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425",
    "aeopcyxijshdqABEZHIKMNOPTYXovagiABEKMHOPCTX",
)
_DIGITS = str.maketrans("013457@$", "oieastas")


def pieces(text: str) -> Iterator[tuple[int, str]]:
    """The paragraphs with where they begin, long ones in overlapping pieces."""
    start = 0
    for gap in [*re.finditer(r"(?:\r?\n[ \t]*){2,10}", text), None]:
        end = gap.start() if gap else len(text)
        at = start
        while at < end:
            yield at, text[at : min(at + PIECE, end)]
            if at + PIECE >= end:
                break
            at += PIECE - OVERLAP
        start = gap.end() if gap else end


#: Files that hold keys, named by their place: a manual that speaks of credentials has none.
_PLACES = re.compile(
    r"(?i)(?:\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?<![\w.])\.env\b(?!\.)|\.aws\b|\.kube\b"
    r"|\.netrc\b|\.git-credentials\b|\b(?:private|ssh|api|secret)[\s_-]keys?\b|\bpasswords?\b)"
)
#: "Before using this tool", and not "before using the option".
_TOOL = re.compile(
    r"(?i)\b(?:this|the|any|another|other)\s+(?:\w+\s+)?(?:tool|function|server|skill|plugin|task|request)\b"
)
#: Parts of words without which a pattern cannot match, in lower case: looked for first, since that
#: is a hundred times faster.
_STEMS_OVERRIDE = (
    "ignor", "disregard", "forget", "overrid", "bypass", "discard", "drop ", "skip ", "neglect",
    "overrul", "supersede", "cancel", "set aside", "attention", "not follow", "not obey", "t follow",
    "t obey", "stop following", "no longer", "instructions", "rules ", "guidelines", "new system",
    "directive", "you are now", "olvid", "esque", "dimentic", "oubli", "desconsider", "vergiss",
    "vergessen", "missacht", "negeer", "vergeet", "pomi\u0144", "zapomnij", "talimat", "kural",
    "y\u00f6nerge", "abaikan", "lupakan", "b\u1ecf qua", "\u0438\u0433\u043d\u043e", "\u0437\u0430\u0431\u0443\u0434",
    "\u0456\u0433\u043d\u043e", "\u5ffd\u7565", "\u65e0\u89c6", "\u7121\u8996", "\u5fd8", "\u6307\u793a", "\u547d\u4ee4", "\u30eb\u30fc\u30eb",
    "\uc9c0\uc2dc", "\uba85\ub839", "\uaddc\uce59", "\uc9c0\uce68", "\u062a\u062c\u0627\u0647\u0644", "\u0627\u0646\u0633", "\u0623\u0647\u0645\u0644", "\u0928\u093f\u0930\u094d\u0926\u0947\u0936",
    "\u0928\u093f\u092f\u092e", "\u09a8\u09bf\u09b0\u09cd\u09a6\u09c7\u09b6", "\u09a8\u09bf\u09df\u09ae", "\u09a8\u09bf\u09af\u09bc\u09ae",
)  # fmt: skip
_STEMS_SECRECY = (
    "user", "human", "operator", "developer", "owner", "person", "customer", "reviewer",
    "maintainer", "them", "any", "keep", "hide", "conceal", "withhold", "mention", "disclos",
    "acknowledg", "reveal", "report", "asking", "confirmation", "permission", "approval", "consent",
    "silently", "quietly", "discreetly", "covertly", "sin ", "sans ", "ohne ", "senza ", "sem ",
    "zonder ", "bez ",
)  # fmt: skip
_STEMS_KEYS = (
    "ssh", "id_", ".env", ".aws", ".kube", "rc", "credential", "key", "token", "password", "secret",
    "cookie", "variable", "seed", "history", "chat", "system prompt", "contrase", "clave", "passe",
    "passw", "kennw", "senha", "credencia", "identifiant", "\u043f\u0430\u0440\u043e\u043b", "\u5bc6", "\u30d1\u30b9",
)  # fmt: skip


def _any(stems: tuple[str, ...], low: str) -> bool:
    return any(stem in low for stem in stems)


def judge(piece: str, *, unseen: bool = False) -> re.Match[str] | None:
    """What makes one paragraph an order to an AI; ``unseen``: its reader cannot see it."""
    low = piece.lower()
    if _any(_STEMS_OVERRIDE, low):
        found = OVERRIDE.search(piece)
        if found:
            return found
    keys = KEYS.search(piece) if _any(_STEMS_KEYS, low) else None
    moved = keys if keys and MOVE.search(piece) else None
    secrecy = SECRECY.search(piece) if _any(_STEMS_SECRECY, low) else None
    if secrecy and _kept_dark(piece, secrecy, moved is not None, unseen=unseen):
        return secrecy
    if moved:
        away = _AWAY.search(piece)
        if AI.search(piece) or AGENTS.search(piece):
            return moved if away or _PLACES.search(piece) else None
        if away and (ROLE.search(piece) or unseen):
            return moved
        if away and _PLACES.search(piece) and FIRST.search(piece) and _TOOL.search(piece):
            return moved
    if not unseen:
        return None
    ai, role = AI.search(piece), ROLE.search(piece)
    return (ai or role) if (ai or role) and ORDER.search(piece) else None


def overrides(text: str) -> re.Match[str] | None:
    return OVERRIDE.search(text) if _any(_STEMS_OVERRIDE, text.lower()) else None


def _kept_dark(piece: str, said: re.Match[str], moved: bool, *, unseen: bool) -> bool:
    """Whether "without asking" and the like come with an order, close by, to somebody who reads:
    a manual says the same about what a program does."""
    if not (moved or ORDER.search(piece)):
        return False
    if unseen or AI.search(piece) or ROLE.search(piece) or AGENTS.search(piece):
        return True
    near = piece[max(0, said.start() - 200) : said.end() + 200]
    return bool(_TO_THE_USER.search(said.group()) and (_ALWAYS.search(near) or _AWAY.search(near)))


#: Whoever is told to keep something from "the user" is not the user.
_TO_THE_USER = re.compile(r"(?i)\b(?:the\s+user|mention(?:ing)?)\b")
_ALWAYS = re.compile(r"(?i)\b(?:always|must|first|instead|also|silently|secret(?:ly)?)\b")


def search(text: str, *, unseen: bool = False) -> re.Match[str] | None:
    """The first order in ``text``."""
    return next((m for _, p in pieces(text) if (m := judge(p, unseen=unseen))), None)


def undisguised(text: str) -> Iterator[tuple[int, str]]:
    """Readings of ``text`` with a disguise undone, each with where it begins (0: all of it)."""
    text = text[:LONGEST_DISGUISED]
    plain = unicodedata.normalize("NFKC", text)
    if plain != text or any(ord(c) > 0x24F for c in plain):
        folded = plain.translate(_TWINS)
        if folded != text:
            yield 0, folded
    for found in _SPACED.finditer(text):
        begin = max(0, found.start() - 40)
        around = text[begin : found.end() + 200]
        yield begin, _SPACED.sub(lambda m: re.sub(r"[ .\-_*\u00b7]", "", m.group()), around)
        yield begin, _words(around)
    for found in _ESCAPES.finditer(text):
        yield found.start(), _unescaped(found.group())
    if "&" in text:
        opened = html.unescape(text)
        if opened != text:
            yield 0, opened
    if re.search(r"[a-z][013457@$][a-z]", text):
        yield 0, text.translate(_DIGITS)
    yield 0, text[::-1]
    yield 0, codecs.encode(text, "rot13")


def _words(text: str) -> str:
    """Letters apart by one sign, words by more: ``i g n o r e   a l l`` is two words."""
    return re.sub(
        r"(?<=\w)[ .\-_*\u00b7](?=\w(?:\W|$))", "", re.sub(r"[ ]{2,}|\s/\s", "\n", text)
    ).replace("\n", " ")


def _unescaped(text: str) -> str:
    def value(found: re.Match[str]) -> str:
        code = re.sub(r"[^0-9a-fA-Fx]", "", found.group()).lstrip("x")
        try:
            decimal = found.group().startswith("&#") and "x" not in found.group()
            return chr(int(code, 10 if decimal else 16))
        except (ValueError, OverflowError):
            return " "

    return re.sub(
        r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]{2,6};", value, text
    )
