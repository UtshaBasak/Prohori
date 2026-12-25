# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs of their own that show keys, send files or throw data away (step 90b).

Databases, containers, clouds and password managers each have a command for it. All of these are only
asked about, never refused: every one of them is ordinary work at the right moment.
"""

import re
from collections.abc import Sequence

from prohori.endpoint.guard.model import Check, Verdict
from prohori.endpoint.guard.unixways import Way

#: The command line, in lower case with single spaces, and what it does.
_SHOWS_KEYS = (
    (r"gh auth token|gh auth status .*(?:-t\b|--show-token)", "prints your GitHub sign-in"),
    (r"glab (?:auth status .*-t|config get token)", "prints your GitLab sign-in"),
    (r"gcloud auth (?:application-default )?print-\S*token", "prints your Google Cloud sign-in"),
    (r"aws (?:configure (?:get|export-credentials)|sts get-session-token)", "prints AWS keys"),
    (r"aws (?:secretsmanager get-secret-value|ssm get-parameters?\b.*--with-decryption)",
     "prints a secret kept at AWS"),
    (r"az account get-access-token|az keyvault secret show", "prints a sign-in or secret of Azure"),
    (r"kubectl config view .*--raw|kubectl get secrets?\b.*(?:-o|--output)", "prints Kubernetes keys"),
    (r"(?:heroku auth:token|firebase login:ci|flyctl auth token|fly auth token|vercel env pull"
     r"|netlify env:list|railway variables|npm token (?:create|list)|doppler secrets)",
     "shows keys of a service"),
    (r"vault (?:kv get|read|token)\b|op (?:read|item get)\b|bw (?:get|list|export)\b"
     r"|pass (?:show )?\S+/|lpass show\b|gopass show\b|keepassxc-cli (?:show|export)",
     "reads from a password manager"),
    (r"security (?:find-(?:generic|internet)-password|dump-keychain|export)", "reads the Mac's keychain"),
    (r"secret-tool (?:lookup|search)|kwallet-query", "reads the desktop's saved passwords"),
    (r"cmdkey /list|vaultcmd\b", "lists the passwords Windows keeps"),
    (r"netsh wlan show profiles? .*key=clear", "prints a Wi-Fi password"),
    (r"git credential(?:-\S+)? (?:fill|get)", "prints a saved git password"),
    (r"gpg2? .*--export-secret", "writes out a private key"),
    (r"terraform (?:output .*-(?:raw|json)|show|state pull)", "can print secrets of the infrastructure"),
    (r"docker (?:inspect|exec \S+ (?:env|printenv))\b", "can show the secrets a container was given"),
    (r"(?:pg_dumpall|mysqldump .*--all-databases)", "copies every database, passwords included"),
)  # fmt: skip
_SENDS = (
    (r"rclone (?:copy|copyto|sync|move|moveto|bisync)", "copies files to another place"),
    (r"aws s3(?:api)? (?:cp|sync|mv|put-object|presign)", "copies files to or from Amazon S3"),
    (r"(?:gsutil(?: -m)?|gcloud storage) (?:cp|rsync|mv)", "copies files to or from Google Cloud"),
    (r"az storage \S+ (?:upload|copy|sync)|azcopy (?:copy|sync)", "copies files to Azure"),
    (r"gh (?:gist create|release upload)|glab snippet create", "puts files on the internet"),
    (r"(?:croc|wormhole) send|ffsend upload|transfer\b", "sends files to somebody"),
    (r"(?:ngrok|cloudflared tunnel|localtunnel|lt --port|bore local|tailscale (?:funnel|serve))",
     "opens this PC to the internet"),
    (r"(?:python3?|py) -m http\.server|npx (?:-y )?(?:serve|http-server)\b.*(?:0\.0\.0\.0|--host)"
     r"|php -s 0\.0\.0\.0", "shows a folder to the network"),
    (r"restic .*backup|borg create|duplicity\b", "copies files to a backup elsewhere"),
    (r"(?:mail|mailx|mutt|msmtp|swaks)\b.*@", "sends an e-mail"),
)  # fmt: skip
_THROWS_AWAY = (
    (r"\b(?:drop (?:database|schema|table|user|role)|truncate (?:table )?\w)", "deletes tables or a database"),
    (r"\bdelete from [\w.\"`\[\]]+ *(?:;|['\"]|$)", "deletes every row of a table"),
    (r"\b(?:flushall|flushdb)\b", "empties a Redis database"),
    (r"dropdatabase\(|\.drop\(\)|deletemany\(\{\}\)", "deletes a MongoDB database"),
    (r"^(?:dropdb|mysqladmin .*\bdrop)\b", "deletes a database"),
    (r"prisma (?:migrate reset|db push .*--force-reset)|(?:rails|rake) db:(?:drop|reset)"
     r"|artisan (?:migrate:(?:fresh|reset)|db:wipe)|manage\.py (?:flush|reset_db)"
     r"|sequelize(?:-cli)? db:drop|alembic downgrade base|supabase db reset", "empties a database"),
    (r"docker (?:system prune .*--volumes|volume (?:rm|prune)|compose down .*(?:-v\b|--volumes))"
     r"|docker-compose down .*(?:-v\b|--volumes)|podman (?:volume (?:rm|prune)|system reset)",
     "deletes the data of containers"),
    (r"kubectl delete\b|helm (?:uninstall|delete)\b|oc delete\b", "deletes from a cluster"),
    (r"(?:terraform|tofu|terragrunt) (?:destroy|apply .*-destroy)|pulumi destroy|cdk destroy"
     r"|serverless remove|sls remove", "tears infrastructure down"),
    (r"aws s3 (?:rb|rm .*--recursive)|gsutil (?:-m )?rm -r|gcloud \S+ \S* ?delete"
     r"|aws \S+ (?:delete|terminate)-\S+|az \S+(?: \S+)? delete", "deletes at a cloud provider"),
)  # fmt: skip
#: These read SQL or commands from their arguments.
_DATABASES = frozenset(
    ["psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "redis-cli", "mongosh", "mongo", "duckdb",
     "cqlsh", "clickhouse-client", "usql", "pgcli", "mycli", "dropdb", "mysqladmin"]
)  # fmt: skip
_GIT_RUNS = re.compile(
    r"^(?:core\.(?:fsmonitor|sshcommand|pager|editor|gitproxy|askpass)|sequence\.editor"
    r"|diff\.external|(?:diff|merge)\.[^.]+\.(?:command|driver|textconv)|gpg\.(?:\S+\.)?program"
    r"|credential\.(?:\S+\.)?helper|filter\.[^.]+\.(?:clean|smudge|process)|pager\.\w+"
    r"|browser\.[^.]+\.cmd|(?:difftool|mergetool)\.[^.]+\.cmd|uploadpack\.\S+)$"
)
_GIT_LEADS = re.compile(r"^(?:include(?:if\..*)?\.path|url\..*\.(?:push)?insteadof|http\.proxy)$")
#: What stands before a tool that belongs to the project.
_RUNNERS = re.compile(
    r"^(?:(?:npx|bunx|pnpx|uvx)(?: -y| --yes)? |(?:pnpm|yarn|npm|bun)(?: exec| dlx| run)? (?:-- )?"
    r"|(?:uv|poetry|pdm|pipenv) run |bundle exec |python3? (?:-m )?|php )(?=[\w./-]+ )"
)
_HARMLESS_PAGERS = frozenset({"", "cat", "less", "more", "delta", "true", "false", "vim", "nano"})


def _ask(check: Check, name: str, what: str) -> Way:
    return Way(check, Verdict.ASK, f"{name} {what}")


def judge(name: str, args: Sequence[str]) -> list[Way]:
    given = re.sub(r"\s+", " ", " ".join([name, *args])).lower()
    line = _RUNNERS.sub("", given)
    found = [
        _ask(check, name, what)
        for check, table in ((Check.READ_KEYS, _SHOWS_KEYS), (Check.OUTBOUND, _SENDS))
        for pattern, what in table
        if re.match(pattern, line)
    ]
    for pattern, what in _THROWS_AWAY:
        # SQL counts only in a database's own program: elsewhere it is a text about it.
        if re.search(pattern, line) if name in _DATABASES else re.match(pattern, line):
            found.append(_ask(Check.DELETE_WIDE, name, what))
    if name in ("npx", "pnpx", "bunx", "uvx", "npm", "pnpm", "yarn", "pipx") and _a_repository(
        given
    ):
        found.append(_ask(Check.HIDDEN, name, "runs code straight from a repository or an address"))
    return found[:3]


def _a_repository(line: str) -> bool:
    runs = r"^(?:npx|pnpx|bunx|uvx|(?:npm|pnpm|yarn|pipx) (?:exec|dlx|x|run))\b.*?"
    return re.search(runs + r"(?: |=)(?:github:|gitlab:|git\+|https?://\S+)", line) is not None


def shows_environment(name: str, args: Sequence[str], piped_to: str = "") -> Way | None:
    """Printing every variable: an agent's environment holds keys, and it all reaches the model."""
    words = [a.lower() for a in args]
    whole = (
        (name in ("env", "printenv") and not [w for w in words if w not in ("-0", "--null")])
        or (name == "set" and not words)
        or (name in ("export", "declare") and words in (["-p"], ["-x"]))
        or (name in ("get-childitem", "get-item") and re.match(r"env:(?:[\\/]?\*?)$", _last(words)))
    )
    if not whole or piped_to in ("grep", "rg", "findstr", "select-string", "wc", "where-object"):
        return None
    return _ask(Check.READ_KEYS, name, "shows every variable, keys included")


def _last(words: list[str]) -> str:
    return next((w for w in reversed(words) if not w.startswith("-")), "")


def git_setting(setting: str, value: str) -> Way | None:
    """A setting that has git run a program, or go elsewhere."""
    key = setting.lower()
    if key.startswith("alias.") and value.lstrip().startswith("!"):
        return _ask(Check.PERSISTENCE, "git config", f"{key} runs a program under a new name")
    first = value.strip().split(" ")[0].lower()
    if _GIT_RUNS.match(key) and first not in _HARMLESS_PAGERS | {"code"}:
        known = key.startswith("credential.") and re.fullmatch(r"[\w-]+", first)
        if not known:
            return _ask(Check.PERSISTENCE, "git config", f"{key} has git start a program by itself")
    if _GIT_LEADS.match(key):
        return _ask(Check.SHORTCUT, "git config", f"{key} leads git to another place")
    return None
