# Packages and lockfiles

`prohori pkg` looks at package names and lockfiles **before** you install anything. AI coding
assistants make package names up, and attackers register such names and names one letter away from
popular ones. Nothing is installed or run, and nothing leaves your PC unless you add `--online`.

## Check a name

```bash
prohori pkg check requests requets           # Python (PyPI)
prohori pkg check -e npm 1odash              # JavaScript (npm)
prohori pkg check --online some-new-tool     # also ask the public registry
prohori pkg check --internal acme- acme-auth # names of your own private packages
```

```text
requests (PyPI)
  ok      nothing odd found
requets (PyPI)
  medium  the name is a typing slip away from requests, a popular package
```

| Finding | Level | Meaning |
| ------- | ----- | ------- |
| `confusable` | high | Looks the same as a popular name: `0` for `o`, `1` for `l`, `rn` for `m`, or letters of another script. Medium when only the separators or the npm scope differ (`babel-core`) |
| `look-alike` | medium | A typing slip away from a popular name; two slips for names of 12 letters or more |
| `internal-name` | high | Starts like your private packages (`--internal`), so it must come from your own registry |
| `not-found` | high | Online: the registry has no such package. The name may be made up, and anyone could register it |
| `new-package` | medium | Online: first published less than 30 days ago |
| `registry-warning` | high or medium | Online: PyPI has quarantined it (high), or it is deprecated or archived |
| `new-release` | info | Online: the newest version is less than 3 days old |
| `runs-code` | info | Online: installing it runs its own code (npm install scripts, PyPI packages without a wheel) |

**A look-alike is a reason to look, not proof.** Among the 5,000 most downloaded PyPI packages that
are not on Prohori's own list, 0.3 % are flagged, all honest as far as is known; among npm's ranks
5,001 to 9,000 it is 2.6 % (measured on 2026-12-23). A name that is not flagged is not thereby safe.

With `--online`, one request per name goes to `pypi.org` or `registry.npmjs.org`, holding only the
name.

## Check a lockfile

```bash
prohori pkg lock uv.lock
prohori pkg lock package-lock.json requirements.txt -f json
```

A lockfile makes sure that the same files are installed again, if every package has a hash. Found:

- packages **without a hash** (high): a changed file would be installed without notice;
- files fetched over **plain http** (high) or from a host that is **not the public registry** (medium);
- `--extra-index-url` in requirements files (medium): pip takes the highest version from any index,
  so a stranger's package can replace yours (dependency confusion);
- names that look like popular ones, as above;
- packages that **run code when they are installed** (info). `npm config set ignore-scripts true` and
  `pip install --only-binary :all:` keep them from it.

Read are `uv.lock`, `package-lock.json` and `npm-shrinkwrap.json` (npm 7 or later) and `requirements*.txt`.
Poetry, Yarn and pnpm lockfiles are not read.

Exit codes: `0` nothing serious, `3` something needs a closer look, `2` not a file it can read.

## Where the popular names come from

npm: the 5,000 most downloaded names of `npm-high-impact` (MIT). PyPI: about 650 names chosen for
Prohori. See [LICENSES.md](LICENSES.md#popular-package-names).
