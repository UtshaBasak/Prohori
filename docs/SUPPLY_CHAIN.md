# Packages, lockfiles and model files

`prohori pkg` looks at package names and lockfiles **before** you install anything, and
[`prohori model scan`](#check-a-model-file) at AI model files before you load them. AI coding
assistants make package names up, and attackers register such names and names one letter away from
popular ones. Nothing is installed or run, and nothing leaves your PC unless you add `--online`.

## Check a name

```bash
prohori pkg check requests requets           # Python (PyPI)
prohori pkg check -e npm 1odash              # JavaScript (npm)
prohori pkg check -e crates tokoi            # Rust (crates.io)
prohori pkg check -e go github.com/boltdb-go/bolt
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
| `invalid-name` | high | Not a name the registry accepts |
| `look-alike` | medium | A typing slip away from a popular name; two slips for names of 12 letters or more |
| `internal-name` | high | Starts like your private packages (`--internal`), so it must come from your own registry |
| `not-found` | high | Online: the registry has no such package. The name may be made up, and anyone could register it |
| `new-package` | medium | Online: first published less than 30 days ago |
| `registry-warning` | high or medium | Online: PyPI has quarantined it (high), or it is deprecated or archived |
| `by-hand` | medium | Online: the newest version was put up by hand less than 30 days ago, while the three before were built in public from the project's source. So it looked when well-known npm packages were taken over with a stolen account |
| `new-publisher` | medium | Online (npm, crates.io): the newest version, less than 30 days old, was published by somebody who never published the package before |
| `new-owner` | medium | Online (PyPI): somebody may publish it now who could not when you last asked. PyPI does not say who published a version |
| `new-release` | info | Online: the newest version is less than 3 days old |
| `runs-code` | info | Online: installing it runs its own code (npm install scripts, PyPI packages without a wheel, Rust crates with a `build.rs`) |

**A look-alike is a reason to look, not proof.** Among the 5,000 most downloaded PyPI packages that
are not on Prohori's own list, 0.3 % are flagged, all honest as far as is known; among npm's ranks
5,001 to 9,000 it is 2.6 % (measured on 2026-12-23), and among crates.io's ranks 4,001 to 8,000 it is
0.6 % (2026-12-25). A name that is not flagged is not thereby safe. **Who published it** speaks seldom: of
the 400 most used npm packages 124 had a version of the last 30 days, and one was told.

**Go modules** are named by a path. The owner in it counts (`github.com/spf13`): a slip in the owner is told,
and so is a popular project under an owner whose name only builds on the real one (`boltdb-go/bolt`). An
ordinary fork is not told. The times Go gives are those of the source, which its author can set.

With `--online`, the name goes to `pypi.org`, `registry.npmjs.org`, `crates.io` or `proxy.golang.org`, and
nothing else. A Go module that is not found may also be a private one.

### The list of known malicious packages

```bash
prohori pkg update            # all four: a download of about 290 MB, of which some 12 MB are kept
prohori pkg update -e pypi    # PyPI only (39 MB)
```

This gets the public list of malicious packages (OpenSSF, through [OSV](https://osv.dev/)): about 12,000
reports for PyPI and 226,000 for npm on 2026-12-23, and some thirty each for crates.io and Go. From then on `pkg check`, `pkg lock` and the
AI-agent guard look names up on your PC; no name is sent anywhere.

- `malicious` (high): the package, or exactly the version you name, is on the list.
- `was-malicious` (medium): some versions were, and you did not name one. For popular packages this is not
  mentioned: a bad release of `chalk` or `debug` after a stolen account is taken down within hours, and the
  current version is fine.

New packages are reported every day, so renew the list now and then; it is mentioned once it is more than
7 days old. A failed download keeps the earlier list.

The [AI-agent guard](ENDPOINT.md#packages-an-agent-installs) makes the same offline check of every
install an agent proposes.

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
- names that look like popular ones, and packages on the [list of malicious ones](#the-list-of-known-malicious-packages), as above;
- packages fetched from a **git repository** (info);
- packages that **run code when they are installed** (info). `npm config set ignore-scripts true` and
  `pip install --only-binary :all:` keep them from it.

Read are `uv.lock`, `package-lock.json` and `npm-shrinkwrap.json` (npm 7 or later), `requirements*.txt`,
`Cargo.lock` and `go.sum`.
Poetry, Yarn and pnpm lockfiles are not read.

Exit codes: `0` nothing serious, `3` something needs a closer look, `2` not a file it can read.

## Check a model file

```bash
prohori model scan model.pt weights.safetensors
prohori model scan model.pkl --sha256 HASH       # is it the file its publisher describes?
prohori model scan downloads/*.bin --quarantine  # rename unsafe files to NAME.unsafe
```

Many model files are not only numbers. A pickle, the format behind `.pkl`, `.joblib` and most `.pt`
and `.bin` files, is a small program that runs when the file is loaded. The scan reads its
instructions one by one **without loading the file** and lists what it would call.

| Kind | What is checked |
| ---- | --------------- |
| pickle, joblib (also compressed), object arrays in `.npy` and `.npz` | Every function it names, also names put together from pieces. joblib's array data is skipped by its stated size |
| PyTorch archive | The pickles in it; TorchScript code is reported |
| safetensors | That the header describes the whole file: no gaps, overlaps or extra bytes |
| skops | The types it asks for |
| Keras (`.keras`) | `Lambda` layers, which hold Python code |
| HDF5 (`.h5`), GGUF, anything else | Not read, and it says so |

| Finding | Level | Meaning |
| ------- | ----- | ------- |
| `runs-code` | high | Loading it calls something that can run programs, load code, reach the network or change files |
| `hidden-name` | high | It names a function in a way that hides which one |
| `broken` | high | The archive or header does not add up |
| `wrong-hash` | high | Not the file whose hash you gave |
| `unknown-code` | medium | It uses code that is not on the list of harmless ones: often the author's own model class. Look at that code before you load it |
| `partly-read`, `not-checked` | medium | Prohori could not read all of it |

**"ok" means that nothing was found, not that a file is safe.** A list of harmless functions can be
wrong, and a library can have a flaw in how it reads a file. Prefer safetensors, and load pickles only
from people you trust. Prohori's own models are read with a
[stricter list](MODEL_CARD.md) by `prohori score`.

Exit codes: `0` nothing serious, `3` something needs a closer look, `2` a file it cannot open.

## Where the popular names come from

npm: the 5,000 most downloaded names of `npm-high-impact` (MIT). PyPI: about 650 names chosen for
Prohori, crates.io about 550, Go about 300. See [LICENSES.md](LICENSES.md#popular-package-names).
