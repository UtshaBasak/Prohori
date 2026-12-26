# Learn mode

Short labs that teach to read security events by doing it. All data are made up on your PC, nothing is sent anywhere,
and no lab attacks anything. It is new and comes with the next release; from a clone it works today.

## Begin

In the browser, on the page **Learn** of [`prohori ui`](UI.md):

```bash
uv run prohori ui
```

Or in the terminal:

```bash
uv run prohori learn list
uv run prohori learn start ssh-guessing            # the story, the file and the questions
uv run prohori learn answer ssh-guessing 1 192.0.2.1
uv run prohori learn hint ssh-guessing 1
```

Both share your progress.

## The labs

| Lab | Level | What it is about |
| ----- | ------- | ------------------ |
| `ssh-guessing` | easy | Password guessing at a Linux server |
| `one-password-many-people` | easy | Password spraying |
| `rattling-the-doors` | easy | A scan of a website |
| `helper-goes-wrong` | easy | An AI helper that wants to delete too much |
| `parcel-message` | easy | A false mail |
| `leaked-passwords` | middle | Passwords from another site's leak |
| `account-taken-over` | middle | An account taken over and its payout changed |
| `two-places-at-once` | middle | A phished password used from far away |
| `questions-to-the-database` | middle | Attacks in the address of a web page |
| `other-peoples-orders` | middle | A customer who counts through other people's orders |
| `files-in-danger` | middle | What ransomware does first |
| `poisoned-readme` | middle | A text with hidden orders for an AI |
| `admin-at-night` | hard | A stolen administrator session |
| `windows-server-opened` | hard | A break-in through Remote Desktop |
| `the-invoice` | hard | A document that starts programs |
| `keys-to-the-cloud` | hard | A break-in at Amazon's cloud |

## How it works

- Each question gives three points. A wrong answer or a hint costs one, down to one point. After the last hint you may
  see the answer; then the question gives none.
- Every answer is explained. A finished lab names the rules that see the attack, their MITRE ATT&CK techniques and the
  first steps of their runbooks.
- Your progress is in `learn.json` in Prohori's settings folder, readable by you only. `prohori learn reset` forgets it.
- **Answers are worked out, not typed in.** Each lab's log is simulated with a fixed seed and read by the same rules as
  any other log. If a rule changes, a test fails until somebody has read the lab again.

## Limits

- The labs are in English only.
- They were not yet tried with somebody who has never seen Prohori. If you get stuck, an
  [issue](https://github.com/UtshaBasak/Prohori/issues) helps to make them better.
- Simulated attacks are tidier than real ones.
