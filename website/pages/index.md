---
title: Prohori, a guard for your PC that explains itself
hide: [navigation, toc]
---

<!-- markdownlint-disable MD025 MD033 -->

# Is somebody attacking you? Prohori tells you, in everyday words

Prohori (প্রহরী, "guard") reads what your computer and your programs write down, finds signs of an attack, and says
what happened, how sure it is, and what to do now. It works on your own PC, without the internet.

[See the demo](demo/index.md){ .md-button .md-button--primary }
[Read the guide](guide/index.md){ .md-button }

![A list of incidents, each with a word for how serious it is, a title, and when it happened](reference/images/ui-overview.png)

## Who it is for

- **You have a PC and want it watched.** Prohori tells you about harmful programs, strange sign-ins and changes nobody
  asked for, and stops what you let it stop. It adds to Microsoft Defender and does not replace it.
- **You have a small shop, a website or an app.** Drop its log file on Prohori and read whether somebody broke in.
- **You let an AI write code for you.** Prohori watches what the AI does on your PC, and asks before it deletes much or
  reads your keys.

## Three ways to get it

<div class="ways" markdown>
<div markdown>

### The app

A window. No terminal, no Python. It comes with version 2.0.0.

[How to install the app](guide/install.md#the-app){ .md-button }

</div>
<div markdown>

### The command line

For people who like a terminal. Works today.

[How to install the command](guide/install.md#the-command-line){ .md-button }

</div>
<div markdown>

### Docker

Nothing is installed on the PC itself. For logs only.

[How to use the image](guide/install.md#docker){ .md-button }

</div>
</div>

## What it does not do

- It finds signs of attacks, not every attack. "Nothing found" is no proof that nothing happened.
- An honest program can look like an attack. Prohori says how sure it is, and what it did can be taken back.
- It sends nothing anywhere, unless you switch that on for a purpose.
