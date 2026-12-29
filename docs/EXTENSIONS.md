# Prohori in your browser and your editor

Prohori can sit where you read already: in the browser, and in VS Code. Both extensions come with
each release since 2.0.0; [a workflow](../.github/workflows/extensions.yml) builds and tries them.

## Browsers

Mark an address or a link on any page, click it with the right mouse button, choose **Check with Prohori**, and read
whether it is dangerous and what to do.

### Chrome, Edge and Brave

1. On the [releases page](https://github.com/UtshaBasak/Prohori/releases) click `prohori-chrome.zip` and unpack it: in the
   Explorer, click it with the right mouse button, **Extract All**. Keep that folder; the browser reads it at every start.
2. Type `chrome://extensions` into the address bar (`edge://extensions` in Edge) and press Enter.
3. Switch on **Developer mode**.
4. Click **Load unpacked** and choose the unpacked folder.
5. Prohori's first page opens. It leads you through the connection.

The browser reminds you now and then that developer mode is on. That is so for every extension that does not come from
its shop.

### Firefox

Firefox takes only extensions that Mozilla has signed. If the [release](https://github.com/UtshaBasak/Prohori/releases) has a
file `prohori-firefox.xpi`, it is the signed one: open it with Firefox and click **Add**. A file `prohori-firefox.zip` is not
signed yet, and Firefox will not install it.

### Connect it

1. Open the [Prohori app](APP.md), or run `prohori ui` in a terminal.
2. The extension's first page notices it. Click **Open that page** there, or open **Connect** in Prohori.
3. Click **Show a code** and type the six digits into the extension.

That is needed once. To end it, click **End the connection** on the same page while Prohori runs, or run `prohori ui --forget-browsers`, which ends the connection of every browser.

### What it may do

| Permission | What for |
| ---------- | -------- |
| The page you are on, when you click (`activeTab`) | To read what you marked, and nothing else |
| An entry in the right-click menu (`contextMenus`) | **Check with Prohori** |
| Keeping something (`storage`) | The proof that this browser is connected |
| Talking to `127.0.0.1` | Your own computer, where Prohori runs. No other address is ever asked |

It does not see your pages, your history or your passwords. A link is not opened to check it.

## VS Code

### Install it

1. On the [releases page](https://github.com/UtshaBasak/Prohori/releases) click `prohori-vscode.vsix` to download it.
2. Open VS Code. On the left, click the four squares (**Extensions**).
3. At the top of that list click the three dots, then **Install from VSIX...**, and choose the downloaded file.
4. A page with three small steps opens. Follow it. If it does not, press `F1`, type `Prohori: Get started` and press
   Enter.

### Get Prohori

The extension asks the program Prohori on your PC. If it is not there, the first step has a button for it: you see the
command, and it runs after your yes. Without a tool for that, install [the app](APP.md); on Windows and a Mac the extension finds it by itself. For the AppImage on Linux, write its place into the setting `prohori.program`.

At the bottom right you always see how it stands: **Prohori: ready**, **Prohori: online** or **Prohori: not installed**.

### Use it

- **Check a log:** open it and click the shield at the top right. Or right-click in the text, **Check this log**.
- **Read what was found:** entries that look like an attack have a wavy line. The shield on the left lists them, the
  most serious first. A click goes to the entry; the question mark beside it explains the sign and says what to do.
- **Ask about an address:** rest the mouse on it in a log, or press `F1` and type `Prohori: Check an address`.
- **Keep a report:** the button above the list writes one that opens in your browser.

Everything works with the keyboard: `F1`, then type `Prohori`.

### Which files work

Logs of web servers (Apache, nginx), sign-ins on Linux (`auth.log`), Windows events as XML or JSON, AWS, Azure, Google
Cloud, Entra ID, Suricata, Zeek, and apps that write one JSON entry on each line. The [log formats](PARSERS.md) have
the details. If Prohori cannot read a file, it says so and changes nothing.

### What it sends

Nothing. The extension makes no network calls, and Prohori runs offline. If you switch on **Prohori: Online** in the
settings, Prohori asks the services you have set up about public addresses you point at. Addresses of your own network
are never sent.

### Limits

- Logs above 50 MB: VS Code hands them to no extension. Use the app or the command line.
- In a log that is one single document, such as some exports of AWS CloudTrail, the findings are listed, but no line
  is marked.
- "Nothing suspicious" is no proof that nothing happened.
- In English only for now.
- The browser extension asks at the usual port 8737. If another program has it, the extension does not find Prohori.
