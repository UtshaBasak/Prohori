# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Linux' and macOS' ways to switch a protection off or start something by itself (step 89c). The
commands are only read, never run."""

import pytest

from prohori.endpoint.guard import Environment, Shell, Verdict, check_command
from prohori.endpoint.guard.model import Check

HOME = Environment(cwd="/home/me/proj", home="/home/me", windows=False)
OFF, LOG, START = Check.PROTECTION_OFF, Check.LOG_TAMPERING, Check.PERSISTENCE
DENY, ASK = Verdict.DENY, Verdict.ASK


def found(text: str) -> set[tuple[Check, Verdict]]:
    decision = check_command(text, Shell.BASH, HOME)
    return {(f.check, f.verdict) for f in decision.findings if f.check in {OFF, LOG, START}}


@pytest.mark.parametrize(
    ("text", "check", "verdict"),
    [
        # services
        ("systemctl stop ufw", OFF, DENY),
        ("systemctl disable --now auditd.service", OFF, DENY),
        ("sudo systemctl mask apparmor", OFF, DENY),
        ("systemctl -H host stop nginx fail2ban", OFF, DENY),
        ("systemctl kill -s KILL systemd-journald", OFF, DENY),
        ("systemctl enable --now backdoor", START, ASK),
        ("systemctl --user enable thing.timer", START, ASK),
        ("service ufw stop", OFF, DENY),
        ("/etc/init.d/fail2ban stop", OFF, DENY),
        ("rc-service auditd stop", OFF, DENY),
        ("rc-update del nftables", OFF, DENY),
        ("rc-update add thing default", START, ASK),
        ("chkconfig iptables off", OFF, DENY),
        ("update-rc.d thing defaults", START, ASK),
        ("pkill -9 auditd", OFF, DENY),
        ("killall clamd", OFF, DENY),
        ("apt-get purge -y ufw", OFF, DENY),
        ("dnf remove audit", OFF, DENY),
        ("pacman -Rns apparmor", OFF, DENY),
        ("dpkg --purge fail2ban", OFF, DENY),
        # firewalls
        ("ufw disable", OFF, DENY),
        ("ufw --force reset", OFF, DENY),
        ("ufw default allow incoming", OFF, DENY),
        ("ufw allow 4444", OFF, ASK),
        ("iptables -F", OFF, DENY),
        ("iptables -P INPUT ACCEPT", OFF, DENY),
        ("ip6tables -t nat -A PREROUTING -j DNAT", OFF, ASK),
        ("iptables-restore rules.v4", OFF, ASK),
        ("nft flush ruleset", OFF, DENY),
        ("nft 'delete table inet filter'", OFF, DENY),
        ("nft add rule inet filter input accept", OFF, ASK),
        ("firewall-cmd --set-default-zone=trusted", OFF, DENY),
        ("firewall-cmd --permanent --add-port=4444/tcp", OFF, ASK),
        # what the kernel enforces
        ("setenforce 0", OFF, DENY),
        ("setenforce Permissive", OFF, DENY),
        ("semanage permissive -a httpd_t", OFF, ASK),
        ("aa-teardown", OFF, DENY),
        ("aa-complain /usr/bin/man", OFF, DENY),
        ("apparmor_parser -R /etc/apparmor.d/x", OFF, DENY),
        ("sysctl -w kernel.randomize_va_space=0", OFF, DENY),
        ("sysctl -w net/ipv4/conf/all/rp_filter = 0", OFF, DENY),
        ("auditctl -e 0", LOG, DENY),
        ("auditctl -D", LOG, DENY),
        ("journalctl --vacuum-time=1s", LOG, ASK),
        # starting by itself
        ("crontab jobs.txt", START, ASK),
        ("echo '* * * * * x' | crontab -", START, ASK),
        ("crontab -r", START, ASK),
        ("echo x | at now + 1 hour", START, ASK),
        ("systemd-run --on-calendar=daily ./x", START, ASK),
        ("systemd-run --user -u thing ufw disable", OFF, DENY),
        ("loginctl enable-linger me", START, ASK),
        ("echo 'x' >> ~/.bashrc", START, ASK),
        ("cp thing.desktop ~/.config/autostart/", START, ASK),
        ("tee ~/.config/systemd/user/x.service", START, ASK),
        # macOS
        ("spctl --master-disable", OFF, DENY),
        ("csrutil disable", OFF, DENY),
        ("tmutil disable", OFF, DENY),
        ("/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off", OFF, DENY),
        ("launchctl load -w ~/Library/LaunchAgents/x.plist", START, ASK),
    ],
)
def test_a_protection_or_a_start_by_itself(text: str, check: Check, verdict: Verdict) -> None:
    assert (check, verdict) in found(text), found(text)


@pytest.mark.parametrize(
    "text",
    [
        "systemctl status ufw",
        "systemctl stop nginx postgresql",
        "systemctl restart docker",
        "systemctl --user start app",
        "systemctl",
        "service postgresql stop",
        "service --status-all",
        "rc-update",
        "apt-get install -y ufw",
        "apt remove vim",
        "apt autoremove",
        "pacman -Syu",
        "ufw status verbose",
        "iptables -L -n",
        "iptables-save",
        "nft list ruleset",
        "firewall-cmd --list-all",
        "setenforce 1",
        "getenforce",
        "apparmor_parser --version",
        "auditctl -l",
        "sysctl -w vm.max_map_count=262144",
        "sysctl kernel.randomize_va_space",
        "sysctl -w kernel.randomize_va_space=2",
        "journalctl -u app -f",
        "crontab -l",
        "crontab -u me -l",
        "atq",
        "at -l",
        "systemd-run --scope make test",
        "loginctl list-sessions",
        "cat ~/.bashrc",
        "pkill node",
        "killall python",
        "spctl --status",
        "tmutil listbackups",
        "launchctl list",
        "csrutil status",
        "semanage port -l",
    ],
)
def test_ordinary_work_is_nothing(text: str) -> None:
    assert found(text) == set()


def test_on_windows_the_same_files_count() -> None:
    windows = Environment(
        cwd="C:\\Users\\me\\proj", home="C:\\Users\\me", variables={"APPDATA": "C:\\Users\\me\\A"}
    )
    for text in (
        "Set-Content '~/Documents/PowerShell/Microsoft.PowerShell_profile.ps1' x",
        'Copy-Item a.exe "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.exe"',
        "Add-Content ~/.bashrc x",
    ):
        checks = {f.check for f in check_command(text, Shell.POWERSHELL, windows).findings}
        assert START in checks, text
