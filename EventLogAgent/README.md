# IT-BB Agent - Multi-Platform Event Log Collection Agent

Part of **IT-BB (IT BlackBox)**, the Multi-Platform Event Log Collection System.

A desktop agent for **Windows and Linux** that reads the operating system's
event logs and shows them in its own GUI. Critical, Error and Warning events are
always shown at the top of the list.

## Features

| Requirement | How the agent does it |
|---|---|
| Extract logs from the OS | Windows: Windows Event Log through the built-in `wevtutil` tool. Linux: systemd journal (`journalctl`), with `/var/log/*` text files as a fallback |
| Own GUI | Tkinter window, the same on both operating systems |
| Log types | **Application, System, Security, Network** (tick boxes) |
| Priorities | **Critical, Error, Warning** are on by default. Information is optional |
| Priority on top | Sorted Critical, then Error, then Warning, then Information. Newest first inside each group |
| Log details | Priority, **Timestamp**, Category, Source, **Event ID / Code**, **Description**, plus a details pane (host, record ID, PID, user, raw event data) |
| Runs in the background | Closing the window hides it to the **system tray**. The agent keeps collecting and pops up alerts for new Critical/Error events |
| Tray icon | Colour shows the current state (green OK, amber warnings, red errors, dark red critical, grey paused). Right-click menu: Open, Collect now, Device information, Pause monitoring, Pop-up alerts, Start at login, Exit |
| Administrator by default | On start-up the agent asks for Administrator (Windows UAC) or root (Linux pkexec/sudo) rights by itself |
| Device information | Separate tab with hostname, OS, manufacturer/model/serial, CPU, RAM, uptime, disks, and every network adapter's **MAC address**, **IPv4/IPv6 address**, subnet, gateway, DNS and DHCP. The primary IP and MAC are also shown in the header |
| Extras | Auto-refresh, search box, time range, CSV/JSON export of logs and device info, start at login, single instance, command-line mode |

## Requirements

* Python 3.8 or newer.
* Tray icon packages: `pip install -r requirements.txt` (pystray and Pillow).
  Without them the agent still works, just without a tray icon.
* Windows 10/11 or Windows Server 2016+.
* Linux with systemd (Ubuntu, Debian, Fedora, RHEL, Kali, Arch...), or any distro with `/var/log/syslog` or `/var/log/messages`.
  On Debian/Ubuntu install Tkinter and the tray support:
  `sudo apt install python3-tk python3-gi gir1.2-ayatanaappindicator3-0.1`.
  On GNOME the tray needs the "AppIndicator and KStatusNotifierItem Support" extension (Ubuntu has it already).

## Running

### Windows
```powershell
pip install -r requirements.txt
python main.py
```
Windows shows a UAC prompt, and the agent then runs as Administrator, so the **Security** log can be read.
If you cancel the prompt the agent still runs, but with limited rights. A **Restart as Administrator** button stays in the header.
You can also double-click `run_windows.bat`.

### Linux
```bash
pip install -r requirements.txt     # or the apt packages above
python3 main.py
```
A graphical password prompt (pkexec) appears, or sudo if you started from a terminal. The agent then runs as root.

### Background / tray
* Close the window with **X**. The agent keeps running in the tray. Use **Exit** in the tray menu (or **File > Exit**) to stop it.
* `python main.py --background` starts hidden in the tray.
* **Options > Start at login** (or the tray menu) starts the agent hidden in the tray every time you log in:
  * Windows: a Task Scheduler task with "Run with highest privileges", so it starts as Administrator without a UAC prompt.
  * Linux: a `~/.config/autostart` entry. You get the root password prompt at login.
* Only one copy runs at a time. Starting it again just brings the existing window to the front.
* **Log file** (start-up, elevation, tray, collections, errors) for troubleshooting the hidden agent:
  Windows `%LOCALAPPDATA%\EventLogAgent\agent.log`, Linux `/var/log/eventlogagent.log` (root) or
  `~/.local/state/EventLogAgent/agent.log`. Open it from **Help > Open agent log file**.

### Cloud (central server)
The **Cloud** tab connects the agent to the Event Log Server (`..\EventLogServer`):
1. Enter the server URL and the enrollment token from the administrator, then click **Register this device**.
2. From then on a background thread sends new events every 30 seconds, along with a heartbeat that includes the device's IP and MAC.
   This happens whether the window is open or hidden in the tray.
3. While the server is unreachable, events wait in a local queue (`spool.db`) and are sent later.

Choose what to send: Critical/Error/Warning (the default) or all levels, and how much history to send the first time.
After registering, the device gets an **Agent ID** such as `AG3064-01-011226` (AG + 4 random digits, 01 = Windows / 02 = Linux, registration date DDMMYY).
It also gets an **API key** such as `AK3064-01_<40-character secret>`. The Cloud tab only ever shows the `AK3064-01_••••••` part.
The API key is stored encrypted with Windows DPAPI (Linux: a root-only file).
For machines without a desktop: `python main.py --register URL TOKEN`, then `python main.py --headless`.

### Command-line options
```bash
python main.py --cli --hours 24
python main.py --cli --category Security --category Network --all-levels --json out.json
python main.py --device          # print device information (IP, MAC, hardware)
python main.py --no-elevate      # start the GUI without asking for Administrator/root
```

## How the logs are categorised

### Windows
| Category | Source |
|---|---|
| Application | `Application` event log |
| System | `System` event log |
| Security | `Security` event log (needs Administrator) |
| Network | NetworkProfile, DHCP, DNS-Client, WLAN-AutoConfig and Windows Firewall channels, plus System-log events from network providers (Tcpip, Dhcp, DNS, NDIS, Wi-Fi drivers, SMB...) |

Priority = Windows *Level*: 1 Critical, 2 Error, 3 Warning, 0/4/5 Information.
Security events are all "Information" in Windows, so the agent raises the
priority of important ones:

| Event ID | Meaning | Priority shown |
|---|---|---|
| 1102 | Audit log was cleared | Critical |
| 4740 | Account locked out | Error |
| 4625, 4771 | Failed logon / Kerberos pre-auth failed | Warning |
| 4719, 4720, 4724, 4726, 4732 | Audit policy / account / group changes | Warning |
| any "Audit Failure" | Failed security audit | Warning |

### Linux
| Category | Rule |
|---|---|
| Security | syslog facility `auth`/`authpriv`, or programs such as sshd, sudo, su, login, polkit, auditd, fail2ban |
| Network | NetworkManager, systemd-networkd/resolved, dhclient, wpa_supplicant, firewalld, ufw, openvpn..., or kernel messages about interfaces/firewall |
| System | kernel, systemd, cron, udev, journald, facility `kern`/`daemon`/`syslog`/`cron` |
| Application | everything else |

Priority = syslog priority: 0-2 (emerg/alert/crit) Critical, 3 Error, 4 Warning, 5-7 Information.
Authentication failures such as "Failed password" or "authentication failure"
are raised to at least Warning.
The **Code** column shows the journal `MESSAGE_ID` when the event has one,
otherwise the syslog priority code, for example `3 (err)`.

## Project structure

```
EventLogAgent/
├── main.py                    entry point (GUI or --cli)
├── run_windows.bat / run_linux.sh
└── agent/
    ├── __init__.py            picks the collector for the current OS
    ├── models.py              LogEntry, levels, categories, priority sort, export
    ├── base.py                collector interface
    ├── windows_collector.py   Windows Event Log reader
    ├── linux_collector.py     journald and /var/log reader
    ├── device_info.py         hardware, OS and network adapter (IP/MAC) info
    ├── platform_utils.py      run as Administrator/root, single instance, start at login
    ├── tray.py                system-tray icon
    └── gui.py                 Tkinter user interface
```

To support another OS (for example macOS), write a new class based on
`BaseCollector` that returns `LogEntry` objects. The GUI works with it unchanged.

## Building a standalone executable (optional)
The server's `build_agent.py` builds the downloads users get on the website
(`IT-BB-Agent.exe` and `itbb-agent-linux.tar.gz`). By hand:
```bash
pip install pyinstaller
pyinstaller --onefile --windowed --uac-admin --name IT-BB-Agent --hidden-import pystray._win32 main.py
```
`--uac-admin` makes the Windows `.exe` always ask for Administrator rights when it starts.
Build on each OS separately: build on Windows to get the `.exe` and on Linux to get the Linux binary.
