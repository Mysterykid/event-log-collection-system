"""Built-in knowledge base: possible cause and possible solution for common
Windows event IDs and Linux log messages. Checked before any AI is asked."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

Entry = Tuple[str, List[str]]          # (cause, [solution steps])

# --------------------------------------------------------------- Windows
# event ID -> list of (source must contain (lowercase) or "", entry)
WINDOWS: dict = {
    "41": [("kernel-power", ("The computer restarted without shutting down cleanly: power loss, a hard "
        "reset, a crash/freeze, or a failing power supply.", [
        "Check whether someone held the power button or the power was cut.",
        "Look for a BugCheck (event 1001) just before this event - that means a blue screen.",
        "Check the power supply, UPS and cables; on laptops check the battery.",
        "Update chipset, graphics and storage drivers and the BIOS.",
        "Check CPU/GPU temperatures for overheating."]))],
    "6008": [("eventlog", ("The previous system shutdown was unexpected (crash, power loss or forced restart).", [
        "Look at events just before the shutdown time for the reason (41, 1001, disk errors).",
        "Check power stability and use a UPS for important machines.",
        "Run Windows Update and update drivers."]))],
    "1001": [("bugcheck", ("Windows crashed with a blue screen (BugCheck) and saved a memory dump.", [
        "Note the bugcheck code in the description and search it on Microsoft Learn.",
        "Open the dump in C:\\Windows\\Minidump with WinDbg (!analyze -v) to find the faulty driver.",
        "Update or roll back recently installed drivers.",
        "Run memory test (mdsched.exe) and 'sfc /scannow'."])),
        ("windows error reporting", ("An application or Windows component crashed or hung and Windows Error "
        "Reporting collected the details.", [
        "Read the 'Event Name' and application name in the description.",
        "Update or reinstall the affected application.",
        "Check Reliability Monitor (perfmon /rel) for a pattern."]))],
    "7034": [("service control manager", ("A Windows service stopped unexpectedly (it crashed).", [
        "Find the service name in the description and check its own log/application events.",
        "Set the service recovery options to restart it automatically (services.msc > Recovery).",
        "Update or reinstall the software that owns the service.",
        "If it repeats often, check for memory or disk problems."]))],
    "7031": [("service control manager", ("A service terminated unexpectedly; Windows will try the configured "
        "recovery action.", [
        "Check the Application log around the same time for the service's crash details.",
        "Update or reinstall the related software.",
        "Review the recovery settings of the service."]))],
    "7000": [("service control manager", ("A service failed to start (wrong path, missing files, bad account "
        "password, or a dependency problem).", [
        "Read the error text in the description (e.g. 'file not found', 'logon failure').",
        "Check the service's executable path and log-on account in services.msc.",
        "Reinstall or repair the software that installed the service.",
        "Disable the service if the software was removed."]))],
    "7001": [("service control manager", ("A service could not start because a service it depends on failed.", [
        "Find the dependency named in the description and fix that service first.",
        "Check the dependencies tab in services.msc."]))],
    "7009": [("service control manager", ("A service did not respond in time while starting (timeout, usually "
        "30 seconds).", [
        "The machine may be slow at boot - check disk health and startup load.",
        "Set the service to 'Automatic (Delayed Start)'.",
        "Update the software that owns the service."]))],
    "7011": [("service control manager", ("A service did not answer a control request in time (it hung).", [
        "Check CPU, memory and disk load at that time.",
        "Update the related software; restart the service."]))],
    "7023": [("service control manager", ("A service stopped with an error.", [
        "Read the error message in the description.",
        "Check the Application log for details from that service.",
        "Restart the service and repair/reinstall the software if it continues."]))],
    "7024": [("service control manager", ("A service stopped with a service-specific error.", [
        "Look up the service-specific error code for that product.",
        "Check the product's own logs; restart or reinstall it."]))],
    "7026": [("service control manager", ("One or more boot-start or system-start drivers failed to load.", [
        "The description lists the driver(s); often harmless leftovers of removed hardware/software.",
        "Update or uninstall the listed driver; check Device Manager for errors."]))],
    "1000": [("application error", ("An application crashed (faulting application and module are named in the "
        "description).", [
        "Note the faulting module: a DLL from another product often points to a conflict.",
        "Update or reinstall the application.",
        "Run 'sfc /scannow' if the module is a Windows file.",
        "Check if it started after a recent update."]))],
    "1002": [("application hang", ("An application stopped responding and was closed.", [
        "Check CPU, memory and disk usage when it happened.",
        "Update the application; disable add-ons/plugins.",
        "Check network drives or servers the application waits for."]))],
    "1026": [(".net runtime", ("A .NET application crashed with an unhandled exception.", [
        "Read the exception type and stack trace in the description.",
        "Update the application and the .NET runtime.",
        "Report the stack trace to the application's developer."]))],
    "1022": [(".net runtime", (".NET runtime could not load a profiler or component.", [
        "Check monitoring/antivirus tools that attach to .NET applications and update them."]))],
    "10016": [("distributedcom", ("A program asked a DCOM component for permissions it does not have. Usually "
        "harmless and very common.", [
        "Usually safe to ignore - Microsoft says these do not affect functionality.",
        "Only investigate if a specific feature is broken: grant the permission in Component Services (dcomcnfg)."]))],
    "10010": [("distributedcom", ("A DCOM server did not register with Windows within the timeout.", [
        "Often harmless during boot or updates.",
        "If it repeats, update or repair the program named by the CLSID/AppID."]))],
    "153": [("disk", ("A disk I/O operation was retried. The disk, cable or controller may be failing or "
        "overloaded.", [
        "Back up important data now.",
        "Check disk health with 'wmic diskdrive get status' or the vendor's tool (SMART).",
        "Reseat or replace the SATA/NVMe cable or connector; update storage drivers."]))],
    "7": [("disk", ("The disk has a bad block - data on it may be damaged.", [
        "Back up data immediately.",
        "Run 'chkdsk /r' on the affected drive.",
        "Replace the disk if bad blocks keep appearing."]))],
    "11": [("disk", ("The disk controller reported an error.", [
        "Check cables and connectors; update storage controller drivers.",
        "Check disk health (SMART); back up data."]))],
    "51": [("disk", ("An error was detected on a device during a paging (memory-to-disk) operation.", [
        "Check disk health and cables.",
        "If it is a USB/external drive, try another port or cable."]))],
    "129": [("", ("A storage controller was reset because a request timed out.", [
        "Update storage/RAID/NVMe drivers and firmware.",
        "Check the disk's health and power settings (disable link power management)."]))],
    "157": [("disk", ("A disk was removed unexpectedly (surprise removal).", [
        "Check USB/external drives and cables; check power for external enclosures.",
        "On VMs check the virtual disk host."]))],
    "55": [("ntfs", ("The file system structure on a disk is corrupt.", [
        "Run 'chkdsk /f' on the drive (needs restart for the system drive).",
        "Check disk health; back up data."]))],
    "98": [("ntfs", ("A volume needs a file-system check.", [
        "Run 'chkdsk /f' on the volume named in the description."]))],
    "4625": [("security", ("A logon attempt failed (wrong username or password, disabled account, or a logon "
        "type that is not allowed).", [
        "Check the 'Account Name' and 'Source Network Address' in the description.",
        "Many failures from one address = possible password guessing: block that IP / enable account lockout.",
        "If it is a service or scheduled task, update its saved password."]))],
    "4740": [("security", ("A user account was locked out after too many wrong passwords.", [
        "Find the caller computer in the description - often an old saved password on a phone or PC.",
        "Unlock the account and update saved passwords.",
        "If unknown sources, investigate a brute-force attack."]))],
    "4771": [("security", ("Kerberos pre-authentication failed (wrong password on a domain account).", [
        "Check the client address and the account; update stored passwords.",
        "Repeated failures may indicate password guessing."]))],
    "1102": [("", ("The Security audit log was cleared. This can hide an attacker's actions.", [
        "Verify who cleared it (account in the description) and whether it was planned.",
        "If not expected, treat as a security incident: check other logs and accounts."]))],
    "4720": [("security", ("A new user account was created.", [
        "Make sure the creation was expected and done by an administrator.",
        "Unexpected new accounts may be a sign of compromise - disable and investigate."]))],
    "4726": [("security", ("A user account was deleted.", [
        "Confirm the deletion was planned and by whom."]))],
    "4732": [("security", ("A member was added to a security-enabled local group (e.g. Administrators).", [
        "Check that adding this account to the group was expected.",
        "Unexpected admin rights are a common attacker step - review immediately."]))],
    "4719": [("security", ("The system audit policy was changed.", [
        "Confirm the change was planned; attackers may turn off auditing."]))],
    "4724": [("security", ("An attempt was made to reset an account's password.", [
        "Confirm the reset was requested by the user or helpdesk."]))],
    "5719": [("netlogon", ("The computer could not contact a domain controller.", [
        "Check network connection and DNS settings (must point to the domain DNS).",
        "Check that the domain controller is online; run 'nltest /dsgetdc:<domain>'."]))],
    "1014": [("dns client", ("DNS name resolution timed out - no DNS server answered.", [
        "Check the DNS servers configured on the adapter ('ipconfig /all').",
        "Test with 'nslookup <name>'; try another DNS server.",
        "Check the router/firewall and internet connection."]))],
    "4199": [("tcpip", ("Another device on the network is using the same IP address (IP conflict).", [
        "Find the MAC address in the description and locate that device.",
        "Use DHCP or assign unique static addresses; check DHCP reservations."]))],
    "4202": [("tcpip", ("The network adapter was disconnected or lost its IP address.", [
        "Check the cable/Wi-Fi connection and the switch port.",
        "Update the network adapter driver; disable power saving on the adapter."]))],
    "8003": [("", ("A network browser/master browser conflict on the local network (usually harmless).", [
        "Usually safe to ignore in modern networks; disable SMBv1/Computer Browser if not needed."]))],
    "219": [("kernel-pnp", ("A driver for a device failed to load during startup.", [
        "Find the device named in the description in Device Manager.",
        "Update or reinstall that driver; remove leftover devices."]))],
    "2004": [("resource-exhaustion", ("Windows is low on virtual memory (RAM + page file).", [
        "The description lists the programs using the most memory - close or fix them.",
        "Increase the page file size or add RAM.",
        "Check for memory leaks in long-running applications."]))],
    "20": [("windowsupdateclient", ("A Windows update failed to install.", [
        "Note the error code (0x8...) in the description and search it.",
        "Run the Windows Update troubleshooter.",
        "Free disk space and retry; run 'DISM /Online /Cleanup-Image /RestoreHealth'."]))],
    "36887": [("schannel", ("A TLS/SSL connection failed because the other side sent a fatal alert.", [
        "Often caused by old TLS versions or certificate problems on a server the PC connects to.",
        "Update the application; make sure TLS 1.2+ is enabled.",
        "Harmless if no application is affected."]))],
    "36874": [("schannel", ("A TLS connection request was received but no supported cipher/protocol matched.", [
        "Enable TLS 1.2/1.3 on both client and server; update old clients."]))],
}

# --------------------------------------------------------------- Linux
LINUX: List[Tuple[re.Pattern, Entry]] = [(re.compile(p, re.I), e) for p, e in [
    (r"Failed password for", ("Someone tried to log in over SSH with a wrong password.", [
        "Check the source IP and user in the message.",
        "Many attempts from one IP = brute-force attack: install fail2ban or block the IP with ufw.",
        "Disable password login and use SSH keys (PasswordAuthentication no).",
        "Disable root login over SSH (PermitRootLogin no)."])),
    (r"Invalid user", ("An SSH login was tried with a username that does not exist - typical of automated "
        "scanning.", [
        "Use fail2ban or firewall rules to block repeat sources.",
        "Move SSH to key-only authentication; consider limiting SSH to known IPs."])),
    (r"authentication failure", ("A login or sudo attempt failed authentication (PAM).", [
        "Check which service (sshd, sudo, login) and user in the message.",
        "If unexpected, investigate the source and review user accounts."])),
    (r"sudo:.*incorrect password", ("A user typed a wrong password for sudo.", [
        "Usually a typo; several in a row from an unknown user may be an attack attempt."])),
    (r"Out of memory|oom-kill|Killed process", ("The system ran out of memory and the kernel OOM killer stopped a "
        "process.", [
        "Find the killed process in the message and check its memory use.",
        "Add RAM or swap, or limit the program's memory.",
        "Look for memory leaks in long-running services."])),
    (r"segfault", ("A program crashed with a segmentation fault (invalid memory access).", [
        "Note the program name; update or reinstall it.",
        "Repeated segfaults in many programs may mean faulty RAM - run memtest."])),
    (r"I/O error|blk_update_request", ("The kernel could not read from or write to a disk.", [
        "Back up data immediately.",
        "Check disk health with 'smartctl -a /dev/sdX'.",
        "Check cables/controller; replace the disk if errors continue."])),
    (r"EXT4-fs error|XFS.*corrupt|BTRFS error", ("The file system found an error or corruption.", [
        "Back up data.",
        "Run fsck on the unmounted filesystem (or schedule at boot).",
        "Check disk health with smartctl."])),
    (r"No space left on device", ("A disk or partition is full.", [
        "Run 'df -h' to find the full filesystem and 'du -sh /*' to find large folders.",
        "Clean old logs (journalctl --vacuum-size=200M), caches and packages.",
        "Increase the disk size or move data."])),
    (r"Kernel panic", ("The Linux kernel hit a fatal error and stopped.", [
        "Check the panic message and the logs before it (journalctl -b -1).",
        "Recent kernel or driver updates are common causes - boot an older kernel.",
        "Test RAM and disk hardware."])),
    (r"Link is Down|NIC Link is Down|carrier lost", ("A network interface lost its connection.", [
        "Check the cable, switch port or Wi-Fi.",
        "Check the network driver and power-saving settings."])),
    (r"DHCP.*(fail|timeout|no lease)|dhclient.*No DHCPOFFERS", ("The device could not get an IP address from "
        "DHCP.", [
        "Check that the DHCP server/router is running and has free addresses.",
        "Check the cable/Wi-Fi; restart the network service."])),
    (r"Failed to start .*\.service|Failed to start", ("A systemd service failed to start.", [
        "Run 'systemctl status <service>' and 'journalctl -u <service> -b' to see the error.",
        "Check its configuration file for mistakes; fix and restart it."])),
    (r"temperature|throttl", ("The CPU or another component got too hot and was slowed down (throttled).", [
        "Clean dust from fans and heat sinks; check that fans spin.",
        "Improve airflow; check thermal paste on old machines."])),
    (r"UFW BLOCK", ("The firewall (UFW) blocked an incoming or outgoing connection.", [
        "Normal if the traffic is unwanted. If a needed service is blocked, add an allow rule."])),
    (r"SYN flooding", ("Many half-open TCP connections - a possible SYN flood (DoS) attack or a very busy "
        "service.", [
        "Make sure SYN cookies are on (net.ipv4.tcp_syncookies=1).",
        "Find the source addresses and rate-limit/block them."])),
    (r"soft lockup|hung_task|blocked for more than", ("A CPU or task was stuck for a long time (system was "
        "frozen or overloaded).", [
        "Check for heavy disk I/O, faulty hardware or VM host overload.",
        "Update the kernel and drivers."])),
    (r"Temporary failure in name resolution|could not resolve", ("DNS name resolution failed.", [
        "Check /etc/resolv.conf or 'resolvectl status'.",
        "Test with 'dig' or 'nslookup'; check internet/DNS server."])),
    (r"apparmor=\"DENIED\"|apparmor.*DENIED", ("AppArmor blocked a program from doing something its profile does "
        "not allow.", [
        "Check the profile and operation in the message.",
        "If the action is legitimate, update the AppArmor profile (aa-logprof)."])),
]]

# ------------------------------------------------- general guidance by category
GENERAL = {
    "Security": ("A security-related event was recorded (logons, permissions, policy changes).", [
        "Check the account and source address in the description.",
        "Confirm the action was expected; investigate unknown accounts or addresses."]),
    "Network": ("A network-related problem was reported (connection, DNS, addressing or firewall).", [
        "Check cables/Wi-Fi, IP configuration ('ipconfig /all' or 'ip a') and DNS.",
        "Check whether other devices on the same network have the same problem."]),
    "System": ("The operating system or a driver/service reported a problem.", [
        "Read the source and description; search the event ID with the source name.",
        "Install pending OS and driver updates; check whether the event repeats."]),
    "Application": ("An application reported a problem.", [
        "Check which application (source) logged it and read its message.",
        "Update or repair the application; check the vendor's documentation."]),
}


def lookup(platform: str, source: str, code: str, description: str) -> Optional[Entry]:
    """Knowledge-base entry for this event, or None."""
    src = (source or "").lower()
    if platform == "Windows" or (code and code.isdigit()):
        for need, entry in WINDOWS.get((code or "").strip(), []):
            if not need or need in src:
                return entry
    text = f"{source} {description}"
    for pattern, entry in LINUX:
        if pattern.search(text):
            return entry
    return None


def general(category: str) -> Entry:
    return GENERAL.get(category, GENERAL["System"])
