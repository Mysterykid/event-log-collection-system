"""Device information: hardware, operating system and network adapters
(MAC address, IPv4/IPv6, subnet, gateway, DNS) for Windows and Linux.

Uses only the standard library plus tools that ship with the OS
(PowerShell/CIM on Windows; `ip`, /proc and /sys on Linux).
"""

from __future__ import annotations

import getpass
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List

from . import __version__, is_admin

CREATE_NO_WINDOW = 0x08000000


@dataclass
class NetworkAdapter:
    name: str
    description: str = ""
    status: str = ""
    mac: str = ""
    ipv4: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    subnet: List[str] = field(default_factory=list)
    gateway: List[str] = field(default_factory=list)
    dns: List[str] = field(default_factory=list)
    dhcp: str = ""
    speed: str = ""


@dataclass
class DeviceInfo:
    system: Dict[str, str] = field(default_factory=dict)      # ordered key -> value
    adapters: List[NetworkAdapter] = field(default_factory=list)
    disks: List[Dict[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def primary_adapter(self) -> NetworkAdapter | None:
        """The adapter that has a default gateway (the one used to reach the network)."""
        up = [a for a in self.adapters if a.ipv4]
        for a in up:
            if a.gateway:
                return a
        return up[0] if up else None

    def to_dict(self) -> dict:
        return {"collected_at": datetime.now().astimezone().isoformat(),
                "system": self.system,
                "network_adapters": [asdict(a) for a in self.adapters],
                "disks": self.disks}


def collect_device_info() -> DeviceInfo:
    info = DeviceInfo()
    try:
        if sys.platform.startswith("win"):
            _collect_windows(info)
        else:
            _collect_linux(info)
    except Exception as exc:          # never crash the GUI because of this
        info.errors.append(str(exc))
    _fill_common(info)
    return info


# ====================================================================== common
def _fill_common(info: DeviceInfo) -> None:
    s = info.system
    s.setdefault("Hostname", socket.gethostname())
    try:
        s.setdefault("FQDN", socket.getfqdn())
    except OSError:
        pass
    s.setdefault("Operating system", f"{platform.system()} {platform.release()}")
    s.setdefault("Architecture", platform.machine())
    s.setdefault("Logged-in user", _real_user())
    s["Agent running as admin/root"] = "Yes" if is_admin() else "No"
    s["Agent version"] = __version__
    s["Python version"] = platform.python_version()
    prim = info.primary_adapter
    if prim:
        # Put the most useful network facts right in the summary.
        s["Primary IPv4 address"] = ", ".join(prim.ipv4)
        s["Primary MAC address"] = prim.mac
        s["Default gateway"] = ", ".join(prim.gateway)
    s["Collected at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _real_user() -> str:
    for var in ("SUDO_USER", "PKEXEC_UID"):
        val = os.environ.get(var)
        if val:
            if var == "PKEXEC_UID":
                try:
                    import pwd
                    return pwd.getpwuid(int(val)).pw_name
                except Exception:
                    return val
            return val
    try:
        return getpass.getuser()
    except Exception:
        return ""


def _human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _uptime(seconds: float) -> str:
    td = timedelta(seconds=int(seconds))
    return f"{td.days}d {td.seconds // 3600}h {(td.seconds // 60) % 60}m"


def _fmt_mac(mac: str) -> str:
    mac = mac.replace("-", ":").upper()
    return mac


# ===================================================================== Windows
_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$os   = Get-CimInstance Win32_OperatingSystem
$cs   = Get-CimInstance Win32_ComputerSystem
$cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS
$cfg  = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.MACAddress }
$nics = Get-NetAdapter -IncludeHidden:$false | Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed, InterfaceIndex
$disks = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'
[pscustomobject]@{
  os = $os | Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime, InstallDate, TotalVisibleMemorySize, FreePhysicalMemory, RegisteredUser
  cs = $cs | Select-Object Manufacturer, Model, Domain, PartOfDomain, Workgroup, UserName, SystemType
  cpu = $cpu | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed
  bios = $bios | Select-Object SerialNumber, SMBIOSBIOSVersion, Manufacturer
  cfg = @($cfg | Select-Object Description, MACAddress, IPAddress, IPSubnet, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled, DHCPServer, InterfaceIndex, IPEnabled)
  nics = @($nics)
  disks = @($disks | Select-Object DeviceID, VolumeName, FileSystem, Size, FreeSpace)
} | ConvertTo-Json -Depth 4 -Compress
"""


def _collect_windows(info: DeviceInfo) -> None:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + _PS_SCRIPT],
        capture_output=True, timeout=60, creationflags=CREATE_NO_WINDOW)
    data = json.loads(proc.stdout.decode("utf-8", errors="replace") or "{}")

    os_ = data.get("os") or {}
    cs = data.get("cs") or {}
    cpu = data.get("cpu") or {}
    bios = data.get("bios") or {}
    s = info.system
    s["Hostname"] = socket.gethostname()
    s["Operating system"] = f"{os_.get('Caption', 'Windows')} ({os_.get('OSArchitecture', '')})"
    s["OS version / build"] = f"{os_.get('Version', '')} (build {os_.get('BuildNumber', '')})"
    s["Manufacturer"] = cs.get("Manufacturer", "")
    s["Model"] = cs.get("Model", "")
    s["Serial number"] = bios.get("SerialNumber", "")
    s["BIOS version"] = bios.get("SMBIOSBIOSVersion", "")
    s["Domain / Workgroup"] = cs.get("Domain") if cs.get("PartOfDomain") else (cs.get("Workgroup") or cs.get("Domain", ""))
    s["CPU"] = (cpu.get("Name") or "").strip()
    if cpu:
        s["CPU cores / threads"] = f"{cpu.get('NumberOfCores')} / {cpu.get('NumberOfLogicalProcessors')}"
    total_kb, free_kb = os_.get("TotalVisibleMemorySize"), os_.get("FreePhysicalMemory")
    if total_kb:
        s["Memory (RAM)"] = (f"{_human_bytes(int(total_kb) * 1024)} total, "
                             f"{_human_bytes(int(free_kb or 0) * 1024)} free")
    boot = _parse_cim_date(os_.get("LastBootUpTime"))
    if boot:
        s["Last boot"] = boot.strftime("%Y-%m-%d %H:%M:%S")
        s["Uptime"] = _uptime((datetime.now() - boot).total_seconds())

    cfg_by_index = {c.get("InterfaceIndex"): c for c in data.get("cfg") or []}
    seen_idx = set()
    for n in data.get("nics") or []:
        idx = n.get("InterfaceIndex")
        seen_idx.add(idx)
        info.adapters.append(_win_adapter(n.get("Name", ""), n.get("InterfaceDescription", ""),
                                          n.get("Status", ""), n.get("MacAddress", ""),
                                          n.get("LinkSpeed", ""), cfg_by_index.get(idx, {})))
    for idx, c in cfg_by_index.items():    # adapters Get-NetAdapter did not list
        if idx not in seen_idx and c.get("IPEnabled"):
            info.adapters.append(_win_adapter(c.get("Description", ""), c.get("Description", ""),
                                              "Up", c.get("MACAddress", ""), "", c))
    info.adapters.sort(key=lambda a: (a.status.lower() != "up", not a.ipv4, a.name.lower()))

    for d in data.get("disks") or []:
        size, free = d.get("Size") or 0, d.get("FreeSpace") or 0
        info.disks.append({"Drive": d.get("DeviceID", ""), "Label": d.get("VolumeName") or "",
                           "File system": d.get("FileSystem") or "",
                           "Size": _human_bytes(size), "Free": _human_bytes(free),
                           "Used %": f"{(1 - free / size) * 100:.0f}%" if size else ""})
    if proc.returncode != 0 and not data:
        info.errors.append(proc.stderr.decode("utf-8", errors="replace").strip())


def _win_adapter(name, desc, status, mac, speed, cfg) -> NetworkAdapter:
    ips = cfg.get("IPAddress") or []
    subnets = cfg.get("IPSubnet") or []
    return NetworkAdapter(
        name=name, description=desc, status=status,
        mac=_fmt_mac(mac or cfg.get("MACAddress") or ""),
        ipv4=[ip for ip in ips if ":" not in ip],
        ipv6=[ip for ip in ips if ":" in ip],
        subnet=[s for s in subnets if "." in s],
        gateway=list(cfg.get("DefaultIPGateway") or []),
        dns=list(cfg.get("DNSServerSearchOrder") or []),
        dhcp=("Yes" + (f" (server {cfg.get('DHCPServer')})" if cfg.get("DHCPServer") else ""))
        if cfg.get("DHCPEnabled") else ("No" if cfg else ""),
        speed=speed or "")


def _parse_cim_date(value):
    """ConvertTo-Json gives '/Date(1763860000000)/' for CIM datetimes."""
    if not value:
        return None
    if isinstance(value, dict):
        value = value.get("value") or value.get("DateTime") or ""
    m = re.search(r"/Date\((\d+)", str(value))
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000)
    try:
        return datetime.fromisoformat(str(value)[:19])
    except ValueError:
        return None


# ======================================================================= Linux
def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _collect_linux(info: DeviceInfo) -> None:
    s = info.system
    osr = dict(re.findall(r'^(\w+)="?(.*?)"?$', _read("/etc/os-release"), re.M))
    s["Hostname"] = socket.gethostname()
    s["Operating system"] = osr.get("PRETTY_NAME") or f"Linux {platform.release()}"
    s["Kernel"] = platform.release()
    s["Manufacturer"] = _read("/sys/class/dmi/id/sys_vendor")
    s["Model"] = _read("/sys/class/dmi/id/product_name")
    s["Serial number"] = _read("/sys/class/dmi/id/product_serial") or "(needs root)"
    s["BIOS version"] = _read("/sys/class/dmi/id/bios_version")
    cpuinfo = _read("/proc/cpuinfo")
    m = re.search(r"^model name\s*:\s*(.+)$", cpuinfo, re.M)
    s["CPU"] = m.group(1) if m else platform.processor()
    s["CPU cores / threads"] = f"{len(set(re.findall(r'^core id\s*:\s*(\d+)', cpuinfo, re.M))) or '?'} / {os.cpu_count()}"
    mem = dict(re.findall(r"^(\w+):\s+(\d+)", _read("/proc/meminfo"), re.M))
    if mem.get("MemTotal"):
        s["Memory (RAM)"] = (f"{_human_bytes(int(mem['MemTotal']) * 1024)} total, "
                             f"{_human_bytes(int(mem.get('MemAvailable', 0)) * 1024)} free")
    up = _read("/proc/uptime").split()
    if up:
        secs = float(up[0])
        s["Last boot"] = (datetime.now() - timedelta(seconds=secs)).strftime("%Y-%m-%d %H:%M:%S")
        s["Uptime"] = _uptime(secs)

    dns = re.findall(r"^nameserver\s+(\S+)", _read("/etc/resolv.conf"), re.M)
    gateways: Dict[str, List[str]] = {}
    if shutil.which("ip"):
        try:
            routes = json.loads(subprocess.run(["ip", "-j", "route", "show", "default"],
                                               capture_output=True, timeout=10).stdout or b"[]")
            for r in routes:
                if r.get("gateway"):
                    gateways.setdefault(r.get("dev", ""), []).append(r["gateway"])
            addrs = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True,
                                              timeout=10).stdout or b"[]")
        except (ValueError, subprocess.TimeoutExpired, OSError) as exc:
            info.errors.append(f"ip command failed: {exc}")
            addrs = []
        for a in addrs:
            name = a.get("ifname", "")
            if name == "lo":
                continue
            v4 = [f"{x['local']}" for x in a.get("addr_info", []) if x.get("family") == "inet"]
            sub = [_prefix_to_mask(x.get("prefixlen", 0)) for x in a.get("addr_info", [])
                   if x.get("family") == "inet"]
            v6 = [x["local"] for x in a.get("addr_info", []) if x.get("family") == "inet6"]
            dyn = any(x.get("dynamic") for x in a.get("addr_info", []) if x.get("family") == "inet")
            speed = _read(f"/sys/class/net/{name}/speed")
            info.adapters.append(NetworkAdapter(
                name=name, description=_linux_nic_desc(name),
                status=(a.get("operstate") or "").capitalize(),
                mac=_fmt_mac(a.get("address", "")), ipv4=v4, ipv6=v6, subnet=sub,
                gateway=gateways.get(name, []), dns=dns if v4 else [],
                dhcp="Yes" if dyn else ("No" if v4 else ""),
                speed=f"{speed} Mbps" if speed and speed.lstrip("-").isdigit() and int(speed) > 0 else ""))
    else:  # very old systems: at least MAC + status from /sys
        for name in sorted(os.listdir("/sys/class/net")):
            if name == "lo":
                continue
            info.adapters.append(NetworkAdapter(
                name=name, status=_read(f"/sys/class/net/{name}/operstate").capitalize(),
                mac=_fmt_mac(_read(f"/sys/class/net/{name}/address"))))
    info.adapters.sort(key=lambda a: (a.status.lower() != "up", not a.ipv4, a.name))

    seen = set()
    for line in _read("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3 or not parts[0].startswith("/dev/") or parts[0] in seen:
            continue
        if parts[2] in ("squashfs", "iso9660"):
            continue
        seen.add(parts[0])
        try:
            u = shutil.disk_usage(parts[1])
        except OSError:
            continue
        info.disks.append({"Drive": parts[1], "Label": parts[0], "File system": parts[2],
                           "Size": _human_bytes(u.total), "Free": _human_bytes(u.free),
                           "Used %": f"{u.used / u.total * 100:.0f}%" if u.total else ""})


def _prefix_to_mask(prefix: int) -> str:
    bits = (0xFFFFFFFF << (32 - int(prefix))) & 0xFFFFFFFF
    return ".".join(str((bits >> s) & 0xFF) for s in (24, 16, 8, 0))


def _linux_nic_desc(name: str) -> str:
    if os.path.isdir(f"/sys/class/net/{name}/wireless"):
        return "Wireless"
    if not os.path.exists(f"/sys/class/net/{name}/device"):
        return "Virtual"
    return "Ethernet"
