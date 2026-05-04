import re
from datetime import datetime, timedelta
from collections import defaultdict

# ─────────────────────────────────────────────
#  BRUTE-FORCE TRACKER
#  Tracks per-source-IP hit counts in a rolling
#  5-minute window to escalate severity.
# ─────────────────────────────────────────────
_brute_tracker: dict[str, list[datetime]] = defaultdict(list)
BRUTE_WINDOW   = timedelta(minutes=5)
BRUTE_THRESHOLD = 10   # hits within window → escalate to critical


def _track_brute(ip: str) -> bool:
    """Return True if this IP has exceeded the brute-force threshold."""
    if not ip:
        return False
    now = datetime.utcnow()
    hits = _brute_tracker[ip]
    # drop entries outside the window
    _brute_tracker[ip] = [t for t in hits if now - t < BRUTE_WINDOW]
    _brute_tracker[ip].append(now)
    return len(_brute_tracker[ip]) >= BRUTE_THRESHOLD


# ─────────────────────────────────────────────
#  PRIVATE / RESERVED IP RANGES
# ─────────────────────────────────────────────
_PRIVATE_PREFIXES = (
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "127.", "169.254.",
)

def _is_external(ip: str) -> bool:
    return ip is not None and not any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


# ─────────────────────────────────────────────
#  ROUTER
# ─────────────────────────────────────────────
def parse_log(raw_message: str) -> dict:
    raw = raw_message.strip()
    if "filterlog" in raw:
        return parse_pfsense(raw)
    elif "sshd" in raw or "Failed password" in raw or "Accepted password" in raw:
        return parse_auth(raw)
    elif "->" in raw and ("TCP" in raw or "UDP" in raw):
        return parse_network(raw)
    else:
        return parse_custom(raw)


# ─────────────────────────────────────────────
#  PFSENSE / FILTERLOG
#  Example: May 4 13:45:22 filterlog: block TCP 192.168.1.1 10.0.0.2
#  Real pf:  <ts> filterlog: <action>,<iface>,...,<proto>,<src>,<dst>,<sport>,<dport>
# ─────────────────────────────────────────────
def parse_pfsense(raw: str) -> dict:
    result = base_result(raw)
    result["event_type"] = "firewall"

    ips = re.findall(r'\d{1,3}(?:\.\d{1,3}){3}', raw)
    src_ip = ips[0] if len(ips) >= 1 else None
    dst_ip = ips[1] if len(ips) >= 2 else None
    result["source_ip"]      = src_ip
    result["destination_ip"] = dst_ip

    # Extract ports  (sport:dport  or  :port)
    sport = _extract_port(raw, r'sport[=:\s](\d+)')
    dport = _extract_port(raw, r'dport[=:\s](\d+)')
    # Also handle comma-separated pf CSV format: ...TCP,src,dst,sport,dport
    csv_ports = re.findall(r'\b(\d{1,5})\b', raw)  # fallback — grab last two plausible port numbers
    if not sport and not dport and len(csv_ports) >= 2:
        sport = csv_ports[-2] if int(csv_ports[-2]) <= 65535 else None
        dport = csv_ports[-1] if int(csv_ports[-1]) <= 65535 else None

    # Protocol
    proto = None
    for p in ("TCP", "UDP", "ICMP", "IGMP", "ESP", "AH"):
        if p in raw:
            proto = p
            break

    # Interface
    iface_match = re.search(r'filterlog.*?([a-z]+\d*),', raw)
    iface = iface_match.group(1) if iface_match else None

    result["parsed_data"] = {
        "action":    "block" if "block" in raw.lower() else "pass",
        "protocol":  proto,
        "src_port":  sport,
        "dst_port":  dport,
        "interface": iface,
    }

    # Severity — external source blocking is more serious
    action = result["parsed_data"]["action"]
    external = _is_external(src_ip)
    brute = _track_brute(src_ip)

    if brute:
        result["severity"] = "critical"
    elif action == "block" and external:
        result["severity"] = "high"
    elif action == "block":
        result["severity"] = "medium"
    elif action == "pass":
        result["severity"] = "low"
    else:
        result["severity"] = "info"

    result["timestamp"] = extract_timestamp(raw)
    return result


# ─────────────────────────────────────────────
#  AUTH (sshd, PAM, sudo, etc.)
# ─────────────────────────────────────────────
def parse_auth(raw: str) -> dict:
    result = base_result(raw)
    result["event_type"] = "auth"

    ips = re.findall(r'\d{1,3}(?:\.\d{1,3}){3}', raw)
    src_ip = ips[0] if ips else None
    result["source_ip"] = src_ip

    # Extract username if present
    user_match = re.search(r'(?:user|for(?: invalid user)?)\s+(\S+)', raw, re.IGNORECASE)
    user = user_match.group(1) if user_match else None

    # Extract port
    port_match = re.search(r'port\s+(\d+)', raw, re.IGNORECASE)
    port = port_match.group(1) if port_match else None

    result["parsed_data"] = {
        "user":     user,
        "src_port": port,
        "method":   _extract_auth_method(raw),
    }

    brute = _track_brute(src_ip)
    if brute:
        result["severity"] = "critical"
    elif "Failed" in raw or "failed" in raw or "Invalid" in raw or "illegal" in raw:
        result["severity"] = "high"
    elif "Accepted" in raw:
        result["severity"] = "low"
    else:
        result["severity"] = "medium"

    result["timestamp"] = extract_timestamp(raw)
    return result


def _extract_auth_method(raw: str) -> str | None:
    for method in ("publickey", "password", "keyboard-interactive", "gssapi"):
        if method in raw.lower():
            return method
    return None


# ─────────────────────────────────────────────
#  NETWORK  (generic  src -> dst  TCP/UDP)
# ─────────────────────────────────────────────
def parse_network(raw: str) -> dict:
    result = base_result(raw)
    result["event_type"] = "network"

    ips = re.findall(r'\d{1,3}(?:\.\d{1,3}){3}', raw)
    src_ip = ips[0] if len(ips) >= 1 else None
    dst_ip = ips[1] if len(ips) >= 2 else None
    result["source_ip"]      = src_ip
    result["destination_ip"] = dst_ip

    # Ports from  ip:port  notation
    sport = _extract_port(raw, r'(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\s*->')
    dport = _extract_port(raw, r'->\s*\d{1,3}(?:\.\d{1,3}){3}:(\d{1,5})')

    proto = "TCP" if "TCP" in raw else "UDP" if "UDP" in raw else None

    result["parsed_data"] = {
        "protocol": proto,
        "src_port": sport,
        "dst_port": dport,
        "action":   _extract_network_action(raw),
    }

    brute = _track_brute(src_ip)
    if brute:
        result["severity"] = "critical"
    elif any(k in raw for k in ("DENY", "BLOCK", "DROP")):
        result["severity"] = "high" if _is_external(src_ip) else "medium"
    elif "ALLOW" in raw:
        result["severity"] = "info"
    else:
        result["severity"] = "low"

    result["timestamp"] = extract_timestamp(raw)
    return result


def _extract_network_action(raw: str) -> str:
    for action in ("DENY", "BLOCK", "DROP", "REJECT", "ALLOW", "ACCEPT"):
        if action in raw:
            return action.lower()
    return "unknown"


# ─────────────────────────────────────────────
#  CUSTOM / FALLBACK
# ─────────────────────────────────────────────
def parse_custom(raw: str) -> dict:
    result = base_result(raw)

    type_match = re.search(r'type=(\w+)', raw)
    result["event_type"] = type_match.group(1) if type_match else "unknown"

    sev_match = re.search(r'severity=(\w+)', raw)
    result["severity"] = sev_match.group(1).lower() if sev_match else assign_severity(raw)

    src_match = re.search(r'src=([\d.]+)', raw)
    dst_match = re.search(r'dst=([\d.]+)', raw)
    sport_match = re.search(r'sport=(\d+)', raw)
    dport_match = re.search(r'dport=(\d+)', raw)

    src_ip = src_match.group(1) if src_match else None
    result["source_ip"]      = src_ip
    result["destination_ip"] = dst_match.group(1) if dst_match else None

    result["parsed_data"] = {
        "src_port": sport_match.group(1) if sport_match else None,
        "dst_port": dport_match.group(1) if dport_match else None,
    }

    # Brute-force escalation applies to custom logs too
    if _track_brute(src_ip) and result["severity"] not in ("critical",):
        result["severity"] = "critical"

    result["timestamp"] = extract_timestamp(raw)
    return result


# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
def base_result(raw: str) -> dict:
    return {
        "raw_message":    raw,
        "source_ip":      None,
        "destination_ip": None,
        "event_type":     "unknown",
        "severity":       "info",
        "timestamp":      datetime.utcnow(),
        "parsed_data":    {},
    }


def _extract_port(raw: str, pattern: str) -> str | None:
    m = re.search(pattern, raw, re.IGNORECASE)
    if not m:
        return None
    port = m.group(m.lastindex)
    return port if port and int(port) <= 65535 else None


def extract_timestamp(raw: str) -> datetime:
    # ISO 8601
    m = re.search(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}', raw)
    if m:
        return datetime.strptime(m.group(), "%Y-%m-%dT%H:%M:%S")

    # Syslog: "May  4 13:45:22"
    m = re.search(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})', raw)
    if m:
        try:
            return datetime.strptime(
                f"{datetime.utcnow().year} {m.group()}",
                "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            pass

    return datetime.utcnow()


def assign_severity(raw: str) -> str:
    raw_lower = raw.lower()
    if any(w in raw_lower for w in ("critical", "attack", "exploit", "malware", "ransomware", "rootkit")):
        return "critical"
    elif any(w in raw_lower for w in ("failed", "blocked", "denied", "threat", "intrusion", "brute")):
        return "high"
    elif any(w in raw_lower for w in ("warning", "unusual", "suspicious", "scan", "probe")):
        return "medium"
    elif any(w in raw_lower for w in ("accepted", "allowed", "success", "pass")):
        return "low"
    else:
        return "info"