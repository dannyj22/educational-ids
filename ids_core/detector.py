"""
Intrusion Detector Module
Implements detection logic for common attack patterns.
"""

from time import time
from .shared_state import state

# Detection thresholds (tuned for educational purposes - more sensitive)
PORT_SCAN_THRESHOLD = 5        # Unique ports from same source
PORT_SCAN_WINDOW = 10          # Seconds
SYN_FLOOD_THRESHOLD = 20       # SYN packets to same destination
SYN_FLOOD_WINDOW = 5           # Seconds
TRAFFIC_SPIKE_THRESHOLD = 100  # Packets per second

# Educational descriptions for each attack type
ATTACK_INFO = {
    "port_scan": {
        "name": "Port Scan Detected",
        "severity": "Medium",
        "description": "A port scan is a technique used to identify open ports and services on a target host.",
        "explanation": "The IDS detected multiple connection attempts to different ports from the same source IP in a short time window. Attackers use this to map out which services are running on a target before launching more targeted attacks.",
        "mitigation": "Configure firewalls to limit connection rates, use intrusion prevention systems, and monitor for unusual scanning activity."
    },
    "syn_flood": {
        "name": "SYN Flood Attack Detected",
        "severity": "High",
        "description": "A SYN flood is a denial-of-service attack that exploits the TCP handshake process.",
        "explanation": "The IDS detected an abnormally high number of TCP SYN packets without corresponding ACK responses. This indicates an attempt to exhaust server resources by leaving many half-open connections.",
        "mitigation": "Enable SYN cookies, configure connection timeouts, use rate limiting, and deploy DDoS protection services."
    },
    "traffic_spike": {
        "name": "Abnormal Traffic Spike",
        "severity": "Low",
        "description": "An unusual increase in network traffic volume was detected.",
        "explanation": "The traffic rate exceeded the normal baseline. This could indicate legitimate high usage, but may also signal the beginning of a DDoS attack or data exfiltration.",
        "mitigation": "Investigate the traffic source, check for malware, and consider implementing bandwidth throttling."
    },
    "icmp_flood": {
        "name": "ICMP Flood Detected",
        "severity": "Medium",
        "description": "An ICMP flood (ping flood) sends overwhelming ICMP echo requests to a target.",
        "explanation": "The IDS detected a high volume of ICMP packets. While ping is a legitimate diagnostic tool, excessive ICMP traffic can be used to overwhelm network resources.",
        "mitigation": "Rate-limit ICMP traffic at the firewall, configure routers to drop excessive ping requests."
    }
}


def analyze_packet(packet_info):
    """
    Analyze a packet for intrusion patterns.
    Returns True if an alert was generated.
    """
    alerts_generated = []
    
    # Port Scan Detection
    if packet_info.get("protocol") == "TCP" and packet_info.get("flags") == "S":
        alert = check_port_scan(packet_info)
        if alert:
            alerts_generated.append(alert)
    
    # SYN Flood Detection
    if packet_info.get("protocol") == "TCP" and packet_info.get("flags") == "S":
        alert = check_syn_flood(packet_info)
        if alert:
            alerts_generated.append(alert)
    
    # ICMP Flood Detection
    if packet_info.get("protocol") == "ICMP":
        alert = check_icmp_flood(packet_info)
        if alert:
            alerts_generated.append(alert)
    
    return alerts_generated


def check_port_scan(packet_info):
    """Detect port scanning activity."""
    src_ip = packet_info.get("src_ip", "unknown")
    dst_port = packet_info.get("dst_port", 0)
    now = time()
    
    if src_ip not in state.port_scan_tracker:
        state.port_scan_tracker[src_ip] = {
            "ports": set(),
            "first_seen": now,
            "alerted": False
        }
    
    tracker = state.port_scan_tracker[src_ip]
    
    # Reset if window expired
    if now - tracker["first_seen"] > PORT_SCAN_WINDOW:
        tracker["ports"] = set()
        tracker["first_seen"] = now
        tracker["alerted"] = False
    
    tracker["ports"].add(dst_port)
    
    # Check threshold
    if len(tracker["ports"]) >= PORT_SCAN_THRESHOLD and not tracker["alerted"]:
        tracker["alerted"] = True
        info = ATTACK_INFO["port_scan"]
        alert = {
            "type": "port_scan",
            "name": info["name"],
            "severity": info["severity"],
            "description": info["description"],
            "explanation": info["explanation"],
            "mitigation": info["mitigation"],
            "details": f"Source IP {src_ip} scanned {len(tracker['ports'])} unique ports in {PORT_SCAN_WINDOW} seconds.",
            "source_ip": src_ip,
            "ports_scanned": list(tracker["ports"])[:10]  # Limit for display
        }
        state.add_alert(alert)
        return alert
    
    return None


def check_syn_flood(packet_info):
    """Detect SYN flood attacks."""
    dst_ip = packet_info.get("dst_ip", "unknown")
    now = time()
    
    if dst_ip not in state.syn_flood_tracker:
        state.syn_flood_tracker[dst_ip] = {
            "count": 0,
            "first_seen": now,
            "alerted": False
        }
    
    tracker = state.syn_flood_tracker[dst_ip]
    
    # Reset if window expired
    if now - tracker["first_seen"] > SYN_FLOOD_WINDOW:
        tracker["count"] = 0
        tracker["first_seen"] = now
        tracker["alerted"] = False
    
    tracker["count"] += 1
    
    # Check threshold
    if tracker["count"] >= SYN_FLOOD_THRESHOLD and not tracker["alerted"]:
        tracker["alerted"] = True
        info = ATTACK_INFO["syn_flood"]
        alert = {
            "type": "syn_flood",
            "name": info["name"],
            "severity": info["severity"],
            "description": info["description"],
            "explanation": info["explanation"],
            "mitigation": info["mitigation"],
            "details": f"Target {dst_ip} received {tracker['count']} SYN packets in {SYN_FLOOD_WINDOW} seconds.",
            "target_ip": dst_ip,
            "syn_count": tracker["count"]
        }
        state.add_alert(alert)
        return alert
    
    return None


# ICMP flood tracking
_icmp_tracker = {"count": 0, "first_seen": 0, "alerted": False}
ICMP_FLOOD_THRESHOLD = 30
ICMP_FLOOD_WINDOW = 5

def check_icmp_flood(packet_info):
    """Detect ICMP flood attacks."""
    global _icmp_tracker
    now = time()
    
    # Reset if window expired
    if now - _icmp_tracker["first_seen"] > ICMP_FLOOD_WINDOW:
        _icmp_tracker = {"count": 0, "first_seen": now, "alerted": False}
    
    _icmp_tracker["count"] += 1
    
    if _icmp_tracker["count"] >= ICMP_FLOOD_THRESHOLD and not _icmp_tracker["alerted"]:
        _icmp_tracker["alerted"] = True
        info = ATTACK_INFO["icmp_flood"]
        alert = {
            "type": "icmp_flood",
            "name": info["name"],
            "severity": info["severity"],
            "description": info["description"],
            "explanation": info["explanation"],
            "mitigation": info["mitigation"],
            "details": f"Detected {_icmp_tracker['count']} ICMP packets in {ICMP_FLOOD_WINDOW} seconds.",
            "icmp_count": _icmp_tracker["count"]
        }
        state.add_alert(alert)
        return alert
    
    return None


def check_traffic_spike(pps):
    """Check if traffic rate indicates a spike."""
    if pps > TRAFFIC_SPIKE_THRESHOLD:
        info = ATTACK_INFO["traffic_spike"]
        alert = {
            "type": "traffic_spike",
            "name": info["name"],
            "severity": info["severity"],
            "description": info["description"],
            "explanation": info["explanation"],
            "mitigation": info["mitigation"],
            "details": f"Traffic rate: {pps:.0f} packets/second exceeds threshold of {TRAFFIC_SPIKE_THRESHOLD}.",
            "current_pps": pps
        }
        state.add_alert(alert)
        return alert
    return None
