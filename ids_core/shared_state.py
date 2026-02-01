"""
Shared State Module
Thread-safe data structures for traffic stats and alerts.
"""

import threading
from collections import deque
from time import time

class SharedState:
    """Thread-safe container for IDS statistics and alerts."""
    
    def __init__(self, max_packets=100, max_alerts=50):
        self._lock = threading.Lock()
        
        # Traffic statistics
        self.packet_count = 0
        self.byte_count = 0
        self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
        
        # Time-series data for charts (last 60 data points)
        self.traffic_history = deque(maxlen=60)
        self.last_sample_time = time()
        self.packets_since_last_sample = 0
        self.bytes_since_last_sample = 0
        
        # Recent packets log
        self.recent_packets = deque(maxlen=max_packets)
        
        # Alerts
        self.alerts = deque(maxlen=max_alerts)
        
        # Capture state
        self.is_capturing = False
        self.capture_mode = "simulation"  # "live" or "simulation"
        
        # Detection state tracking
        self.port_scan_tracker = {}  # {src_ip: {ports: set(), first_seen: timestamp}}
        self.syn_flood_tracker = {}  # {dst_ip: {count: int, first_seen: timestamp}}
        
    def record_packet(self, packet_info):
        """Record a packet's stats thread-safely."""
        with self._lock:
            self.packet_count += 1
            self.byte_count += packet_info.get("size", 0)
            self.packets_since_last_sample += 1
            self.bytes_since_last_sample += packet_info.get("size", 0)
            
            proto = packet_info.get("protocol", "Other")
            if proto in self.protocol_counts:
                self.protocol_counts[proto] += 1
            else:
                self.protocol_counts["Other"] += 1
                
            self.recent_packets.append(packet_info)
    
    def sample_traffic(self):
        """Take a time sample for the traffic chart."""
        with self._lock:
            now = time()
            elapsed = now - self.last_sample_time
            if elapsed > 0:
                pps = self.packets_since_last_sample / elapsed
                bps = self.bytes_since_last_sample / elapsed
            else:
                pps = bps = 0
            
            self.traffic_history.append({
                "timestamp": now,
                "pps": round(pps, 2),
                "bps": round(bps, 2)
            })
            
            self.packets_since_last_sample = 0
            self.bytes_since_last_sample = 0
            self.last_sample_time = now
    
    def add_alert(self, alert):
        """Add an alert thread-safely."""
        with self._lock:
            alert["id"] = len(self.alerts) + 1
            alert["timestamp"] = time()
            self.alerts.append(alert)
    
    def get_stats(self):
        """Get current statistics."""
        with self._lock:
            return {
                "packet_count": self.packet_count,
                "byte_count": self.byte_count,
                "protocol_counts": dict(self.protocol_counts),
                "traffic_history": list(self.traffic_history),
                "is_capturing": self.is_capturing,
                "capture_mode": self.capture_mode
            }
    
    def get_alerts(self, since_id=0):
        """Get alerts since a given ID."""
        with self._lock:
            return [a for a in self.alerts if a["id"] > since_id]
    
    def get_recent_packets(self, count=20):
        """Get recent packets."""
        with self._lock:
            return list(self.recent_packets)[-count:]
    
    def reset(self):
        """Reset all statistics."""
        with self._lock:
            self.packet_count = 0
            self.byte_count = 0
            self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
            self.traffic_history.clear()
            self.recent_packets.clear()
            self.alerts.clear()
            self.port_scan_tracker.clear()
            self.syn_flood_tracker.clear()
            self.last_sample_time = time()
            self.packets_since_last_sample = 0
            self.bytes_since_last_sample = 0


# Global shared state instance
state = SharedState()
