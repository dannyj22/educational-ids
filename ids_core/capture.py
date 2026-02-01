"""
Traffic Capture Module
Handles live packet capture and traffic simulation.
"""

import threading
import random
from time import sleep, time
from .shared_state import state
from .detector import analyze_packet

# Simulation parameters
SIMULATION_RATE = 0.1  # Seconds between packets in normal mode


class TrafficCapture:
    """Manages traffic capture (live or simulated)."""
    
    def __init__(self):
        self._capture_thread = None
        self._stop_event = threading.Event()
        self._sample_thread = None
    
    def start_simulation(self):
        """Start simulated traffic generation."""
        if state.is_capturing:
            return False
        
        state.is_capturing = True
        state.capture_mode = "simulation"
        self._stop_event.clear()
        
        self._capture_thread = threading.Thread(target=self._simulation_loop, daemon=True)
        self._capture_thread.start()
        
        self._sample_thread = threading.Thread(target=self._sample_loop, daemon=True)
        self._sample_thread.start()
        
        return True
    
    def start_live_capture(self, interface=None):
        """Start live packet capture using Scapy."""
        if state.is_capturing:
            return False
        
        try:
            from scapy.all import sniff, conf
            
            state.is_capturing = True
            state.capture_mode = "live"
            self._stop_event.clear()
            
            self._capture_thread = threading.Thread(
                target=self._live_capture_loop,
                args=(interface,),
                daemon=True
            )
            self._capture_thread.start()
            
            self._sample_thread = threading.Thread(target=self._sample_loop, daemon=True)
            self._sample_thread.start()
            
            return True
        except ImportError:
            return False
        except Exception as e:
            print(f"Live capture error: {e}")
            return False
    
    def stop_capture(self):
        """Stop any active capture."""
        self._stop_event.set()
        state.is_capturing = False
        return True
    
    def simulate_attack(self, attack_type):
        """Generate attack traffic for demonstration."""
        if attack_type == "port_scan":
            self._simulate_port_scan()
        elif attack_type == "syn_flood":
            self._simulate_syn_flood()
        elif attack_type == "icmp_flood":
            self._simulate_icmp_flood()
        elif attack_type == "mixed":
            self._simulate_mixed_traffic()
    
    def _simulation_loop(self):
        """Generate normal simulated traffic."""
        protocols = ["TCP", "UDP", "ICMP", "TCP", "TCP", "UDP"]  # Weighted towards TCP
        
        while not self._stop_event.is_set():
            # Generate a random "normal" packet
            proto = random.choice(protocols)
            packet_info = self._generate_random_packet(proto)
            
            state.record_packet(packet_info)
            analyze_packet(packet_info)
            
            # Variable delay for more realistic traffic
            sleep(SIMULATION_RATE * random.uniform(0.5, 2.0))
    
    def _live_capture_loop(self, interface):
        """Capture live packets using Scapy."""
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP
            
            def packet_callback(pkt):
                if self._stop_event.is_set():
                    return
                
                packet_info = self._parse_scapy_packet(pkt)
                if packet_info:
                    state.record_packet(packet_info)
                    analyze_packet(packet_info)
            
            sniff(
                iface=interface,
                prn=packet_callback,
                store=False,
                stop_filter=lambda x: self._stop_event.is_set()
            )
        except Exception as e:
            print(f"Live capture error: {e}")
            state.is_capturing = False
    
    def _sample_loop(self):
        """Periodically sample traffic for charts."""
        while not self._stop_event.is_set():
            sleep(1)
            state.sample_traffic()
    
    def _parse_scapy_packet(self, pkt):
        """Parse a Scapy packet into our format."""
        try:
            from scapy.all import IP, TCP, UDP, ICMP
            
            if not pkt.haslayer(IP):
                return None
            
            ip_layer = pkt[IP]
            
            packet_info = {
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "size": len(pkt),
                "timestamp": time()
            }
            
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                packet_info["protocol"] = "TCP"
                packet_info["src_port"] = tcp.sport
                packet_info["dst_port"] = tcp.dport
                packet_info["flags"] = str(tcp.flags)
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                packet_info["protocol"] = "UDP"
                packet_info["src_port"] = udp.sport
                packet_info["dst_port"] = udp.dport
            elif pkt.haslayer(ICMP):
                packet_info["protocol"] = "ICMP"
                packet_info["icmp_type"] = pkt[ICMP].type
            else:
                packet_info["protocol"] = "Other"
            
            return packet_info
        except Exception as e:
            return None
    
    def _generate_random_packet(self, protocol):
        """Generate a random simulated packet."""
        src_ips = ["192.168.1.100", "192.168.1.101", "10.0.0.50", "172.16.0.25"]
        dst_ips = ["8.8.8.8", "1.1.1.1", "192.168.1.1", "93.184.216.34"]
        common_ports = [80, 443, 22, 53, 8080, 3000, 5000]
        
        packet = {
            "src_ip": random.choice(src_ips),
            "dst_ip": random.choice(dst_ips),
            "size": random.randint(64, 1500),
            "timestamp": time(),
            "protocol": protocol
        }
        
        if protocol == "TCP":
            packet["src_port"] = random.randint(49152, 65535)
            packet["dst_port"] = random.choice(common_ports)
            packet["flags"] = random.choice(["S", "SA", "A", "PA", "FA"])
        elif protocol == "UDP":
            packet["src_port"] = random.randint(49152, 65535)
            packet["dst_port"] = random.choice([53, 123, 161, 67])
        elif protocol == "ICMP":
            packet["icmp_type"] = random.choice([0, 8])  # Echo reply/request
        
        return packet
    
    def _simulate_port_scan(self):
        """Simulate a port scan attack."""
        attacker_ip = "10.66.66.66"
        target_ip = "192.168.1.1"
        
        # Scan multiple ports rapidly
        for port in range(20, 30):
            if self._stop_event.is_set():
                break
            
            packet = {
                "src_ip": attacker_ip,
                "dst_ip": target_ip,
                "src_port": random.randint(49152, 65535),
                "dst_port": port,
                "size": 64,
                "timestamp": time(),
                "protocol": "TCP",
                "flags": "S"
            }
            state.record_packet(packet)
            analyze_packet(packet)
            sleep(0.05)
    
    def _simulate_syn_flood(self):
        """Simulate a SYN flood attack."""
        target_ip = "192.168.1.1"
        
        # Send many SYN packets rapidly
        for _ in range(30):
            if self._stop_event.is_set():
                break
            
            packet = {
                "src_ip": f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                "dst_ip": target_ip,
                "src_port": random.randint(49152, 65535),
                "dst_port": 80,
                "size": 64,
                "timestamp": time(),
                "protocol": "TCP",
                "flags": "S"
            }
            state.record_packet(packet)
            analyze_packet(packet)
            sleep(0.02)
    
    def _simulate_icmp_flood(self):
        """Simulate an ICMP flood attack."""
        target_ip = "192.168.1.1"
        
        for _ in range(40):
            if self._stop_event.is_set():
                break
            
            packet = {
                "src_ip": "10.66.66.66",
                "dst_ip": target_ip,
                "size": 1024,
                "timestamp": time(),
                "protocol": "ICMP",
                "icmp_type": 8
            }
            state.record_packet(packet)
            analyze_packet(packet)
            sleep(0.02)
    
    def _simulate_mixed_traffic(self):
        """Simulate mixed normal and suspicious traffic."""
        for _ in range(50):
            if self._stop_event.is_set():
                break
            
            proto = random.choice(["TCP", "UDP", "ICMP", "TCP"])
            packet = self._generate_random_packet(proto)
            state.record_packet(packet)
            analyze_packet(packet)
            sleep(0.05)


# Global capture instance
capture = TrafficCapture()
