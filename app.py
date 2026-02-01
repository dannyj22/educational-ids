"""
Educational IDS - Flask Application
Main server providing API endpoints and serving the dashboard.
"""

from flask import Flask, render_template, jsonify, request
from ids_core.shared_state import state
from ids_core.capture import capture

app = Flask(__name__)


# ============================================================================
# Web Routes
# ============================================================================

@app.route("/")
def index():
    """Serve the main dashboard."""
    return render_template("index.html")


# ============================================================================
# API Endpoints
# ============================================================================

@app.route("/api/stats")
def get_stats():
    """Get current traffic statistics."""
    return jsonify(state.get_stats())


@app.route("/api/alerts")
def get_alerts():
    """Get recent alerts."""
    since_id = request.args.get("since", 0, type=int)
    alerts = state.get_alerts(since_id)
    return jsonify({"alerts": alerts})


@app.route("/api/packets")
def get_packets():
    """Get recent packets."""
    count = request.args.get("count", 20, type=int)
    packets = state.get_recent_packets(count)
    return jsonify({"packets": packets})


@app.route("/api/control/start", methods=["POST"])
def start_capture():
    """Start traffic capture."""
    mode = request.json.get("mode", "simulation") if request.json else "simulation"
    
    if mode == "live":
        interface = request.json.get("interface") if request.json else None
        success = capture.start_live_capture(interface)
        if not success:
            return jsonify({
                "success": False,
                "message": "Live capture failed. Make sure Scapy and Npcap are installed, or try Simulation mode."
            })
    else:
        success = capture.start_simulation()
    
    return jsonify({
        "success": success,
        "mode": mode,
        "message": f"Started {mode} capture" if success else "Capture already running"
    })


@app.route("/api/control/stop", methods=["POST"])
def stop_capture():
    """Stop traffic capture."""
    capture.stop_capture()
    return jsonify({"success": True, "message": "Capture stopped"})


@app.route("/api/control/reset", methods=["POST"])
def reset_stats():
    """Reset all statistics and alerts."""
    state.reset()
    return jsonify({"success": True, "message": "Statistics reset"})


@app.route("/api/simulate/<attack_type>", methods=["POST"])
def simulate_attack(attack_type):
    """Trigger a specific attack simulation."""
    valid_attacks = ["port_scan", "syn_flood", "icmp_flood", "mixed"]
    
    if attack_type not in valid_attacks:
        return jsonify({
            "success": False,
            "message": f"Unknown attack type. Valid types: {', '.join(valid_attacks)}"
        }), 400
    
    capture.simulate_attack(attack_type)
    return jsonify({
        "success": True,
        "message": f"Simulating {attack_type.replace('_', ' ')} attack..."
    })


@app.route("/api/info")
def get_system_info():
    """Get system information and available attack types."""
    return jsonify({
        "name": "Educational IDS",
        "version": "1.0.0",
        "description": "An educational intrusion detection and network traffic analysis system",
        "attack_types": [
            {
                "id": "port_scan",
                "name": "Port Scan",
                "description": "Simulates an attacker scanning multiple ports to discover services."
            },
            {
                "id": "syn_flood",
                "name": "SYN Flood",
                "description": "Simulates a denial-of-service attack using TCP SYN packets."
            },
            {
                "id": "icmp_flood",
                "name": "ICMP Flood",
                "description": "Simulates a ping flood attack using ICMP echo requests."
            },
            {
                "id": "mixed",
                "name": "Mixed Traffic",
                "description": "Generates mixed normal and potentially suspicious traffic."
            }
        ]
    })


# ============================================================================
# Run Server
# ============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("  Educational Intrusion Detection System")
    print("  Open http://127.0.0.1:5000 in your browser")
    print("=" * 60)
    app.run(debug=True, host="0.0.0.0", port=5000, threaded=True)
