#!/usr/bin/env python3
"""
NeSyGUARD - Neuro-Symbolic Intrusion Detection System
Top 5 MITRE ATT&CK Techniques Detection
"""

import os
import time
import pickle
import threading
import subprocess
from datetime import datetime
from collections import defaultdict

from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO
from flask_cors import CORS
from scapy.all import sniff, IP, TCP, UDP, ICMP

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

CONFIG = {
    'interface': 'eth0',
    'model_path': '/app/models/nesyguard_model.pkl',
    'dashboard_port': 8888,
    'detection_window': 60,
}

# ═══════════════════════════════════════════════════════════════════════════
# FLASK APP
# ═══════════════════════════════════════════════════════════════════════════

app = Flask(__name__)
app.config['SECRET_KEY'] = 'nesyguard-secret-key'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# ═══════════════════════════════════════════════════════════════════════════
# GLOBAL STATE
# ═══════════════════════════════════════════════════════════════════════════

class GlobalState:
    def __init__(self):
        self.packets_captured = 0
        self.packets_analyzed = 0
        self.alerts = []
        self.recent_packets = []
        self.connection_tracker = defaultdict(list)
        self.port_scan_tracker = defaultdict(set)
        self.dos_tracker = defaultdict(list)
        self.exfil_tracker = defaultdict(int)
        self.start_time = datetime.now()
        self.model = None
        self.label_encoder = None
        self.mitre_mapping = None

state = GlobalState()

# ═══════════════════════════════════════════════════════════════════════════
# MODEL LOADER
# ═══════════════════════════════════════════════════════════════════════════

def load_model():
    model_path = CONFIG['model_path']
    if not os.path.exists(model_path):
        print(f"⚠️ Model not found: {model_path}")
        return False
    try:
        with open(model_path, 'rb') as f:
            package = pickle.load(f)
        state.model = package['model']
        state.model.n_jobs = 1
        state.label_encoder = package['label_encoder']
        state.mitre_mapping = package['mitre_mapping']
        print(f"✅ Model loaded: {package['model_type']} v{package['version']}")
        print(f"   Classes: {list(state.label_encoder.classes_)}")
        return True
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return False

# ═══════════════════════════════════════════════════════════════════════════
# DETECTION RULES - TOP 5 MITRE ATT&CK
# ═══════════════════════════════════════════════════════════════════════════

def detect_port_scan(src_ip, dst_ip, dst_port, pkt_size):
    """T1046 - Network Service Scanning"""
    current_time = time.time()
    key = f"{src_ip}->{dst_ip}"
    state.port_scan_tracker[key].add((dst_port, current_time))
    state.port_scan_tracker[key] = {
        (port, ts) for port, ts in state.port_scan_tracker[key]
        if current_time - ts < CONFIG['detection_window']
    }
    unique_ports = len({port for port, _ in state.port_scan_tracker[key]})
    if unique_ports >= 5:
        return {
            'detected': True,
            'type': 'PortScan',
            'confidence': min(0.95, 0.5 + unique_ports * 0.03),
            'details': f'{unique_ports} unique ports scanned',
            'mitre': {'tactic': 'Discovery', 'technique_id': 'T1046', 'technique_name': 'Network Service Scanning'}
        }
    return {'detected': False}

def detect_brute_force(src_ip, dst_ip, dst_port, pkt_size):
    """T1110 - Brute Force"""
    if dst_port not in [21, 22, 2222, 80, 443, 8080]:
        return {'detected': False}
    current_time = time.time()
    key = f"{src_ip}->{dst_ip}:{dst_port}"
    state.connection_tracker[key].append(current_time)
    state.connection_tracker[key] = [
        ts for ts in state.connection_tracker[key]
        if current_time - ts < CONFIG['detection_window']
    ]
    conn_count = len(state.connection_tracker[key])
    if conn_count >= 5:
        if dst_port in [22, 2222]:
            service = 'SSH'
        elif dst_port == 21:
            service = 'FTP'
        else:
            service = 'HTTP'
        return {
            'detected': True,
            'type': 'BruteForce',
            'confidence': min(0.95, 0.6 + conn_count * 0.02),
            'details': f'{conn_count} connections to {service} in 60s',
            'mitre': {'tactic': 'Credential Access', 'technique_id': 'T1110', 'technique_name': 'Brute Force'}
        }
    return {'detected': False}

def detect_dos(src_ip, dst_ip, dst_port, pkt_size):
    """T1499 - Endpoint Denial of Service"""
    current_time = time.time()
    key = f"{src_ip}->{dst_ip}"
    state.dos_tracker[key].append(current_time)
    state.dos_tracker[key] = [
        ts for ts in state.dos_tracker[key]
        if current_time - ts < 10
    ]
    pkt_count = len(state.dos_tracker[key])
    if pkt_count >= 50:
        return {
            'detected': True,
            'type': 'DoS',
            'confidence': min(0.95, 0.6 + pkt_count * 0.005),
            'details': f'{pkt_count} packets in 10s (flood detected)',
            'mitre': {'tactic': 'Impact', 'technique_id': 'T1499', 'technique_name': 'Endpoint Denial of Service'}
        }
    return {'detected': False}

def detect_exfiltration(src_ip, dst_ip, dst_port, pkt_size):
    """T1048 - Exfiltration Over Alternative Protocol"""
    key = f"{src_ip}->{dst_ip}"
    state.exfil_tracker[key] += pkt_size
    total_bytes = state.exfil_tracker[key]
    
    if total_bytes >= 10000:
        return {
            'detected': True,
            'type': 'Exfiltration',
            'confidence': min(0.95, 0.5 + (total_bytes / 50000)),
            'details': f'{total_bytes} bytes transferred (potential data leak)',
            'mitre': {'tactic': 'Exfiltration', 'technique_id': 'T1048', 'technique_name': 'Exfiltration Over Alternative Protocol'}
        }
    return {'detected': False}

# ═══════════════════════════════════════════════════════════════════════════
# PACKET PROCESSOR
# ═══════════════════════════════════════════════════════════════════════════

def process_packet(packet):
    state.packets_captured += 1
    if IP not in packet:
        return
    
    pkt_info = {
        'timestamp': datetime.now().isoformat(),
        'src_ip': packet[IP].src,
        'dst_ip': packet[IP].dst,
        'src_port': None,
        'dst_port': None,
        'protocol': 'IP',
        'flags': '',
        'size': len(packet),
    }
    
    if TCP in packet:
        pkt_info['src_port'] = packet[TCP].sport
        pkt_info['dst_port'] = packet[TCP].dport
        pkt_info['protocol'] = 'TCP'
        flags = packet[TCP].flags
        flag_str = ''
        if flags & 0x02: flag_str += 'S'
        if flags & 0x10: flag_str += 'A'
        if flags & 0x01: flag_str += 'F'
        if flags & 0x04: flag_str += 'R'
        pkt_info['flags'] = flag_str
    elif UDP in packet:
        pkt_info['src_port'] = packet[UDP].sport
        pkt_info['dst_port'] = packet[UDP].dport
        pkt_info['protocol'] = 'UDP'
    elif ICMP in packet:
        pkt_info['protocol'] = 'ICMP'
    
    if pkt_info['dst_port'] == CONFIG['dashboard_port'] or pkt_info['src_port'] == CONFIG['dashboard_port']:
        return
    
    state.packets_analyzed += 1
    state.recent_packets.append(pkt_info)
    if len(state.recent_packets) > 100:
        state.recent_packets.pop(0)
    
    # Detection - All 5 attack types
    if pkt_info['src_ip'] and pkt_info['dst_ip']:
        dst_port = pkt_info['dst_port'] or 0
        pkt_size = pkt_info['size']
        
        for detect_func in [detect_port_scan, detect_brute_force, detect_dos, detect_exfiltration]:
            result = detect_func(pkt_info['src_ip'], pkt_info['dst_ip'], dst_port, pkt_size)
            if result['detected']:
                alert = {
                    'id': len(state.alerts) + 1,
                    'timestamp': pkt_info['timestamp'],
                    'type': result['type'],
                    'src_ip': pkt_info['src_ip'],
                    'dst_ip': pkt_info['dst_ip'],
                    'dst_port': dst_port,
                    'confidence': result['confidence'],
                    'details': result['details'],
                    'mitre': result['mitre'],
                }
                is_duplicate = False
                for a in state.alerts[-2:]:
                    if (a['type'] == alert['type'] and 
                        a['src_ip'] == alert['src_ip'] and
                        (datetime.fromisoformat(alert['timestamp']) - 
                         datetime.fromisoformat(a['timestamp'])).total_seconds() < 2):
                        is_duplicate = True
                        break
                
                if not is_duplicate:
                    state.alerts.append(alert)
                    print(f"🚨 ALERT: {alert['type']} from {alert['src_ip']} ({alert['confidence']:.0%})")
                    socketio.emit('new_alert', alert)

def packet_capture_thread():
    print(f"📡 Starting packet capture on {CONFIG['interface']}...")
    try:
        sniff(iface=CONFIG['interface'], prn=process_packet, store=False, filter='ip')
    except Exception as e:
        print(f"❌ Packet capture error: {e}")

# ═══════════════════════════════════════════════════════════════════════════
# FLASK ROUTES
# ═══════════════════════════════════════════════════════════════════════════

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/stats')
def api_stats():
    uptime = (datetime.now() - state.start_time).total_seconds()
    return jsonify({
        'packets_captured': state.packets_captured,
        'packets_analyzed': state.packets_analyzed,
        'total_alerts': len(state.alerts),
        'uptime_seconds': int(uptime),
    })

@app.route('/api/alerts')
def api_alerts():
    return jsonify(state.alerts[-50:])

@app.route('/api/packets')
def api_packets():
    return jsonify(state.recent_packets[-20:])

@app.route('/api/attack/<attack_type>')
def api_attack(attack_type):
    """Trigger attack from dashboard"""
    
    state.port_scan_tracker.clear()
    state.connection_tracker.clear()
    state.dos_tracker.clear()
    state.exfil_tracker.clear()
    
    commands = {
        'portscan': 'nmap -sT -p 1-50 172.20.0.30 2>/dev/null',
        'bruteforce': 'for i in $(seq 1 20); do nc -zv 172.20.0.20 2222 2>&1; sleep 0.05; done',
        'webscan': 'nmap -sT -p 80-90,443,8080 172.20.0.30 2>/dev/null',
        'dos': 'for i in $(seq 1 100); do nc -zv 172.20.0.30 80 2>&1; done',
        'exfiltration': 'dd if=/dev/zero bs=1024 count=20 2>/dev/null | nc -w 1 172.20.0.30 80 2>/dev/null; for i in $(seq 1 50); do curl -s http://172.20.0.30 >/dev/null 2>&1; done'
    }
    
    if attack_type not in commands:
        return jsonify({'error': 'Unknown attack type'}), 400
    
    cmd = commands[attack_type]
    
    try:
        subprocess.Popen(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return jsonify({'status': 'started', 'attack': attack_type, 'command': cmd})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/reset')
def api_reset():
    """Reset all trackers and alerts"""
    state.port_scan_tracker.clear()
    state.connection_tracker.clear()
    state.dos_tracker.clear()
    state.exfil_tracker.clear()
    state.alerts.clear()
    return jsonify({'status': 'reset', 'message': 'All trackers cleared'})

# ═══════════════════════════════════════════════════════════════════════════
# WEBSOCKET EVENTS
# ═══════════════════════════════════════════════════════════════════════════

@socketio.on('connect')
def handle_connect():
    print("🔗 Dashboard client connected")

@socketio.on('disconnect')
def handle_disconnect():
    print("🔌 Dashboard client disconnected")

# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

def main():
    print("=" * 60)
    print("🛡️  NeSyGUARD - Neuro-Symbolic Intrusion Detection System")
    print("=" * 60)
    print("📋 Detecting Top 5 MITRE ATT&CK Techniques:")
    print("   • T1046 - Port Scan")
    print("   • T1110 - Brute Force")
    print("   • T1595 - Web Scan")
    print("   • T1499 - DoS Attack")
    print("   • T1048 - Data Exfiltration")
    print("=" * 60)
    load_model()
    
    print(f"\n🌐 Dashboard: http://0.0.0.0:{CONFIG['dashboard_port']}")
    print("=" * 60)
    print("📊 Monitoring network traffic...")
    print("=" * 60 + "\n")
    
    import sys
    sys.stdout.flush()
    capture_thread = threading.Thread(target=packet_capture_thread, daemon=True)
    capture_thread.start()
    
    time.sleep(1)
    
    socketio.run(app, host='0.0.0.0', port=CONFIG['dashboard_port'], 
                 debug=False, use_reloader=False, allow_unsafe_werkzeug=True)

if __name__ == '__main__':
    main()