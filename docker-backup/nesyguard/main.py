#!/usr/bin/env python3
"""
NeSyGUARD - Real-time ML Intrusion Detection System
Instant predictions with <10ms inference
"""

import os
import time
import pickle
import threading
import subprocess
import numpy as np
from datetime import datetime

from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO
from flask_cors import CORS
from scapy.all import sniff, IP, TCP, UDP, ICMP

# ═══════════════════════════════════════════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════════════════════════════════════════

CONFIG = {
    'interface': 'eth0',
    'model_path': '/app/models/nesyguard_model.pkl',
    'dashboard_port': 8888,
    'predict_every': 2,  # Her 5 pakette predict
}

app = Flask(__name__)
app.config['SECRET_KEY'] = 'nesyguard'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# ═══════════════════════════════════════════════════════════════════════════
# STATE
# ═══════════════════════════════════════════════════════════════════════════

class State:
    def __init__(self):
        self.packets_captured = 0
        self.packets_analyzed = 0
        self.alerts = []
        self.recent_packets = []
        self.flows = {}
        self.ml_predictions = 0
        self.benign_count = 0
        self.start_time = datetime.now()
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.feature_names = None
        self.mitre_mapping = None

state = State()

# ═══════════════════════════════════════════════════════════════════════════
# FLOW
# ═══════════════════════════════════════════════════════════════════════════

class Flow:
    def __init__(self, src_ip, dst_ip, src_port, dst_port, proto):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.proto = proto
        self.start = time.time()
        self.last = time.time()
        self.count = 0
        self.last_label = None
        
        self.fwd_pkts = 0
        self.bwd_pkts = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.fwd_sizes = []
        self.bwd_sizes = []
        self.fwd_iats = []
        self.bwd_iats = []
        self.last_fwd = None
        self.last_bwd = None
        self.syn = 0
        self.ack = 0
        self.fin = 0
        self.rst = 0
        self.psh = 0
        self.fwd_hdrs = []
        self.bwd_hdrs = []
    
    def add(self, size, fwd, flags='', hdr=20):
        now = time.time()
        self.last = now
        self.count += 1
        
        if fwd:
            self.fwd_pkts += 1
            self.fwd_bytes += size
            self.fwd_sizes.append(size)
            self.fwd_hdrs.append(hdr)
            if self.last_fwd: self.fwd_iats.append(now - self.last_fwd)
            self.last_fwd = now
        else:
            self.bwd_pkts += 1
            self.bwd_bytes += size
            self.bwd_sizes.append(size)
            self.bwd_hdrs.append(hdr)
            if self.last_bwd: self.bwd_iats.append(now - self.last_bwd)
            self.last_bwd = now
        
        if 'S' in flags: self.syn += 1
        if 'A' in flags: self.ack += 1
        if 'F' in flags: self.fin += 1
        if 'R' in flags: self.rst += 1
        if 'P' in flags: self.psh += 1
    
    def features(self):
        dur = max(self.last - self.start, 0.001)
        total_pkts = self.fwd_pkts + self.bwd_pkts
        total_bytes = self.fwd_bytes + self.bwd_bytes
        
        def mean(l): return np.mean(l) if l else 0
        def std(l): return np.std(l) if len(l) > 1 else 0
        def mx(l): return max(l) if l else 0
        def mn(l): return min(l) if l else 0
        
        all_sizes = self.fwd_sizes + self.bwd_sizes
        all_iats = self.fwd_iats + self.bwd_iats
        
        return {
            'Destination Port': self.dst_port or 0,
            'Flow Duration': dur * 1e6,
            'Total Fwd Packets': self.fwd_pkts,
            'Total Backward Packets': self.bwd_pkts,
            'Total Length of Fwd Packets': self.fwd_bytes,
            'Total Length of Bwd Packets': self.bwd_bytes,
            'Fwd Packet Length Max': mx(self.fwd_sizes),
            'Fwd Packet Length Min': mn(self.fwd_sizes) if self.fwd_sizes else 0,
            'Fwd Packet Length Mean': mean(self.fwd_sizes),
            'Fwd Packet Length Std': std(self.fwd_sizes),
            'Bwd Packet Length Max': mx(self.bwd_sizes),
            'Bwd Packet Length Min': mn(self.bwd_sizes) if self.bwd_sizes else 0,
            'Bwd Packet Length Mean': mean(self.bwd_sizes),
            'Bwd Packet Length Std': std(self.bwd_sizes),
            'Flow Bytes/s': total_bytes / dur,
            'Flow Packets/s': total_pkts / dur,
            'Flow IAT Mean': mean(all_iats) * 1e6,
            'Flow IAT Std': std(all_iats) * 1e6,
            'Flow IAT Max': mx(all_iats) * 1e6,
            'Flow IAT Min': mn(all_iats) * 1e6 if all_iats else 0,
            'Fwd IAT Total': sum(self.fwd_iats) * 1e6,
            'Fwd IAT Mean': mean(self.fwd_iats) * 1e6,
            'Fwd IAT Std': std(self.fwd_iats) * 1e6,
            'Fwd IAT Max': mx(self.fwd_iats) * 1e6,
            'Fwd IAT Min': mn(self.fwd_iats) * 1e6 if self.fwd_iats else 0,
            'Bwd IAT Total': sum(self.bwd_iats) * 1e6,
            'Bwd IAT Mean': mean(self.bwd_iats) * 1e6,
            'Bwd IAT Std': std(self.bwd_iats) * 1e6,
            'Bwd IAT Max': mx(self.bwd_iats) * 1e6,
            'Bwd IAT Min': mn(self.bwd_iats) * 1e6 if self.bwd_iats else 0,
            'Fwd PSH Flags': self.psh, 'Bwd PSH Flags': 0,
            'Fwd URG Flags': 0, 'Bwd URG Flags': 0,
            'Fwd Header Length': sum(self.fwd_hdrs),
            'Bwd Header Length': sum(self.bwd_hdrs),
            'Fwd Packets/s': self.fwd_pkts / dur,
            'Bwd Packets/s': self.bwd_pkts / dur,
            'Min Packet Length': mn(all_sizes) if all_sizes else 0,
            'Max Packet Length': mx(all_sizes),
            'Packet Length Mean': mean(all_sizes),
            'Packet Length Std': std(all_sizes),
            'Packet Length Variance': std(all_sizes) ** 2,
            'FIN Flag Count': self.fin,
            'SYN Flag Count': self.syn,
            'RST Flag Count': self.rst,
            'PSH Flag Count': self.psh,
            'ACK Flag Count': self.ack,
            'URG Flag Count': 0, 'CWE Flag Count': 0, 'ECE Flag Count': 0,
            'Down/Up Ratio': self.bwd_pkts / self.fwd_pkts if self.fwd_pkts else 0,
            'Average Packet Size': total_bytes / total_pkts if total_pkts else 0,
            'Avg Fwd Segment Size': self.fwd_bytes / self.fwd_pkts if self.fwd_pkts else 0,
            'Avg Bwd Segment Size': self.bwd_bytes / self.bwd_pkts if self.bwd_pkts else 0,
            'Fwd Header Length.1': sum(self.fwd_hdrs),
            'Fwd Avg Bytes/Bulk': 0, 'Fwd Avg Packets/Bulk': 0, 'Fwd Avg Bulk Rate': 0,
            'Bwd Avg Bytes/Bulk': 0, 'Bwd Avg Packets/Bulk': 0, 'Bwd Avg Bulk Rate': 0,
            'Subflow Fwd Packets': self.fwd_pkts, 'Subflow Fwd Bytes': self.fwd_bytes,
            'Subflow Bwd Packets': self.bwd_pkts, 'Subflow Bwd Bytes': self.bwd_bytes,
            'Init_Win_bytes_forward': 8192, 'Init_Win_bytes_backward': 8192,
            'act_data_pkt_fwd': self.fwd_pkts,
            'min_seg_size_forward': mn(self.fwd_sizes) if self.fwd_sizes else 0,
            'Active Mean': dur * 1e6 / 2, 'Active Std': 0,
            'Active Max': dur * 1e6, 'Active Min': 0,
            'Idle Mean': 0, 'Idle Std': 0, 'Idle Max': 0, 'Idle Min': 0,
        }

# ═══════════════════════════════════════════════════════════════════════════
# MODEL
# ═══════════════════════════════════════════════════════════════════════════

def load_model():
    if not os.path.exists(CONFIG['model_path']):
        print(f"❌ Model not found")
        return False
    try:
        with open(CONFIG['model_path'], 'rb') as f:
            pkg = pickle.load(f)
        state.model = pkg['model']
        state.model.n_jobs = 1
        state.scaler = pkg['scaler']
        state.label_encoder = pkg['label_encoder']
        state.feature_names = pkg['feature_names']
        state.mitre_mapping = pkg['mitre_mapping']
        print(f"✅ Model: {pkg['model_type']} | Classes: {list(state.label_encoder.classes_)}")
        return True
    except Exception as e:
        print(f"❌ Load error: {e}")
        return False

def predict(flow):
    if not state.model:
        return None
    try:
        t0 = time.time()
        feat = flow.features()
        X = np.array([feat.get(f, 0) for f in state.feature_names]).reshape(1, -1)
        X = state.scaler.transform(X)
        pred = state.model.predict(X)[0]
        prob = state.model.predict_proba(X)[0]
        label = state.label_encoder.inverse_transform([pred])[0]
        ms = (time.time() - t0) * 1000
        state.ml_predictions += 1
        return {'label': label, 'conf': max(prob), 'ms': ms}
    except:
        return None

# ═══════════════════════════════════════════════════════════════════════════
# PACKET PROCESSING
# ═══════════════════════════════════════════════════════════════════════════

def flow_key(src, dst, sp, dp, proto):
    if (src, sp) < (dst, dp):
        return f"{src}:{sp}-{dst}:{dp}-{proto}"
    return f"{dst}:{dp}-{src}:{sp}-{proto}"

def process(pkt):
    state.packets_captured += 1
    if IP not in pkt:
        return
    
    info = {
        'timestamp': datetime.now().isoformat(),
        'src_ip': pkt[IP].src,
        'dst_ip': pkt[IP].dst,
        'src_port': None,
        'dst_port': None,
        'protocol': 'IP',
        'flags': '',
        'size': len(pkt),
    }
    
    hdr = 20
    if TCP in pkt:
        info['src_port'] = pkt[TCP].sport
        info['dst_port'] = pkt[TCP].dport
        info['protocol'] = 'TCP'
        hdr = pkt[TCP].dataofs * 4 if hasattr(pkt[TCP], 'dataofs') else 20
        f = pkt[TCP].flags
        fs = ''
        if f & 0x02: fs += 'S'
        if f & 0x10: fs += 'A'
        if f & 0x01: fs += 'F'
        if f & 0x04: fs += 'R'
        if f & 0x08: fs += 'P'
        info['flags'] = fs
    elif UDP in pkt:
        info['src_port'] = pkt[UDP].sport
        info['dst_port'] = pkt[UDP].dport
        info['protocol'] = 'UDP'
        hdr = 8
    elif ICMP in pkt:
        info['protocol'] = 'ICMP'
    
    if info['dst_port'] == CONFIG['dashboard_port'] or info['src_port'] == CONFIG['dashboard_port']:
        return
    
    state.packets_analyzed += 1
    state.recent_packets.append(info)
    if len(state.recent_packets) > 100:
        state.recent_packets.pop(0)
    
    if info['src_port'] and info['dst_port']:
        fk = flow_key(info['src_ip'], info['dst_ip'], info['src_port'], info['dst_port'], info['protocol'])
        
        if fk not in state.flows:
            state.flows[fk] = Flow(info['src_ip'], info['dst_ip'], info['src_port'], info['dst_port'], info['protocol'])
        
        fl = state.flows[fk]
        fwd = info['src_ip'] == fl.src_ip
        fl.add(info['size'], fwd, info['flags'], hdr)
        
        # REAL-TIME ML - Her 5 pakette
        if fl.count >= 2 and fl.count % CONFIG['predict_every'] == 0:
            res = predict(fl)
            
            if res and res['label'] != 'BENIGN':
                if fl.last_label == res['label']:
                    return
                fl.last_label = res['label']
                
                mitre = state.mitre_mapping.get(res['label'], {
                    'tactic': 'Unknown', 'technique_id': 'T0000', 'technique_name': res['label']
                })
                
                alert = {
                    'id': len(state.alerts) + 1,
                    'timestamp': datetime.now().isoformat(),
                    'type': res['label'],
                    'src_ip': fl.src_ip,
                    'dst_ip': fl.dst_ip,
                    'dst_port': fl.dst_port,
                    'confidence': res['conf'],
                    'details': f"ML: {fl.count} pkts, {res['ms']:.1f}ms",
                    'method': 'ml',
                    'mitre': mitre,
                }
                
                state.alerts.append(alert)
                print(f"🧠 {res['label']} | {fl.src_ip}→{fl.dst_ip}:{fl.dst_port} | {res['conf']:.0%} | {res['ms']:.1f}ms")
                socketio.emit('new_alert', alert)
            
            elif res and res['label'] == 'BENIGN':
                state.benign_count += 1

def capture():
    print(f"📡 Capturing on {CONFIG['interface']}...")
    sniff(iface=CONFIG['interface'], prn=process, store=False, filter='ip')

def cleanup():
    while True:
        time.sleep(60)
        now = time.time()
        old = [k for k, v in state.flows.items() if now - v.last > 120]
        for k in old:
            del state.flows[k]

# ═══════════════════════════════════════════════════════════════════════════
# ROUTES
# ═══════════════════════════════════════════════════════════════════════════

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/stats')
def stats():
    return jsonify({
        'packets_captured': state.packets_captured,
        'packets_analyzed': state.packets_analyzed,
        'total_alerts': len(state.alerts),
        'uptime_seconds': int((datetime.now() - state.start_time).total_seconds()),
        'ml_predictions': state.ml_predictions,
        'benign_flows': state.benign_count,
        'active_flows': len(state.flows),
    })

@app.route('/api/alerts')
def alerts():
    return jsonify(state.alerts[-50:])

@app.route('/api/packets')
def packets():
    return jsonify(state.recent_packets[-20:])

@app.route('/api/attack/<t>')
def attack(t):
    cmds = {
        'portscan': 'nmap -sT -p 1-100 172.20.0.30 2>/dev/null',
        'bruteforce': 'for i in $(seq 1 30); do nc -zv 172.20.0.20 2222 2>&1; sleep 0.02; done',
        'webscan': 'nmap -sT -p 80-100,443,8080 172.20.0.30 2>/dev/null',
        'dos': 'for i in $(seq 1 200); do nc -zv 172.20.0.30 80 2>&1; done',
        'exfiltration': 'for i in $(seq 1 100); do curl -s http://172.20.0.30 >/dev/null 2>&1; done'
    }
    if t not in cmds:
        return jsonify({'error': 'Unknown'}), 400
    subprocess.Popen(cmds[t], shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return jsonify({'status': 'started', 'attack': t})

@app.route('/api/reset')
def reset():
    state.flows.clear()
    state.alerts.clear()
    state.ml_predictions = 0
    state.benign_count = 0
    return jsonify({'status': 'reset'})

@socketio.on('connect')
def on_connect():
    print("🔗 Dashboard connected")

@socketio.on('disconnect')  
def on_disconnect():
    print("🔌 Dashboard disconnected")

# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

def main():
    print("=" * 60)
    print("🛡️  NeSyGUARD - Real-time ML Intrusion Detection")
    print("=" * 60)
    print("🧠 ML: Random Forest (67 features)")
    print("⚡ Real-time: Predict every 5 packets")
    print("🎯 Inference: <10ms")
    print("=" * 60)
    
    load_model()
    
    print(f"\n🌐 http://localhost:{CONFIG['dashboard_port']}\n")
    
    import sys
    sys.stdout.flush()
    
    threading.Thread(target=capture, daemon=True).start()
    threading.Thread(target=cleanup, daemon=True).start()
    
    time.sleep(1)
    socketio.run(app, host='0.0.0.0', port=CONFIG['dashboard_port'], 
                 debug=False, use_reloader=False, allow_unsafe_werkzeug=True)

if __name__ == '__main__':
    main()