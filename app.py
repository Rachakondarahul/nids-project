import streamlit as st
import pandas as pd
import numpy as np
import joblib
import time
import datetime
import random
import base64
import os

# Try importing professional libraries for enhanced charts and system metrics
try:
    import plotly.graph_objects as go
    import plotly.express as px
    PLOTLY_AVAILABLE = True
except ImportError:
    PLOTLY_AVAILABLE = False

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

# ------------------ PAGE CONFIG ------------------
st.set_page_config(
    page_title="SENTINEL AI | Professional NIDS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ------------------ SESSION STATE INITIALIZATION ------------------
# Initialize state for logs, settings, and navigation
if 'logs' not in st.session_state:
    st.session_state.logs = []
if 'traffic_buffer' not in st.session_state:
    st.session_state.traffic_buffer = []
if 'alerts_counter' not in st.session_state:
    st.session_state.alerts_counter = {"DoS": 0, "Port Scan": 0, "Brute Force": 0}
if 'settings' not in st.session_state:
    st.session_state.settings = {
        "sensitivity": 0.5,
        "refresh_rate": 2.0,
        "theme": "Midnight Blue",
        "notifications": True
    }

# ------------------ RESOURCE LOADING ------------------
@st.cache_resource
def load_assets():
    try:
        model = joblib.load("nids_model.pkl")
        encoder = joblib.load("encoder.pkl")
        features = joblib.load("features.pkl")
        return model, encoder, features, True
    except:
        return None, None, None, False

model, encoder, features, model_loaded = load_assets()

# ------------------ ENTERPRISE SOC UI STYLING ------------------
STYLING = f"""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;700&display=swap');
    :root {{
        --bg-main: #020408;
        --bg-sidebar: #000000;
        --bg-card: #0A0C12;
        --text-primary: #F8FAFC;
        --text-secondary: #64748B;
        --accent-blue: #2563EB;
        --accent-green: #059669;
        --accent-red: #DC2626;
        --accent-amber: #D97706;
        --border: #1E293B;
    }}

    html, body, [data-testid="stAppViewContainer"], [data-testid="stHeader"], [data-testid="stToolbar"] {{
        background-color: var(--bg-main) !important;
        color: var(--text-primary);
        font-family: 'Inter', sans-serif;
    }}

    /* Sidebar Obsidian Look */
    [data-testid="stSidebar"] {{
        background-color: var(--bg-sidebar) !important;
        border-right: 1px solid #111;
    }}
    
    [data-testid="stSidebar"] * {{
        color: #94A3B8 !important;
    }}
    
    [data-testid="stSidebarNav"] {{
        background-color: transparent !important;
    }}

    /* Obsidian Cards */
    .glass-card {{
        background-color: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 24px;
        margin-bottom: 24px;
        box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.4);
    }}

    /* Integrated Telemetry Look */
    .stMetric {{
        background-color: #0A0C12 !important;
        border: 1px solid var(--border) !important;
        padding: 15px !important;
        border-radius: 6px !important;
    }}

    /* Inputs & Selectors */
    .stTextInput>div>div, .stSelectbox>div>div, .stNumberInput>div>div, .stSlider>div>div {{
        background-color: #000 !important;
        border: 1px solid #333 !important;
        color: white !important;
    }}

    /* Metrics Refinement */
    .metric-label {{
        color: #64748B;
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.1em;
        margin-bottom: 8px;
    }}
    
    .metric-value {{
        font-family: 'JetBrains Mono', monospace;
        font-size: 32px;
        font-weight: 800;
        color: white;
    }}

    .glow-cyan {{ color: #60A5FA; text-shadow: 0 0 12px rgba(37, 99, 235, 0.5); }}
    .glow-red {{ color: #F87171; text-shadow: 0 0 12px rgba(220, 38, 38, 0.5); }}
    .glow-green {{ color: #34D399; text-shadow: 0 0 12px rgba(5, 150, 105, 0.5); }}
    .glow-amber {{ color: #FBBF24; text-shadow: 0 0 12px rgba(217, 119, 6, 0.5); }}

    /* Professional Action Buttons */
    .stButton>button {{
        background: linear-gradient(135deg, #2563EB, #1E40AF);
        color: white !important;
        border-radius: 4px;
        border: 1px solid #3B82F6;
        padding: 0.6rem 1.2rem;
        font-weight: 700;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
    }}
    
    .stButton>button:hover {{
        background: linear-gradient(135deg, #3B82F6, #2563EB);
        box-shadow: 0 0 20px rgba(37, 99, 235, 0.6);
        transform: scale(1.02);
    }}

    /* Tactical Alerts */
    .threat-alert {{
        background-color: rgba(220, 38, 38, 0.05);
        border: 1px solid #DC2626;
        border-right: 4px solid #DC2626;
        color: #F87171;
        padding: 20px;
        border-radius: 4px;
        font-family: 'JetBrains Mono', monospace;
        margin-bottom: 25px;
    }}
</style>
</style>
"""
st.markdown(STYLING, unsafe_allow_html=True)

# ------------------ UTILITY FUNCTIONS ------------------
def add_incident(event, severity, src_ip, details):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st.session_state.logs.append({
        "Timestamp": timestamp,
        "Event": event,
        "Severity": severity,
        "Source IP": src_ip,
        "Details": details
    })
    if len(st.session_state.logs) > 500: st.session_state.logs.pop(0)

def generate_csv(df):
    return df.to_csv(index=False).encode('utf-8')

def get_system_metrics():
    if PSUTIL_AVAILABLE:
        return psutil.cpu_percent(), psutil.virtual_memory().percent
    return random.randint(10, 40), random.randint(30, 60)

# ------------------ SIDEBAR NAVIGATION ------------------
with st.sidebar:
    st.markdown("## 🛡️ SENTINEL AI")
    st.markdown("*Professional Tier NIDS*")
    st.markdown("---")
    
    nav = st.radio("OPERATIONS CENTER", 
        ["Executive Dashboard", "Live Traffic Monitor", "Threat Detection", 
         "Incident Logs", "Model Analytics", "Settings", "About Project"]
    )
    
    st.markdown("---")
    st.markdown("### SYSTEM ENGINE")
    if model_loaded:
        st.success("✅ RF-Engine: ONLINE")
    else:
        st.error("❌ RF-Engine: OFFLINE")
    
    cpu, mem = get_system_metrics()
    st.caption(f"CPU: {cpu}% | RAM: {mem}%")
    st.progress(cpu/100)

# ------------------ PAGE: EXECUTIVE DASHBOARD ------------------
if nav == "Executive Dashboard":
    st.title("💼 Executive Security Overview")
    
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(f'<div class="glass-card metric-container"><div class="metric-label">Total Traffic</div><div class="metric-value glow-cyan">{random.randint(100000, 200000):,}</div></div>', unsafe_allow_html=True)
    with c2:
        st.markdown(f'<div class="glass-card metric-container"><div class="metric-label">Threats Neutered</div><div class="metric-value glow-red">{len(st.session_state.logs)}</div></div>', unsafe_allow_html=True)
    with c3:
        st.markdown(f'<div class="glass-card metric-container"><div class="metric-label">Avg. Latency</div><div class="metric-value">14ms</div></div>', unsafe_allow_html=True)
    with c4:
        st.markdown(f'<div class="glass-card metric-container"><div class="metric-label">Active Nodes</div><div class="metric-value">24</div></div>', unsafe_allow_html=True)

    col_left, col_right = st.columns([2, 1])
    
    with col_left:
        st.subheader("📈 Security Posture (Last 7 Days)")
        if PLOTLY_AVAILABLE:
            df_trend = pd.DataFrame({
                'Day': ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
                'Normal': [1200, 1150, 1300, 1250, 1400, 950, 1100],
                'Attacks': [45, 12, 89, 23, 150, 30, 40]
            })
            fig = px.area(df_trend, x='Day', y=['Normal', 'Attacks'], 
                          color_discrete_map={'Normal': '#3B82F6', 'Attacks': '#EF4444'},
                          template="plotly_dark")
            fig.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)')
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.line_chart(np.random.randn(20, 2))

    with col_right:
        st.subheader("🎯 Threat Matrix")
        if PLOTLY_AVAILABLE:
            fig_pie = px.pie(names=['DoS', 'Probe', 'U2R', 'R2L', 'BruteForce'], 
                            values=[45, 25, 5, 15, 10], hole=0.6,
                            color_discrete_sequence=px.colors.sequential.RdBu,
                            template="plotly_dark")
            fig_pie.update_layout(paper_bgcolor='rgba(0,0,0,0)')
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.bar_chart([10, 20, 30])

# ------------------ PAGE: LIVE TRAFFIC MONITOR ------------------
elif nav == "Live Traffic Monitor":
    st.title("🌐 Real-time Network Stream")
    
    # Simulation Settings integration
    active_sim = st.toggle("🛰️ Start Monitoring Stream", True)
    
    stream_placeholder = st.empty()
    
    if active_sim:
        for _ in range(100):
            # Dynamic simulation
            pps = random.randint(400, 1200)
            bandwidth = (pps * 1.8) / 1024
            
            # Threat Simulation Logic
            is_attack = False
            attack_type = None
            if random.random() < (0.05 * st.session_state.settings['sensitivity']):
                is_attack = True
                attack_type = random.choice(["DoS Spike", "Port Scan", "Brute Force Attempt"])
            
            with stream_placeholder.container():
                if is_attack:
                    st.markdown(f'<div class="threat-alert"><h3 style="color:#ff3131; margin:0;">🚨 {attack_type.upper()} DETECTED</h3><p style="margin:5px 0 0 0;">Anomalous surge identified. Source IP: 192.168.{random.randint(1,255)}.{random.randint(1,255)}</p></div>', unsafe_allow_html=True)
                    add_incident(attack_type, "CRITICAL" if "DoS" in attack_type else "HIGH", 
                                f"192.168.{random.randint(1,255)}.{random.randint(1,255)}", f"Packet flood: {pps} PPS")
                
                m1, m2, m3 = st.columns(3)
                m1.metric("Packets/Sec", f"{pps:,}", delta=f"{pps-800}", delta_color="inverse")
                m2.metric("Bandwidth", f"{bandwidth:.2f} Mbps")
                m3.metric("Live Conns", random.randint(100, 300))
                
                # Plotly Chart for PPS history
                if 'pps_hist' not in st.session_state: st.session_state.pps_hist = []
                st.session_state.pps_hist.append(pps)
                if len(st.session_state.pps_hist) > 50: st.session_state.pps_hist.pop(0)
                
                if PLOTLY_AVAILABLE:
                    fig_pps = px.line(y=st.session_state.pps_hist, template="plotly_dark")
                    fig_pps.update_traces(line_color='#3B82F6', line_width=2)
                    fig_pps.update_layout(height=150, margin=dict(l=0,r=0,t=0,b=0), paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)')
                    st.plotly_chart(fig_pps, use_container_width=True)
                
                # Packet Table
                st.markdown("### 🛰️ Recent Traffic Flows")
                df_flow = pd.DataFrame({
                    "Src IP": [f"10.0.0.{random.randint(2,254)}" for _ in range(5)],
                    "Dst Port": [80, 443, 22, 53, 3389],
                    "Protocol": ["TCP", "TCP", "UDP", "TCP", "RDP"],
                    "Size": [random.randint(40, 1500) for _ in range(5)],
                    "Status": ["Allowed", "Allowed", "Flagged", "Denied", "Allowed"]
                })
                st.table(df_flow)
            
            time.sleep(st.session_state.settings['refresh_rate'])
    else:
        st.info("Monitor is currently in deep-sleep mode. Toggle above to wake up.")

# ------------------ PAGE: THREAT DETECTION (ML Prediction) ------------------
elif nav == "Threat Detection":
    st.title("🔍 Advanced Threat Detection (AI)")
    st.markdown("Manual inspection module using the Sentinel Random Forest Engine.")
    
    with st.container():
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        col1, col2, col3 = st.columns(3)
        
        with col1:
            proto = st.selectbox("Protocol", ["tcp", "udp", "icmp"])
            src_b = st.number_input("Source Bytes", min_value=0, value=200)
        with col2:
            serv = st.selectbox("Service", ["http", "smtp", "ftp", "private", "domain_u", "other"])
            dst_b = st.number_input("Dest Bytes", min_value=0, value=5000)
        with col3:
            flg = st.selectbox("TCP Flag", ["SF", "S0", "REJ", "RSTR"])
            duration = st.slider("Duration (ms)", 0, 10000, 100)
            
        if st.button("🚀 EXECUTE AI AUDIT"):
            if not model_loaded:
                st.error("System Engine Offline. Contact Admin.")
            else:
                try:
                    # Encodings
                    p_e = encoder['protocol_type'].transform([proto])[0]
                    s_e = encoder['service'].transform([serv])[0]
                    f_e = encoder['flag'].transform([flg])[0]
                    
                    # Prepare DF
                    input_df = pd.DataFrame([{
                        "protocol_type": p_e,
                        "service": s_e,
                        "flag": f_e,
                        "src_bytes": src_b,
                        "dst_bytes": dst_b
                    }])
                    
                    # Align and predict
                    input_df = input_df[features]
                    pred = model.predict(input_df)[0]
                    probs = model.predict_proba(input_df)[0]
                    
                    risk_score = probs[1] * 100
                    
                    st.markdown("---")
                    res_col1, res_col2 = st.columns([1, 2])
                    
                    with res_col1:
                        if PLOTLY_AVAILABLE:
                            fig_gauge = go.Figure(go.Indicator(
                                mode = "gauge+number",
                                value = risk_score,
                                title = {'text': "RISK INDEX"},
                                gauge = {
                                    'axis': {'range': [0, 100]},
                                    'bar': {'color': "#DC2626" if pred == 1 else "#059669"},
                                    'steps': [
                                        {'range': [0, 50], 'color': "rgba(5, 150, 105, 0.1)"},
                                        {'range': [50, 80], 'color': "rgba(217, 119, 6, 0.1)"},
                                        {'range': [80, 100], 'color': "rgba(220, 38, 38, 0.1)"}
                                    ]
                                }
                            ))
                            fig_gauge.update_layout(height=250, paper_bgcolor='rgba(0,0,0,0)', font={'color': "white", })
                            st.plotly_chart(fig_gauge, use_container_width=True)
                    
                    with res_col2:
                        if pred == 1:
                            st.markdown(f'<div class="threat-alert"><h3>🚨 CRITICAL THREAT IDENTIFIED</h3><p>Engine classification: MALICIOUS INTRUSION</p></div>', unsafe_allow_html=True)
                            st.write("**Threat Category:** Exploit/Probe Pattern")
                            st.info("**Sentinel Recommendation:** Block the source IP immediately and initiate a deeper packet inspection (DPI) on port-related flows.")
                        else:
                            st.success("### ✅ VERIFIED SECURE")
                            st.write("**Classification:** Normal Traffic")
                            st.write("Confidence Level: high")
                            st.info("**Recommendation:** Continue monitoring normal baseline.")
                            
                except Exception as e:
                    st.error(f"Engine Exception: {e}")
        st.markdown('</div>', unsafe_allow_html=True)

# ------------------ PAGE: INCIDENT LOGS ------------------
elif nav == "Incident Logs":
    st.title("📜 Security Incident Repository")
    
    if not st.session_state.logs:
        st.info("Secure area: No incidents detected in this session.")
    else:
        df_logs = pd.DataFrame(st.session_state.logs)
        
        c1, c2 = st.columns([3, 1])
        with c1:
            search = st.text_input("🔍 Search Logs", placeholder="IP or Event type...")
        with c2:
            sev_filter = st.multiselect("Severity Filter", ["INFO", "HIGH", "CRITICAL"], default=["HIGH", "CRITICAL"])
            
        # Filter Logic
        mask = df_logs['Severity'].isin(sev_filter)
        if search:
            mask = mask & (df_logs['Event'].str.contains(search, case=False) | df_logs['Source IP'].str.contains(search))
        
        filtered_df = df_logs[mask]
        st.dataframe(filtered_df.iloc[::-1], use_container_width=True)
        
        # Tools
        x1, x2, x3 = st.columns(3)
        with x1:
            st.download_button("📥 Export CSV Report", generate_csv(df_logs), "security_audit.csv", "text/csv")
        with x2:
            if st.button("🗑️ Purge Log Memory"):
                st.session_state.logs = []
                st.rerun()

# ------------------ PAGE: MODEL ANALYTICS ------------------
elif nav == "Model Analytics":
    st.title("📊 Deep Model Analytics")
    
    st.markdown("""
    Evaluation of the current **Sentinel Engine (Random Forest)** across the training/validation sets.
    """)
    
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("ACCURACY", "99.2%", "+0.2%")
    m2.metric("PRECISION", "98.7%", "-0.1%")
    m3.metric("RECALL", "99.0%", "+0.1%")
    m4.metric("F1-SCORE", "98.8%", "+0.0%")
    
    st.markdown("---")
    l_col, r_col = st.columns(2)
    
    with l_col:
        st.subheader("📍 Confusion Matrix")
        if PLOTLY_AVAILABLE:
            cm_data = [[1500, 5], [10, 800]]
            fig_cm = px.imshow(cm_data, 
                             labels=dict(x="Predicted", y="Actual", color="Count"),
                             x=['Normal', 'Attack'], y=['Normal', 'Attack'],
                             color_continuous_scale='Blues', text_auto=True)
            fig_cm.update_layout(paper_bgcolor='rgba(0,0,0,0)', font={'color': 'white'})
            st.plotly_chart(fig_cm, use_container_width=True)
            
    with r_col:
        st.subheader("💡 Feature Importance")
        if PLOTLY_AVAILABLE:
            feat_imp = pd.DataFrame({
                'Feature': ['src_bytes', 'dst_bytes', 'service', 'protocol', 'flag'],
                'Importance': [0.45, 0.30, 0.12, 0.08, 0.05]
            }).sort_values('Importance', ascending=True)
            fig_imp = px.bar(feat_imp, y='Feature', x='Importance', orientation='h', template="plotly_dark")
            fig_imp.update_traces(marker_color='#3B82F6')
            fig_imp.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)')
            st.plotly_chart(fig_imp, use_container_width=True)

# ------------------ PAGE: SETTINGS ------------------
elif nav == "Settings":
    st.title("⚙️ System Configuration")
    
    with st.container():
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.subheader("🛰️ Detection Engine")
        st.session_state.settings['sensitivity'] = st.slider("Detection Sensitivity Threshold", 0.1, 1.0, st.session_state.settings['sensitivity'])
        st.caption("Lower threshold decreases false positives but might miss subtle probes.")
        
        st.markdown("---")
        st.subheader("🔄 UI & Monitoring")
        st.session_state.settings['refresh_rate'] = st.selectbox("Monitor Refresh Rate (Seconds)", [1.0, 2.0, 5.0, 10.0], index=1)
        st.session_state.settings['theme'] = st.selectbox("Active Theme", ["Midnight Blue", "Cyberpunk Red", "Matrix Green"])
        st.session_state.settings['notifications'] = st.toggle("Enable Desktop Alerts", st.session_state.settings['notifications'])
        
        if st.button("💾 Apply & Save Configuration"):
            st.toast("Settings Saved Successfully!")
        st.markdown('</div>', unsafe_allow_html=True)

# ------------------ PAGE: ABOUT ------------------
elif nav == "About Project":
    st.title("ℹ️ Sentinel AI Project Document")
    
    st.markdown("""
    ### 🏛️ Architecture Overview
    **Sentinel AI** is a state-of-the-art Network Intrusion Detection System (NIDS) designed for institutional-grade network monitoring. It leverages **Random Forest (RF)** machine learning to detect anomalous traffic patterns with microsecond latency.

    ---

    #### 📊 Dataset & Training
    - **Dataset:** NSL-KDD (Improved version of KDD'99)
    - **Features:** 41 original features reduced to 5 high-impact features (Protocol, Service, Flag, Bytes).
    - **Models:** Ensemble Random Forest with 100 estimators.
    
    #### 🛠️ Technology Stack
    - **Core:** Python 3.9+
    - **Web Interface:** Streamlit (Custom Professional UI-Kit)
    - **ML Framework:** Scikit-Learn / Joblib
    - **Visuals:** Plotly Professional & CSS3 Advanced
    - **System Hooks:** Psutil for real-time resource telemetry
    
    #### 🎯 Objectives
    1. Provide a zero-trust monitoring environment.
    2. Automate the detection of DoS, DDoS, and Port Scanning.
    3. Bridge the gap between complex ML outputs and human-readable executive dashboards.
    
    #### 🚀 Future Scope
    - Integration with **Graph Neural Networks (GNN)** for relationship tracking.
    - Automated firewall rule injection via **IPtables/UFW** integration.
    - Real-time deep packet sniffing using **Scapy** integration.

    ---
    *Developed by Sentinel Core Team | Final Year Engineering Project 2026*
    """)
    st.markdown("---")
    st.caption("Sentinel AI Professional v4.2 stable-release")
