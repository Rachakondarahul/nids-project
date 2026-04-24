import streamlit as st
import joblib
import pandas as pd
import random
import numpy as np
import datetime
import time
import base64

# ------------------ PAGE CONFIG ------------------
st.set_page_config(
    page_title="CyberShield AI | NIDS Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ------------------ SESSION STATE INITIALIZATION ------------------
if 'logs' not in st.session_state:
    st.session_state.logs = []

if 'traffic_history' not in st.session_state:
    st.session_state.traffic_history = pd.DataFrame(columns=['Time', 'PPS', 'Bandwidth', 'Status'])

# ------------------ LOAD RESOURCES ------------------
@st.cache_resource
def load_resources():
    try:
        model = joblib.load("nids_model.pkl")
        encoder = joblib.load("encoder.pkl")
        features = joblib.load("features.pkl")
        return model, encoder, features, True
    except Exception as e:
        return None, None, None, False

model, encoder, features, model_loaded = load_resources()

# ------------------ CUSTOM CSS (AESTHETICS) ------------------
st.markdown("""
<style>
    /* Main Background and Text */
    [data-testid="stAppViewContainer"] {
        background: radial-gradient(circle at top right, #0d1b2a, #010409);
        color: #e6edf3;
    }
    
    [data-testid="stSidebar"] {
        background-color: #0d1117;
        border-right: 1px solid #30363d;
    }

    /* Professional Sidebar */
    .sidebar-title {
        font-size: 24px;
        font-weight: 800;
        color: #58a6ff;
        text-align: center;
        margin-bottom: 20px;
        text-shadow: 0 0 10px rgba(88, 166, 255, 0.4);
    }

    /* Glowing KPI Cards */
    .kpi-card {
        background: rgba(22, 27, 34, 0.7);
        backdrop-filter: blur(10px);
        border: 1px solid #30363d;
        border-radius: 12px;
        padding: 20px;
        text-align: center;
        transition: transform 0.3s ease, box-shadow 0.3s ease;
        margin-bottom: 20px;
    }
    
    .kpi-card:hover {
        transform: translateY(-5px);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.5);
        border-color: #58a6ff;
    }

    .kpi-title {
        font-size: 14px;
        color: #8b949e;
        text-transform: uppercase;
        letter-spacing: 1.2px;
        margin-bottom: 8px;
    }

    .kpi-value {
        font-size: 32px;
        font-weight: 700;
        color: #ffffff;
    }

    .glow-green { color: #39FF14; text-shadow: 0 0 10px rgba(57, 255, 20, 0.5); }
    .glow-red { color: #FF3131; text-shadow: 0 0 10px rgba(255, 49, 49, 0.5); }
    .glow-cyan { color: #00FFFF; text-shadow: 0 0 10px rgba(0, 255, 255, 0.5); }

    /* Alert Banner */
    .alert-banner {
        background-color: rgba(255, 49, 49, 0.1);
        border-left: 5px solid #FF3131;
        padding: 15px;
        border-radius: 4px;
        margin: 20px 0;
        animation: pulse 2s infinite;
    }

    @keyframes pulse {
        0% { opacity: 0.8; }
        50% { opacity: 1; }
        100% { opacity: 0.8; }
    }

    /* Buttons */
    .stButton>button {
        background: linear-gradient(90deg, #1f6feb 0%, #388bfd 100%);
        color: white;
        border: none;
        border-radius: 6px;
        padding: 0.6rem 1.2rem;
        font-weight: 600;
        width: 100%;
        transition: 0.3s;
    }
    
    .stButton>button:hover {
        box-shadow: 0 0 15px rgba(56, 139, 253, 0.6);
        transform: scale(1.02);
    }
</style>
""", unsafe_allow_html=True)

# ------------------ HELPER FUNCTIONS ------------------
def add_log(event_type, details, severity="INFO"):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st.session_state.logs.append({
        "Timestamp": timestamp,
        "Type": event_type,
        "Details": details,
        "Severity": severity
    })
    # Keep only last 100 logs
    if len(st.session_state.logs) > 100:
        st.session_state.logs.pop(0)

def get_csv_download_link(df):
    csv = df.to_csv(index=False)
    b64 = base64.b64encode(csv.encode()).decode()
    href = f'<a href="data:file/csv;base64,{b64}" download="nids_logs_{datetime.datetime.now().strftime("%Y%m%d_%H%M%S")}.csv" style="text-decoration:none;"><button style="background-color: #238636; color: white; border: none; border-radius: 6px; padding: 10px 20px; cursor: pointer; width: 100%;">📥 Export Logs to CSV</button></a>'
    return href

# ------------------ SIDEBAR NAVIGATION ------------------
with st.sidebar:
    st.markdown('<div class="sidebar-title">🛡️ CYBERSHIELD AI</div>', unsafe_allow_html=True)
    page = st.selectbox("OPERATIONS CENTER", 
        ["📊 Dashboard", "🌐 Live Monitor", "🔍 Intrusion Detection", "📜 Attack Logs", "ℹ️ About"],
        index=0
    )
    
    st.markdown("---")
    st.markdown("### SYSTEM STATUS")
    if model_loaded:
        st.success("✅ AI Engine Online")
    else:
        st.error("❌ AI Engine Offline")
    
    st.info(f"Last Scan: {datetime.datetime.now().strftime('%H:%M:%S')}")
    
    if st.button("🛡️ Emergency Lock"):
        add_log("SYSTEM", "Emergency Lockdown Initiated by Admin", "CRITICAL")
        st.warning("⚠️ SYSTEM LOCKDOWN INITIATED")

# ------------------ PAGE: DASHBOARD ------------------
if page == "📊 Dashboard":
    st.title("📊 Security Posture Overview")
    
    # KPI Grid
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-title">Total Connections</div>
            <div class="kpi-value glow-cyan">{random.randint(15000, 25000):,}</div>
        </div>
        """, unsafe_allow_html=True)
        
    with col2:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-title">Threats Blocked</div>
            <div class="kpi-value glow-red">{random.randint(450, 1200)}</div>
        </div>
        """, unsafe_allow_html=True)
        
    with col3:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-title">System Health</div>
            <div class="kpi-value glow-green">98.2%</div>
        </div>
        """, unsafe_allow_html=True)
        
    with col4:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-title">Active Users</div>
            <div class="kpi-value">12</div>
        </div>
        """, unsafe_allow_html=True)

    # Charts
    c1, c2 = st.columns([2, 1])
    
    with c1:
        st.subheader("📈 Attack Trend (Last 24h)")
        chart_data = pd.DataFrame(
            np.random.randn(24, 2),
            columns=['Normal Traffic', 'Attack Attempts']
        ).cumsum()
        st.line_chart(chart_data)
        
    with c2:
        st.subheader("🎯 Traffic Distribution")
        df_pie = pd.DataFrame({
            'Category': ['Normal', 'DoS', 'DDoS', 'Probe', 'R2L'],
            'Weight': [85, 7, 3, 4, 1]
        })
        st.bar_chart(df_pie.set_index('Category'))

# ------------------ PAGE: LIVE MONITOR ------------------
elif page == "🌐 Live Monitor":
    st.title("🌐 Live Network Traffic Monitor")
    
    run_sim = st.toggle("🚀 Start Live Monitoring", value=True)
    
    placeholder = st.empty()
    
    pps_history = []
    
    if run_sim:
        for i in range(100): # Simulate loop
            pps = random.randint(300, 800)
            # Occasional Spike for DoS
            if random.random() > 0.95:
                pps = random.randint(6000, 9500)
                add_log("DoS ATTACK", f"High traffic volume detected: {pps} PPS", "HIGH")
            
            bandwidth = (pps * 1.5) / 1024 # Mbps
            active_conn = random.randint(50, 150)
            
            with placeholder.container():
                if pps > 5000:
                    st.markdown("""
                    <div class="alert-banner">
                        <h2 style="color: #FF3131; margin:0;">🚨 DoS ATTACK DETECTED</h2>
                        <p style="margin:0;">Abnormal traffic spike identified. Mitigating threats...</p>
                    </div>
                    """, unsafe_allow_html=True)
                
                m1, m2, m3 = st.columns(3)
                m1.metric("Packets/Sec", f"{pps:,}", delta=f"{pps-500 if pps > 5000 else 0}")
                m2.metric("Bandwidth Usage", f"{bandwidth:.2f} Mbps")
                m3.metric("Active Connections", active_conn)
                
                st.subheader("🛰️ Real-time Packet Flow")
                pps_history.append(pps)
                if len(pps_history) > 20: pps_history.pop(0)
                st.area_chart(pps_history)
                
                st.subheader("🔗 Recently Flagged IPs")
                ips = [f"192.168.1.{random.randint(1, 254)}" for _ in range(5)]
                df_ips = pd.DataFrame({
                    "Source IP": ips,
                    "Destination Port": [80, 443, 22, 53, 3389],
                    "Threat Score": [random.uniform(0.1, 0.9) for _ in range(5)]
                })
                st.dataframe(df_ips, use_container_width=True)
                
            time.sleep(2)
            if not run_sim: break
    else:
        st.info("Monitor in Standby. Toggle 'Start Live Monitoring' to begin.")

# ------------------ PAGE: INTRUSION DETECTION ------------------
elif page == "🔍 Intrusion Detection":
    st.title("🔍 Deep Packet Inspection (AI)")
    
    st.markdown("""
    Use this module to manually audit specific network connection parameters using the trained AI Random Forest model.
    """)
    
    with st.container():
        st.markdown('<div class="kpi-card">', unsafe_allow_html=True)
        col1, col2 = st.columns(2)
        
        with col1:
            protocol = st.selectbox("Protocol Type", ["tcp", "udp", "icmp"])
            service = st.selectbox("Service", ["http", "ftp", "smtp", "domain_u", "eco_i", "other", "private", "telnet"])
            flag = st.selectbox("Flag", ["SF", "REJ", "S0", "S1", "RSTR", "SH"])
            
        with col2:
            src_bytes = st.number_input("Source Bytes", min_value=0, value=100)
            dst_bytes = st.number_input("Destination Bytes", min_value=0, value=100)
            count = st.slider("Connection Count", 1, 500, 100)
        
        if st.button("🚀 Analyze Connection"):
            if not model_loaded:
                st.error("AI Model not loaded. Please check system logs.")
            else:
                try:
                    # Preprocessing
                    p_enc = encoder['protocol_type'].transform([protocol])[0]
                    s_enc = encoder['service'].transform([service])[0]
                    f_enc = encoder['flag'].transform([flag])[0]
                    
                    # Prepare input
                    # Note: Original training might have more features, but we follow app.py logic
                    input_df = pd.DataFrame([{
                        "protocol_type": p_enc,
                        "service": s_enc,
                        "flag": f_enc,
                        "src_bytes": src_bytes,
                        "dst_bytes": dst_bytes
                    }])
                    
                    # Align features
                    input_df = input_df[features]
                    
                    # Predict
                    prediction = model.predict(input_df)[0]
                    prob = model.predict_proba(input_df)[0]
                    
                    st.markdown("---")
                    if prediction == 1:
                        st.markdown(f"""
                        <div style="background-color:rgba(255,49,49,0.2); padding:20px; border-radius:10px; border: 1px solid #FF3131;">
                            <h2 style="color:#FF3131; margin:0;">🚨 INTRUSION DETECTED</h2>
                            <p>Threat Score: {prob[1]*100:.2f}% | Packet flagged as malicious.</p>
                        </div>
                        """, unsafe_allow_html=True)
                        add_log("AI ALERT", f"Malicious packet detected from manual audit ({protocol})", "HIGH")
                    else:
                        st.markdown(f"""
                        <div style="background-color:rgba(57,255,20,0.1); padding:20px; border-radius:10px; border: 1px solid #39FF14;">
                            <h2 style="color:#39FF14; margin:0;">✅ TRAFFIC SECURE</h2>
                            <p>Confidence: {prob[0]*100:.2f}% | No anomalies detected.</p>
                        </div>
                        """, unsafe_allow_html=True)
                        
                except Exception as e:
                    st.error(f"Analysis Error: {e}")
        st.markdown('</div>', unsafe_allow_html=True)

# ------------------ PAGE: ATTACK LOGS ------------------
elif page == "📜 Attack Logs":
    st.title("📜 Security Incident Logs")
    
    if not st.session_state.logs:
        st.info("No security incidents recorded in this session.")
    else:
        df_logs = pd.DataFrame(st.session_state.logs)
        
        # Filtering
        sev_filter = st.multiselect("Filter by Severity", ["INFO", "HIGH", "CRITICAL"], default=["INFO", "HIGH", "CRITICAL"])
        filtered_df = df_logs[df_logs['Severity'].isin(sev_filter)]
        
        # Display
        st.dataframe(filtered_df.iloc[::-1], use_container_width=True)
        
        # Export
        st.markdown(get_csv_download_link(df_logs), unsafe_allow_html=True)
        
        if st.button("🗑️ Clear Logs"):
            st.session_state.logs = []
            st.rerun()

# ------------------ PAGE: ABOUT ------------------
elif page == "ℹ️ About":
    st.title("ℹ️ Project Information")
    
    st.markdown("""
    ### Project: CyberShield AI (NIDS)
    This is a professional Network Intrusion Detection System built using **Streamlit** and **Machine Learning**.
    
    #### Key Technologies:
    - **Random Forest Classifier**: Scikit-Learn based model trained on the NSL-KDD dataset.
    - **Streamlit**: For the interactive web dashboard.
    - **Pandas/NumPy**: For data processing and simulation.
    - **Joblib**: Model persistence and loading.
    
    #### Features:
    1. **Live Traffic Simulation**: Real-time monitoring of network flow.
    2. **DoS Detection**: Rule-based and AI-assisted threat identification.
    3. **Manual Analysis**: Direct interface for packet auditing.
    4. **Incident Logging**: Session-persistent logging with export capabilities.
    
    ---
    *Developed for Cybersecurity Research Purposes.*
    """)
    
    st.image("https://img.icons8.com/nolan/512/security-shield.png", width=100)
    st.caption("CyberShield AI v2.0-Pro | © 2026")
