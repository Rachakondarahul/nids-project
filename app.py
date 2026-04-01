import streamlit as st
import joblib
import pandas as pd
import random
import numpy as np
import datetime

# ------------------ PAGE CONFIG ------------------
st.set_page_config(
    page_title="AI NIDS Dashboard",
    page_icon="🔐",
    layout="wide"
)

# ------------------ LOAD MODEL ------------------
try:
    model = joblib.load("nids_model.pkl")
    encoder = joblib.load("encoder.pkl")
    features = joblib.load("features.pkl")
    model_loaded = True
except:
    model_loaded = False

# ------------------ CUSTOM CSS ------------------
st.markdown("""
<style>
body {
    background-color: #0B0F1A;
    color: #E6EDF3;
}

.card {
    background-color: #121826;
    padding: 20px;
    border-radius: 12px;
    box-shadow: 0px 0px 10px rgba(0, 209, 255, 0.2);
}

.metric {
    font-size: 28px;
    font-weight: bold;
}

.success { color: #00FF9C; }
.danger { color: #FF3B3B; }

.stButton>button {
    background-color: #00D1FF;
    color: black;
    border-radius: 8px;
    height: 45px;
    width: 100%;
}
</style>
""", unsafe_allow_html=True)

# ------------------ SIDEBAR ------------------
st.sidebar.title("🔐 NIDS Control Panel")
page = st.sidebar.radio("Navigate", ["Dashboard", "Live Prediction", "Logs"])
st.sidebar.button("🔄 Refresh Dashboard")

# ------------------ DASHBOARD ------------------
if page == "Dashboard":

    st.title("📊 Network Security Dashboard")

    total = random.randint(1000, 2000)
    attacks = random.randint(50, 300)
    normal = total - attacks

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("Total Traffic", total)

    with col2:
        st.metric("Normal Traffic", normal)

    with col3:
        st.metric("Attacks Detected", attacks)

    st.subheader("📈 Traffic Overview")
    data = pd.DataFrame({
        "Normal": np.random.randint(100, 500, 10),
        "Attack": np.random.randint(10, 100, 10)
    })
    st.area_chart(data)

# ------------------ PREDICTION PAGE ------------------
elif page == "Live Prediction":

    st.title("🔍 Intrusion Detection")

    col1, col2 = st.columns(2)

    with col1:
        duration = st.number_input("Duration", min_value=0)
        protocol = st.selectbox("Protocol", ["TCP", "UDP", "ICMP"])
        src_bytes = st.number_input("Source Bytes", min_value=0)

    with col2:
        service = st.text_input("Service")
        dst_bytes = st.number_input("Destination Bytes", min_value=0)

    if st.button("🚀 Run Detection"):

        if not model_loaded:
            st.error("⚠️ Model not found! Please run train_model.py first.")
        else:
            try:
                protocol_encoded = encoder.transform([protocol])[0]

                # Using DataFrame ensures feature names align with training
                input_data = pd.DataFrame([{
                    "duration": duration,
                    "protocol_type": protocol_encoded,
                    "src_bytes": src_bytes,
                    "dst_bytes": dst_bytes
                }])

                input_data = input_data[features]
                prediction = model.predict(input_data)[0]
                confidence = model.predict_proba(input_data)[0][1] * 100

                st.subheader("📤 Result")

                if prediction == 1:
                    st.error("🚨 Intrusion Detected!")
                    st.progress(int(confidence))
                else:
                    st.success("✅ Normal Traffic")
                    st.progress(int(100 - confidence))

            except Exception as e:
                st.error(f"Error: {e}")

# ------------------ LOGS PAGE ------------------
elif page == "Logs":

    st.title("📜 Security Logs")

    for i in range(5):
        st.markdown(f"""
        <div class='card'>
        [{datetime.datetime.now().strftime("%H:%M:%S")}] 🚨 Suspicious Activity Detected
        </div>
        """, unsafe_allow_html=True)
