# AI-Powered Network Intrusion Detection System (NIDS)

![Dashboard Preview](https://img.shields.io/badge/Status-Active-brightgreen)

## Deployment

This project is deployed using Streamlit Community Cloud. The application integrates both frontend and backend within a single Streamlit interface. The trained machine learning model is loaded using joblib, and predictions are performed in real-time based on user input.

The deployment process includes:

* Hosting the project on GitHub
* Connecting the repository to Streamlit Cloud
* Automatic installation of dependencies via requirements.txt
* Public access through a generated URL

This approach ensures scalability, ease of use, and real-time interaction.

## Getting Started Locally

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
2. **Train the ML Model** (Requires `nsl_kdd_sample.csv`):
   ```bash
   python train_model.py
   ```
3. **Run the Dashboard**:
   ```bash
   streamlit run app.py
   ```

## Deployment Files
* `app.py`: The main NIDS dashboard application.
* `train_model.py`: Generates the ML artifacts.
* `requirements.txt`: Python package requirements for Streamlit Cloud deployment.
* `nids_model.pkl`, `encoder.pkl`, `features.pkl`: Serialized joblib artifacts for model inference.
