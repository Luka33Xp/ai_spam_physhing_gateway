# PCyber: Hybrid AI-Powered Email Security Gateway

## 🎯 Project Vision
PCyber is a "New Age" security solution designed to combat **Total Semantic Mimicry** in email attacks. By sitting between a standard **Sendmail MTA** and the recipient, it analyzes not just what an email says, but the structural context of the communication.

## 🏗️ System Architecture
The system utilizes a three-tier architecture to ensure high performance and deep security analysis:

1.  **Enforcement Layer**: A standard **Sendmail** server using the Milter protocol.
2.  **Integration Layer**: A custom **Python Pymilter bridge** that intercepts SMTP traffic and extracts metadata/content.
3.  **Intelligence Layer (The Brain)**: A **FastAPI engine** running on an **NVIDIA RTX 2060**.
    * **Pillar 1 (BERT)**: Performs Transformer-based Semantic Intent Analysis.
    * **Pillar 2 (GNN)**: Performs Graph-based Structural Anomaly Detection.

---

## 📈 État d'Avancement (Current Status)
- [x] **MTA Integration**: Sendmail successfully communicates with the Milter bridge.
- [x] **Hybrid Logic**: Decision engine fuses BERT and GNN logic for a final "Reject/Accept" verdict.
- [x] **Hardware Acceleration**: Inference logic successfully offloaded to GPU (CUDA).
- [ ] **Fine-Tuning**: (In Progress) Currently preparing 50,000-sample dataset for specialized training.

---

## 🚀 Partner Setup Guide (RTX 2060 Machine)

### 1. Clone & Environment
```bash
git clone [https://github.com/Luka33Xp/pcyber_project.git](https://github.com/Luka33Xp/pcyber_project.git)
cd pcyber_project
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
