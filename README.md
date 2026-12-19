# PCyber: AI Spam and Phishing Gateway for Postfix

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-inference%20API-009688?logo=fastapi&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch-BERT%20%2B%20GNN-EE4C2C?logo=pytorch&logoColor=white)
![Postfix](https://img.shields.io/badge/Postfix-milter-2C5BB4)
![Elastic](https://img.shields.io/badge/Elastic-SIEM-005571?logo=elastic&logoColor=white)
![Fly.io](https://img.shields.io/badge/Deployed%20on-Fly.io-7B3BE2)
![License](https://img.shields.io/badge/license-not%20chosen%20yet-lightgrey)

**A spam and phishing filter that plugs into a Postfix mail server and blocks bad email
before it reaches anyone's inbox.**

Every inbound message is checked by two models before it is delivered: a fine-tuned
**BERT** model that reads what the message is trying to do, and a **Graph Neural
Network** that looks at where it came from. Their verdicts are combined by explicit rules, enforced live in the
SMTP transaction, explained to the recipient, and streamed into an Elastic SIEM.

This is our final-year project (PFE, 2026) for the computer science degree at the
Faculté des Sciences Aïn Chock, Université Hassan II de Casablanca.

**Contents:** [Why](#why) · [Results](#results) · [Features](#features) ·
[How it works](#how-it-works) · [Tech stack](#tech-stack) ·
[Project structure](#project-structure) · [Setup](#setup) · [Usage](#usage) ·
[Known limitations](#known-limitations) · [TODO](#todo) · [Authors](#authors)

## Why

Generative AI has made phishing fluent. Messages no longer carry the spelling
mistakes and odd wording that classic filters look for, so a lexical filter misses them.
At the same time, a filter that only reads text can't see that a polite, ordinary looking
email comes from infrastructure tied to known bad hosts. We wanted one gateway that
covers both blind spots and can say why it blocked something.

## Results

Measured on a held-out test set of **5,000 messages** (10% of a 50,000 message corpus,
stratified 80 / 10 / 10 split, never seen during training or tuning). Scores are macro
averaged, because accuracy alone is inflated by the large Safe class.

| Model | Precision | Recall | F1 |
|---|---:|---:|---:|
| Naïve Bayes (baseline) | 72.5% | 68.4% | 70.4% |
| Support Vector Machine | 78.3% | 75.6% | 76.9% |
| Random Forest | 84.2% | 81.5% | 82.8% |
| BERT only (text branch) | 91.5% | 89.2% | 90.3% |
| **Hybrid (BERT + GNN)** | **96.8%** | **95.2%** | **96.0%** |

Per class, for the hybrid model:

| Class | Precision | Recall | F1 |
|---|---:|---:|---:|
| Safe | 99.2% | 99.6% | 99.4% |
| Spam-No Phishing | 97.0% | 96.1% | 96.5% |
| Phishing-No Spam | 95.8% | 93.4% | 94.6% |
| Spam-Phishing | 95.2% | 91.7% | 93.4% |

- Overall accuracy is 99.78%, reported only next to the macro scores.
- Adding the graph branch lifts F1 by 5.7 points over BERT alone.
- End to end, the content path stays under 3 seconds, well inside Postfix's 10 second
  milter deadline.
- In the live end-to-end test, a credential-harvesting message was scored at 99.85%
  phishing, quarantined, rejected with `554 5.7.1`, and the recipient got an advisory.

## Features

- **Two-branch detection.** BERT classifies intent as Clean, Spam or Phishing. A two-layer
  GCN over the sender-infrastructure graph raises a structural threat flag.
- **Interpretable late fusion.** Fixed rules map the two outputs to one of four
  enforcement categories, so every verdict can be traced to a rule.
- **Tuned decision boundary.** Post-training threshold moving (spam bias 1.02, phishing
  bias 1.12) plus a small keyword safety net for unambiguous phishing phrases.
- **Two layers of enforcement.** Repeat offenders (2 phishing or 5 spam strikes) are
  refused at `connect()`, before any message data is sent. Confirmed threats are
  quarantined first and then rejected with `554 5.7.1`.
- **Explainable advisories.** The protected user gets a plain-text report of what was
  blocked and why, sent over loopback SMTP.
- **SIEM telemetry.** Each decision is one JSON line, shipped by Filebeat to Logstash,
  Elasticsearch and Kibana dashboards.
- **Private networking.** All VMs talk over a Tailscale (WireGuard) tailnet, so no admin
  port is exposed to the internet.

### Enforcement categories

| Text intent | Structural flag | Category | Action |
|---|---|---|---|
| Clean | any | Safe | Deliver, tag subject `[SAFE]` |
| Spam | false | Spam-No Phishing | Quarantine, reject (554), advisory, spam strike |
| Spam | true | Spam-Phishing | Quarantine, reject (554), advisory, phishing strike |
| Phishing | any | Phishing-No Spam | Quarantine, reject (554), advisory, phishing strike |

A graph warning on its own never turns a clean message into a threat, which keeps
false alarms on legitimate mail low.

## How it works

```
Sender MTA ──► Postfix (port 25) ──► pcyber_milter.py ──► FastAPI /analyze on Fly.io
                                          │                    (BERT + GNN + fusion)
                                          ▼
                  Safe: deliver with [SAFE]   |   Threat: quarantine, 554, advisory
                                          │
                                          ▼
              /var/log/pcyber_siem.log ──► Filebeat ──► Logstash ──► Elasticsearch ──► Kibana
```

The lab ran on three VMs on one host: a Thunderbird client VM, a mail gateway VM
(Postfix, Dovecot, the milter, Filebeat) and a SOC VM (Logstash, Elasticsearch, Kibana).

## Tech stack

| Area | Tools |
|---|---|
| Models | PyTorch, Hugging Face Transformers (BERT-base), PyTorch Geometric (GCNConv), Optuna |
| Serving | FastAPI, Uvicorn, Fly.io |
| Mail | Postfix, Dovecot, pymilter |
| Observability | Filebeat, Logstash, Elasticsearch, Kibana |
| Infrastructure | Ubuntu 22.04 / 24.04, systemd, Tailscale |
| Evaluation | scikit-learn |

## Project structure

```
.
├── api/
│   ├── ai_engine.py            # FastAPI service: BERT branch, GNN branch, fusion rules
│   └── requirements.txt
├── milter/
│   ├── pcyber_milter.py        # Postfix milter daemon: strikes, quarantine, advisories, SIEM log
│   └── requirements.txt
├── deploy/
│   ├── postfix/main.cf.snippet         # binds Postfix to the milter socket
│   ├── systemd/pcyber-milter.service   # runs and restarts the milter
│   ├── systemd/milter.env.example      # environment file template (no real secrets)
│   ├── filebeat/filebeat.yml           # partial, see TODO
│   └── logstash/pcyber_pipeline.conf   # beats input, daily Elasticsearch indices
├── evaluation/
│   ├── compute_metrics.py      # precision, recall, macro F1 and per-class FAR
│   └── requirements.txt
├── examples/
│   ├── security_advisory.txt   # sample advisory sent to the recipient
│   └── siem_event.json         # sample telemetry event
├── requirements.txt            # installs every component
└── LICENSE
```

## Setup

### 1. Inference API

The API expects the trained weights next to it. They are not in this repository.

```bash
git clone https://github.com/Luka33Xp/ai-spam-phishing-gateway.git
cd ai-spam-phishing-gateway/api
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Fine-tuned BERT directory (default ./pcyber_trained_model) and gnn_model.pt
export BERT_PATH=./pcyber_trained_model
python ai_engine.py          # serves on 0.0.0.0:8080
```

### 2. Milter on the Postfix host

Run these from the repository root:

```bash
sudo apt install postfix libmilter-dev
sudo mkdir -p /opt/pcyber /etc/pcyber
sudo cp milter/pcyber_milter.py /opt/pcyber/
sudo pip3 install -r milter/requirements.txt

sudo cp deploy/systemd/milter.env.example /etc/pcyber/milter.env
sudo chmod 0600 /etc/pcyber/milter.env      # then edit it
sudo cp deploy/systemd/pcyber-milter.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now pcyber-milter
```

Append `deploy/postfix/main.cf.snippet` to `/etc/postfix/main.cf` and reload Postfix.
The unit runs as user `pcyber` in group `postfix`, so create that user first.

### 3. Configuration

No real addresses or secrets are in this repository. Our lab values were swapped for
placeholders, so set your own before running:

| Setting | Where | Placeholder |
|---|---|---|
| `AI_ENGINE_URL` | env var for the milter (`/etc/pcyber/milter.env`) | `https://your-app.fly.dev/analyze` |
| `PCYBER_API_KEY` | `/etc/pcyber/milter.env`, never committed | `change-me` |
| Trusted test clients | `TRUSTED_TEST_CLIENT_IPS` in the milter, `TRUSTED_IPS` in the API | `192.0.2.10`, `198.51.100.20` |
| Simulated attacker IP | `ALLOWED_SIMULATED_IPS` in the milter, graph registry in the API | `203.0.113.55` |
| Graph registry hostnames | `INFRASTRUCTURE_REGISTRY` in the API | `*.example` |
| Advisory sender | `message["From"]` in the milter | `security-gateway@example.com` |

The IP placeholders come from the documentation ranges (RFC 5737) and the domains use
`.example` (RFC 2606), so none of them points at a real host. Keep each address in the
same position in `INFRASTRUCTURE_REGISTRY`, because the GNN weights are indexed by
position.

### 4. Telemetry (optional)

Copy `deploy/logstash/pcyber_pipeline.conf` to `/etc/logstash/conf.d/` on the SOC VM
and point Filebeat at `/var/log/pcyber_siem.log` on the gateway.

## Usage

```bash
curl -s -X POST http://localhost:8080/analyze \
  -H "Content-Type: application/json" \
  -d '{"subject": "Urgent: verify your account",
       "body": "Immediate verification required to keep access.",
       "sender_ip": "203.0.113.55"}'

curl -s http://localhost:8080/health
```

`/analyze` returns the category, a reason string, the text prediction, the structural
flag with its `gnn_reason`, and the class probabilities. This is exactly what the milter
consumes.

For lab testing, a trusted client can add an `X-PCyber-Test-IP` header to simulate a
sender IP from the allowed list (`ENABLE_TEST_IP_OVERRIDE` in the milter).

## Known limitations

- **Static graph.** The GNN runs on a small curated graph with one-hot node features. An
  IP that isn't in the graph or a /24 next to it gets no structural verdict and is
  trusted by default.
- **Fail-open.** If the API is down or slow, Postfix accepts mail unscanned. Production
  should defer with a 4xx tempfail instead.
- **Single host.** The three "nodes" share one physical machine, so this shows the
  architecture, not its scalability.
- **Privacy.** Message bodies go to a cloud API over HTTPS. On-premise inference would
  remove that.
- **Lab values in code.** Trusted IPs, the test override and the graph registry are
  hard-coded. They now hold placeholder addresses (see Configuration).

## TODO

A few pieces are not in this repository yet:

- [ ] Publish the fine-tuned BERT weights (`pcyber_trained_model/`) and `gnn_model.pt`
      separately, for example as a release asset or on Hugging Face.
- [ ] Add the BERT fine-tuning script and the GNN training script.
- [ ] Add the Dockerfile and `fly.toml` used for the Fly.io deployment.
- [ ] Complete `deploy/filebeat/filebeat.yml` (input path and Logstash output).
- [ ] Add the logging and log-rotation helpers that the milter used.
- [ ] Wire `PCYBER_API_KEY` into the milter request and check it in the API. The
      systemd unit already supplies it, but neither file uses it yet.
- [ ] Align the Logstash filter with the milter's log format: the milter writes an
      ISO 8601 `timestamp` and no `confidence` field.
- [ ] Load the held-out predictions in `evaluation/compute_metrics.py`.
- [ ] Choose a license.

## Future work

- Containerise the milter and API and run them on Kubernetes so each tier scales on its own.
- Continual learning from analyst-reviewed SIEM events, with the confidence trend
  dashboard as the drift trigger.
- A dynamic graph with node insertion and SPF, DKIM and DMARC results as node features.
- On-premise inference and a fail-closed (tempfail) policy.

## Authors

- **Parfait Niyomugisha** ([@Luka33Xp](https://github.com/Luka33Xp))
- **Amer Tahri Joutey**

Supervised by Prof. Chiba Zouhair, FSAC, Université Hassan II de Casablanca.

## License

No license has been chosen yet. See [LICENSE](LICENSE).
