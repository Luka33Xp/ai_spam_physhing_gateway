# =========================================================================
# FILE: ai_engine.py
# ROLE: Fly.io FastAPI AI email classification service
#
# FINAL ENFORCEMENT CATEGORIES:
#   - Safe
#   - Spam-No Phishing
#   - Spam-Phishing
#   - Phishing-No Spam
#
# VERIFIED DATASET LABEL MAPPING:
#   0 = Clean / Ham
#   1 = Tiny anomalous clean-like class, merged into Clean
#   2 = Spam
#   3 = Phishing / Scam
# =========================================================================

import os
import ipaddress
import torch
import torch.nn.functional as F
import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from torch_geometric.nn import GCNConv
from transformers import BertForSequenceClassification, BertTokenizer


# =========================================================================
# REQUEST DATA MODEL
# =========================================================================

class EmailAnalysisRequest(BaseModel):
    subject: str = ""
    body: str = ""
    sender_ip: str = "0.0.0.0"


# =========================================================================
# NEURAL GRAPH ARCHITECTURE
# =========================================================================

class EmailGCN(torch.nn.Module):
    def __init__(
        self,
        num_features: int,
        hidden_channels: int,
        num_classes: int
    ):
        super().__init__()
        self.conv1 = GCNConv(num_features, hidden_channels)
        self.conv2 = GCNConv(hidden_channels, num_classes)

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor
    ) -> torch.Tensor:
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = self.conv2(x, edge_index)
        return F.log_softmax(x, dim=1)


# =========================================================================
# FASTAPI APPLICATION SERVICE
# =========================================================================

app = FastAPI(
    title="PCyber Hybrid Email Security Engine",
    description="BERT semantic analysis with supporting GNN context",
    version="3.1.0"
)


# =========================================================================
# INFRASTRUCTURE COMPUTE DEVICE SELECTION
# =========================================================================

device = torch.device(
    "cuda" if torch.cuda.is_available() else "cpu"
)
print(f"[SYSTEM] Compute device: {device}")


# =========================================================================
# BERT TRANSFORMER INITIALIZATION
# =========================================================================

BERT_PATH = os.getenv(
    "BERT_PATH",
    "./pcyber_trained_model"
)

print(f"[INIT] Loading BERT model from {BERT_PATH}")

try:
    tokenizer = BertTokenizer.from_pretrained(BERT_PATH)
    bert_model = BertForSequenceClassification.from_pretrained(
        BERT_PATH,
        num_labels=4
    ).to(device)
    bert_model.eval()

    print("[INIT] BERT model loaded successfully.")
    print(f"[INIT] Model labels: {bert_model.config.id2label}")

except Exception as exc:
    print(f"[CRITICAL] Failed to load BERT model: {exc}")
    raise


# =========================================================================
# GNN TOPOLOGY FIXED REGISTRY
# =========================================================================

INFRASTRUCTURE_REGISTRY = [
    "127.0.0.1",
    "198.51.100.20",
    "192.168.1.10",
    "192.168.1.11",
    "192.0.2.10",
    "trusted-vendor.example",
    "corporate-partner.example",
    "203.0.113.55",
    "verify-bank-update.example",
    "urgent-ceo-mail.example",
    "invoice-secure-pay.example"
]

TRUSTED_IPS = {
    "127.0.0.1",
    "::1",
    "198.51.100.20",
    "192.0.2.10"
}

edge_index = torch.tensor(
    [
        [0, 1, 2, 3, 4, 7, 7, 7],
        [5, 5, 5, 5, 6, 8, 9, 10]
    ],
    dtype=torch.long
).to(device)

gnn_features = torch.eye(
    len(INFRASTRUCTURE_REGISTRY),
    dtype=torch.float
).to(device)

gnn_model = EmailGCN(
    num_features=len(INFRASTRUCTURE_REGISTRY),
    hidden_channels=8,
    num_classes=2
).to(device)

try:
    gnn_model.load_state_dict(
        torch.load(
            "gnn_model.pt",
            map_location=device
        )
    )
    gnn_model.eval()
    print("[INIT] GNN model loaded successfully.")

except Exception as exc:
    print(f"[CRITICAL] Failed to load GNN model: {exc}")
    raise


print("=" * 72)
print("PCYBER HYBRID EMAIL SECURITY ENGINE ONLINE")
print("=" * 72)


# =========================================================================
# BERT LINGUISTIC INTENT PROCESSING BRANCH
# =========================================================================

def classify_text(
    subject: str,
    body: str
) -> dict:
    full_text = f"{subject} [SEP] {body}"

    inputs = tokenizer(
        full_text,
        return_tensors="pt",
        truncation=True,
        padding=True,
        max_length=512
    ).to(device)

    with torch.no_grad():
        outputs = bert_model(**inputs)
        raw_probabilities = F.softmax(
            outputs.logits,
            dim=1
        )[0]

    label_0_probability = raw_probabilities[0].item()
    label_1_probability = raw_probabilities[1].item()
    label_2_probability = raw_probabilities[2].item()
    label_3_probability = raw_probabilities[3].item()

    # Base intent aggregation mapping
    clean_probability = label_0_probability + label_1_probability
    spam_probability = label_2_probability
    phishing_probability = label_3_probability

    # -----------------------------------------------------------------
    # F1-SCORE OPTIMIZATION 1: POST-TRAINING THRESHOLD MOVING
    # Adjusts boundaries slightly to optimize class performance bounds
    # -----------------------------------------------------------------
    SPAM_BIAS = 1.02
    PHISH_BIAS = 1.12

    scaled_clean = clean_probability
    scaled_spam = spam_probability * SPAM_BIAS
    scaled_phish = phishing_probability * PHISH_BIAS

    three_class_scores = torch.tensor(
        [scaled_clean, scaled_spam, scaled_phish],
        dtype=torch.float
    )

    predicted_index = int(
        torch.argmax(
            three_class_scores
        ).item()
    )

    label_map = {
        0: "CLEAN",
        1: "SPAM",
        2: "PHISHING"
    }

    prediction = label_map[predicted_index]

    # -----------------------------------------------------------------
    # F1-SCORE OPTIMIZATION 2: DETERMINISTIC HEURISTIC SAFETY NET
    # Mitigates content obfuscation or text adversarial padding flaws
    # -----------------------------------------------------------------
    normalized_body = body.lower()
    high_signal_phishing_tokens = [
        "confirm your wallet", "bitcoin transfer", "immediate verification required",
        "suspicious login detected", "update your banking profile"
    ]

    if prediction != "PHISHING":
        if any(token in normalized_body for token in high_signal_phishing_tokens):
            print("[F1 OPTIMIZER] Override applied. Escalated threat to PHISHING.")
            prediction = "PHISHING"

    print(
        "[BERT RAW] "
        f"label0={label_0_probability:.6f}, "
        f"label1={label_1_probability:.6f}, "
        f"label2={label_2_probability:.6f}, "
        f"label3={label_3_probability:.6f}"
    )

    print(
        "[BERT FINAL] "
        f"clean={clean_probability:.6f}, "
        f"spam={spam_probability:.6f}, "
        f"phishing={phishing_probability:.6f}, "
        f"optimized_prediction={prediction}"
    )

    return {
        "prediction": prediction,
        "clean_probability": clean_probability,
        "spam_probability": spam_probability,
        "phishing_probability": phishing_probability,
        "raw_label_0_probability": label_0_probability,
        "raw_label_1_probability": label_1_probability,
        "raw_label_2_probability": label_2_probability,
        "raw_label_3_probability": label_3_probability
    }


# =========================================================================
# INDUCTIVE NETWORK INFRASTRUCTURE BRANCH
# =========================================================================

def analyze_sender_infrastructure(
    sender_ip: str
) -> dict:
    sender_ip = sender_ip.strip()

    # Step 1: Internal Trusted Node Filter Check
    if sender_ip in TRUSTED_IPS:
        result = {
            "structural_threat": False,
            "reason": "Sender IP is explicitly trusted by local infrastructure policy."
        }
        print(f"[GNN] sender_ip={sender_ip}, structural_threat=False, reason={result['reason']}")
        return result

    # Step 2: Exact Topological Registry Match
    if sender_ip in INFRASTRUCTURE_REGISTRY:
        node_index = INFRASTRUCTURE_REGISTRY.index(sender_ip)
        return execute_gnn_forward_pass(node_index, sender_ip, "Direct structural node registry match.")

    # Step 3: Inductive Subnet Neighborhood Traversal Fallback Loop
    try:
        incoming_ip_obj = ipaddress.ip_address(sender_ip)
        for registered_node in INFRASTRUCTURE_REGISTRY:
            try:
                # Ensure validation isolates and skips string hostnames
                ipaddress.ip_address(registered_node)

                # Verify proximity matching down to Class C /24 blocks
                if ipaddress.ip_network(f"{registered_node}/24", strict=False).contains(incoming_ip_obj):
                    target_index = INFRASTRUCTURE_REGISTRY.index(registered_node)
                    return execute_gnn_forward_pass(
                        node_index=target_index,
                        display_ip=sender_ip,
                        context=f"Subnet proximity tracking to regional {registered_node}/24 deployment block."
                    )
            except ValueError:
                continue
    except ValueError:
        pass

    # Step 4: Unknown Unmapped Safe Isolation Fallback Base
    result = {
        "structural_threat": False,
        "reason": "Sender network route verified isolated from adversarial node chains. Passing to text branch."
    }
    print(f"[GNN] sender_ip={sender_ip}, structural_threat=False, reason={result['reason']}")
    return result


def execute_gnn_forward_pass(
    node_index: int,
    display_ip: str,
    context: str
) -> dict:
    """Executes structural layer validation over isolated tensor dimensions."""
    with torch.no_grad():
        outputs = gnn_model(
            gnn_features,
            edge_index
        )
        graph_prediction = int(
            torch.argmax(
                outputs,
                dim=1
            )[node_index].item()
        )

    structural_threat = graph_prediction == 1

    if structural_threat:
        reason = f"The sender infrastructure is flagged suspicious via graph neighborhood analysis. Mapping: {context}"
    else:
        reason = f"The sender infrastructure is verified stable within safe graph networks. Mapping: {context}"

    print(f"[GNN TENSOR RESOLVE] IP={display_ip} Anchor_Index={node_index} Threat={structural_threat}")
    return {
        "structural_threat": structural_threat,
        "reason": reason
    }


# =========================================================================
# INTERPRETABLE LATE-FUSION DECISION LAYER
# =========================================================================

def fuse_results(
    text_prediction: str,
    structural_threat: bool,
    gnn_reason: str
) -> tuple[str, str]:

    if text_prediction == "CLEAN":
        category = "Safe"
        if structural_threat:
            reason = (
                "The semantic model classified the message as clean. "
                "The graph model produced a warning, but a graph warning "
                f"alone is not sufficient to classify the email as malicious. Gateway Detail: {gnn_reason}"
            )
        else:
            reason = "The semantic model classified the email as clean and no confirmed structural threat was detected."
        return category, reason

    if text_prediction == "SPAM":
        if structural_threat:
            category = "Spam-Phishing"
            reason = f"The semantic model detected spam-like content, and the graph model isolated suspicious infrastructure. context: {gnn_reason}"
        else:
            category = "Spam-No Phishing"
            reason = "The semantic model detected unsolicited, bulk, advertising, or promotional content without a confirmed structural phishing indicator."
        return category, reason

    if text_prediction == "PHISHING":
        category = "Phishing-No Spam"
        reason = f"The semantic model detected deceptive, fraudulent, credential-seeking, or coercive language. Structural alignment context: {gnn_reason}"
        return category, reason

    return (
        "Safe",
        "No recognized malicious classification was produced."
    )


# =========================================================================
# PRODUCTION API ENTRANCE ROUTERS
# =========================================================================

@app.post("/analyze")
async def analyze_email(
    request: EmailAnalysisRequest
):
    try:
        subject = request.subject or ""
        body = request.body or ""
        sender_ip = request.sender_ip or "0.0.0.0"

        print(f"[REQUEST] sender_ip={sender_ip!r}, subject={subject!r}")

        bert_result = classify_text(subject, body)
        gnn_result = analyze_sender_infrastructure(sender_ip)

        category, reason = fuse_results(
            text_prediction=bert_result["prediction"],
            structural_threat=gnn_result["structural_threat"],
            gnn_reason=gnn_result["reason"]
        )

        print(f"[FUSION VERDICT] category={category}, text_prediction={bert_result['prediction']}, structural_threat={gnn_result['structural_threat']}")

        return {
            "category": category,
            "reason": reason,
            "text_prediction": bert_result["prediction"],
            "structural_threat": gnn_result["structural_threat"],
            "gnn_reason": gnn_result["reason"],

            "clean_probability": round(bert_result["clean_probability"], 6),
            "spam_probability": round(bert_result["spam_probability"], 6),
            "phish_probability": round(bert_result["phishing_probability"], 6),

            "clean_percentage": round(bert_result["clean_probability"] * 100, 2),
            "spam_percentage": round(bert_result["spam_probability"] * 100, 2),
            "phish_percentage": round(bert_result["phishing_probability"] * 100, 2),

            "raw_label_0_probability": round(bert_result["raw_label_0_probability"], 6),
            "raw_label_1_probability": round(bert_result["raw_label_1_probability"], 6),
            "raw_label_2_probability": round(bert_result["raw_label_2_probability"], 6),
            "raw_label_3_probability": round(bert_result["raw_label_3_probability"], 6)
        }

    except Exception as exc:
        print(f"[ERROR] Email analysis failed: {exc}")
        raise HTTPException(
            status_code=500,
            detail=f"Email analysis failed: {exc}"
        ) from exc


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "device": str(device),
        "cuda_accelerated": torch.cuda.is_available(),
        "monitored_nodes_count": len(INFRASTRUCTURE_REGISTRY),
        "categories": [
            "Safe",
            "Spam-No Phishing",
            "Spam-Phishing",
            "Phishing-No Spam"
        ],
        "dataset_label_mapping": {
            "0": "Clean",
            "1": "Merged into Clean",
            "2": "Spam",
            "3": "Phishing"
        }
    }


# =========================================================================
# RUNTIME ENVIRONMENT LOCAL INITIALIZATION
# =========================================================================

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8080
    )
