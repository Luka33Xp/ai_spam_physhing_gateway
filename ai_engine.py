# ---------------------------------------------------------
# SECTION 1: THE TOOLKITS (IMPORTS)
# In Python, we 'import' pre-written code (libraries) so we
# don't have to build everything from scratch.
# ---------------------------------------------------------

# FastAPI is our 'waiter.' It takes orders (requests) and delivers results.
from fastapi import FastAPI, Request 

# Transformers is the library for BERT, our language-processing 'Brain.'
from transformers import BertTokenizer, BertForSequenceClassification

# Torch (PyTorch) is the engine under the hood that runs the math for AI.
import torch

# Uvicorn is the actual server that keeps the code running and listening.
import uvicorn

# ---------------------------------------------------------
# SECTION 2: INITIALIZATION
# Here we set up the AI model before the server starts.
# ---------------------------------------------------------

# Create the 'app' instance. This is the main object of our server.
app = FastAPI()

# Tell the code which 'Brain' model to use from the internet (HuggingFace).
MODEL_NAME = "bert-base-uncased" 

# The Tokenizer is like a translator; it turns human words into numbers the AI understands.
tokenizer = BertTokenizer.from_pretrained(MODEL_NAME)

# This loads the actual BERT model. 'num_labels=4' means it can sort mail into 4 categories.
model = BertForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=4)

# Here we check for your RTX 2060 GPU ('cuda'). 
# AI runs much faster on a Graphics Card than a standard Processor (CPU).
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

# We move the entire model into the GPU memory for high-speed performance.
model.to(device)

# Set the model to 'eval' (evaluation) mode. 
# This tells the AI we are 'testing' or 'running' it, not 'training' it.
model.eval()

# GNN Simulation: This is a list of 'Bad Guys' IPs. 
# In a real system, this would be a massive, ever-changing database.
malicious_clusters = ["127.0.0.1"]

# ---------------------------------------------------------
# SECTION 3: THE ANALYSIS FUNCTION
# This is the 'Logic Gate' that runs every time an email arrives.
# ---------------------------------------------------------

# @app.post creates a 'URL path' (/analyze). 
# 'async' means the server can handle multiple emails at once without getting stuck.
@app.post("/analyze")
async def analyze_email(request: Request):
    
    # 'await request.json()' pauses the code for a split-second to grab 
    # the email data sent by our Milter script.
    data = await request.json()
    
    # We pull specific details out of the email: The Subject, Body, and Sender IP.
    subject = data.get("subject", "")
    body = data.get("body", "")
    sender_ip = data.get("sender_ip", "0.0.0.0")

    # PILLAR 1: SEMANTIC INTENT ANALYSIS (BERT)
    # We combine the subject and body with a '[SEP]' marker to help BERT distinguish them.
    full_text = f"{subject} [SEP] {body}"
    
    # Turn the text into 'Tensors' (complex math grids). 
    # 'truncation=True' ensures if the email is too long, we don't crash the GPU.
    inputs = tokenizer(full_text, return_tensors="pt", truncation=True, padding=True, max_length=512).to(device)
    
    # 'with torch.no_grad()' tells the computer: 'Don't do extra math to learn, just give me the answer.'
    # This saves a lot of memory and power.
    with torch.no_grad():
        outputs = model(**inputs)
        
        # 'argmax' looks at the AI's 4 category scores and picks the one with the highest confidence.
        # .item() converts that complex AI data back into a simple number (0, 1, 2, or 3).
        prediction = torch.argmax(outputs.logits, dim=1).item()

    # PILLAR 2: STRUCTURAL ANOMALY DETECTION (GNN Logic)
    # This is a simple 'Boolean' check: Is the sender's IP in our 'Bad Guy' list?
    is_structural_threat = sender_ip in malicious_clusters
    
    # HYBRID FUSION: THE FINAL DECISION
    # If BERT says it's not Category 0 (Clean) OR the IP is bad, we REJECT.
    if prediction != 0 or is_structural_threat:
        decision = "REJECT"
        
        # We explain WHY we rejected it. This provides 'Explainable AI' (XAI) for the user.
        if prediction != 0:
            reason = f"Semantic Intent (Category {prediction})"
        else:
            reason = "Structural Anomaly"
    else:
        # If both checks pass, the email is safe.
        decision = "ACCEPT"
        reason = "Clean"

    # Print the result to the screen so we can watch the AI think in real-time.
    print(f"Hybrid Result: {decision} | Reason: {reason} | IP: {sender_ip}")
    
    # Send the final verdict back to the Milter script.
    return {"decision": decision, "reason": reason}

# ---------------------------------------------------------
# SECTION 4: STARTING THE SERVER
# This is the 'On Switch' for the entire script.
# ---------------------------------------------------------
if __name__ == "__main__":
    # Start the engine on Port 8080.
    uvicorn.run(app, host="127.0.0.1", port=8080)
