# ---------------------------------------------------------
# SECTION 1: THE LIBRARIES
# ---------------------------------------------------------

import Milter  # The protocol that allows Python to 'talk' to Sendmail.
import requests # The 'Messenger' that sends data to our FastAPI AI Brain.
import sys      # Basic system tools for handling files and folders.

# ---------------------------------------------------------
# SECTION 2: THE PROTECTIVE BRIDGE (THE CLASS)
# In Python, a 'Class' is a blueprint. This blueprint tells
# our script how to act like a security guard for the mail server.
# ---------------------------------------------------------

class PCyberMilter(Milter.Base):

    def __init__(self):
        """
        This is the 'Birth' of a new mail inspection.
        Every time a new email arrives, this section sets up a blank
        notepad to record the details.
        """
        self.id = Milter.uniqueID() # Give this specific email a unique ID number.
        self.headers = {}           # A folder to store 'From', 'To', and 'Subject'.
        self.body_text = ""         # A blank page to store the actual message content.
        self.hostaddr = "0.0.0.0"   # A placeholder for the sender's IP address.

    def connect(self, hostname, family, hostaddr):
        """
        STEP 1: THE HANDSHAKE
        The moment a computer connects to our server, we grab their IP.
        This is the data our GNN (Structural Analysis) will use later.
        """
        # Sometimes the address is a list; we just want the first part (the IP).
        self.hostaddr = hostaddr[0] if isinstance(hostaddr, tuple) else hostaddr
        print(f"[{self.id}] Connection from {hostname} at {self.hostaddr}")
        
        # 'CONTINUE' tells Sendmail: 'Everything is fine so far, keep going.'
        return Milter.CONTINUE

    def header(self, name, hval):
        """
        STEP 2: SCANNING THE ENVELOPE
        This runs for every header (Subject, Date, etc.). We save them
        into our 'headers' folder to send to the AI later.
        """
        self.headers[name] = hval
        return Milter.CONTINUE

    def body(self, chunk):
        """
        STEP 3: READING THE LETTER
        Emails arrive in small 'chunks.' We catch each chunk and 
        glue them together into one long string of text (self.body_text).
        """
        # We 'decode' the bytes into human-readable text.
        self.body_text += chunk.decode('utf-8', errors='ignore')
        return Milter.CONTINUE

    def eom(self):
        """
        STEP 4: THE MOMENT OF TRUTH (End Of Message)
        The email is finished. Now we package everything up and
        send it to the RTX 2060 for a 'Kill or Allow' decision.
        """
        print(f"[{self.id}] Sending to AI: {self.headers.get('Subject')}")

        # This is the 'Package' we send to our FastAPI AI Engine.
        payload = {
            "subject": self.headers.get('Subject', ''),
            "body": self.body_text,
            "sender_ip": self.hostaddr
        }
        
        try:
            # We send the package to Port 8080 (where ai_engine.py is listening).
            # 'timeout=240' means we wait up to 4 minutes for the AI to 'think.'
            response = requests.post("http://127.0.0.1:8080/analyze", json=payload, timeout=240)
            result = response.json()

            # If the AI Brain says 'REJECT', we tell Sendmail to drop the email.
            if result.get('decision') == "REJECT":
                # 550 is the official 'Error' code that tells the sender: 'Blocked!'
                self.setreply('550', '5.7.1', 'PCyber AI detected Malicious Intent')
                print(f"[{self.id}] AI VERDICT: REJECTED")
                return Milter.REJECT
                
        except Exception as e:
            # If the AI engine is down, we don't want to crash the whole mail server.
            # We print an error and let the mail pass (Fail-Open security).
            print(f"AI Bridge Error: {e}")
            
        print(f"[{self.id}] AI VERDICT: ACCEPTED")
        return Milter.ACCEPT

# ---------------------------------------------------------
# SECTION 3: THE ON-SWITCH
# ---------------------------------------------------------

def main():
    # This is the 'Socket'—the physical-style plug Sendmail uses to talk to us.
    socketname = "inet:8000@localhost"
    
    # We tell the Milter library to use our 'PCyberMilter' blueprint.
    Milter.factory = PCyberMilter
    
    print(f"AI Milter Bridge is listening on port 8000...")
    
    # This starts the infinite loop that keeps the bridge active.
    Milter.runmilter("pcyber_filter", socketname, 240)

if __name__ == "__main__":
    main()
