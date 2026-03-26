import os
import json
import time
import logging
from flask import Flask, render_template, request, jsonify, Response, current_app

# 1. THE HANDSHAKE: Import Person A's API and Interceptor
# 1. THE HANDSHAKE: Import Person A's API and Interceptor directly
from pii_shield.api import get_event_stream, unlock_token
from pii_shield.interceptor import PIIHandler
app = Flask(__name__)

LOG_DIR = 'logs'
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

# --- THE MAGIC HOOK ---
# We attach your custom PIIHandler to the Python logger.
# We point the output paths to the 'logs' folder so the UI can read them!
try:
    pii_handler = PIIHandler(
        masked_log_path=f"{LOG_DIR}/sanitized.log",
        audit_log_path=f"{LOG_DIR}/audit.log"
    )
    logging.getLogger().addHandler(pii_handler)
    logging.getLogger().setLevel(logging.INFO)
except NameError:
    pass # Fallback if PIIHandler didn't import

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/vault')
def vault():
    return render_template('vault.html')

@app.route('/report')
def report():
    return render_template('report.html')

# 2. INTEGRATED SUBMISSION ROUTE

# 3. INTEGRATED UNLOCK ROUTE (For vault.html)
@app.route('/api/unlock', methods=['POST'])
def unlock():
    data = request.json
    token = data.get('token')
    key = data.get('key')
    
    try:
        # Call Person A's Vault logic
        original_value = unlock_token(token, key)
        return jsonify({"success": True, "value": original_value})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 403

# 4. INTEGRATED SSE STREAM
# 2. INTEGRATED SUBMISSION ROUTE
@app.route('/api/submit', methods=['POST'])
def submit():
    data = request.json
    timestamp = time.strftime('%H:%M:%S')
    
    # FIX 1: Smarter parsing. If 'notes' exists and isn't empty, use it. 
    # Otherwise, parse the registration form.
    if data.get('notes'):
        raw_content = f"CLINICAL NOTE: {data.get('notes')}"
    else:
        raw_content = f"REGISTRATION: {data.get('name')} | {data.get('email')} | {data.get('aadhaar')}"

    # Write the raw version to disk
    log_entry_raw = f"[{timestamp}] RAW: {raw_content}"
    with open(f'{LOG_DIR}/raw_app.log', 'a') as f:
        f.write(log_entry_raw + "\n")

    # FIX 2: Explicitly use the root logger to guarantee interception
    logging.getLogger().info(raw_content)

    return jsonify({"status": "success"}), 200

# ... (Keep your unlock route the same) ...

# 4. INTEGRATED SSE STREAM
@app.route('/stream')
def stream():
    def event_stream():
        event_queue = get_event_stream()
        while True:
            log_data = event_queue.get() 
            yield f"data: {json.dumps(log_data)}\n\n"
            
    # FIX 3: Anti-buffering headers force the browser terminal to update instantly
    return Response(event_stream(), mimetype="text/event-stream", headers={
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no'
    })
    
# Helper for the Disk Preview
@app.route('/api/get-logs')
def get_logs():
    try:
        with open(f'{LOG_DIR}/raw_app.log', 'r') as f:
            raw = f.readlines()[-6:]
        with open(f'{LOG_DIR}/sanitized.log', 'r') as f:
            sanitized = f.readlines()[-6:]
        return jsonify({"raw": "".join(raw), "sanitized": "".join(sanitized)})
    except:
        return jsonify({"raw": "Initializing...", "sanitized": "Initializing..."})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
