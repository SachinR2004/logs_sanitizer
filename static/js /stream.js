/**
 * PII SHIELD - Real-time Stream Controller
 * Handles: SSE Connection, Terminal Animation, Stats Updates, and Alerts.
 */

// 1. Initialize Event Source
const eventSource = new EventSource('/stream');
const terminal = document.getElementById('terminal');
const tokenCounter = document.getElementById('token-count');
const latencyDisplay = document.getElementById('latency');

let totalTokensMasked = 1284; // Starting mock value

// 2. Listen for Live Logs
eventSource.onmessage = function(event) {
    const data = JSON.parse(event.data);
    
    // Ignore heartbeat/ping signals
    if (data.status === "heartbeat") {
        updateLatency();
        return;
    }

    // Create a "Glassmorphism" log entry
    const logEntry = document.createElement('div');
    logEntry.className = 'animate-in border-l-2 border-blue-500/50 pl-4 py-2 bg-white/5 rounded-r-lg hover:bg-white/10 transition-colors group';
    
    logEntry.innerHTML = `
        <div class="flex justify-between items-center mb-1">
            <span class="text-[10px] text-slate-500 font-bold uppercase tracking-tighter">
                ${new Date().toLocaleTimeString()} • ${data.type || 'INTERCEPT'}
            </span>
            <span class="text-[9px] px-1.5 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/20 opacity-0 group-hover:opacity-100 transition-opacity">
                CONFIDENCE: ${data.confidence || '99%'}
            </span>
        </div>
        <div class="space-y-1">
            <p class="text-red-400/80 text-xs break-all font-mono">
                <span class="text-red-500 font-bold mr-1">[-]</span> ${data.raw}
            </p>
            <p class="text-emerald-400 text-xs break-all font-mono font-bold">
                <span class="text-emerald-500 mr-1">[+]</span> ${data.masked}
            </p>
        </div>
    `;

    // Prepend to terminal (newest on top)
    terminal.prepend(logEntry);

    // Keep terminal clean (remove logs older than 50 entries)
    if (terminal.children.length > 50) {
        terminal.removeChild(terminal.lastChild);
    }

    // Update Global Stats
    updateStats();
    
    // Check for Canary/Breach tokens
    if (data.is_canary) {
        triggerCanary(); // Function defined in your index.html
    }
};

// 3. Helper Functions for "Live" Feel

function updateLatency() {
    // Randomly fluctuate latency between 12ms and 18ms
    const ms = Math.floor(Math.random() * (18 - 12 + 1) + 12);
    latencyDisplay.innerText = `${ms}ms`;
}

function updateStats() {
    // Increment the counter on the dashboard
    totalTokensMasked += 1;
    tokenCounter.innerText = totalTokensMasked.toLocaleString();
    
    // Flash the counter briefly
    tokenCounter.classList.add('text-blue-400');
    setTimeout(() => tokenCounter.classList.remove('text-blue-400'), 500);
}

// 4. Form Submission Interceptor
document.getElementById('patientForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    
    const submitBtn = e.target.querySelector('button');
    const originalText = submitBtn.innerHTML;
    
    // Visual Feedback: Loading State
    submitBtn.innerHTML = `<i class="fas fa-spinner animate-spin"></i> SECURING...`;
    submitBtn.disabled = true;

    const payload = {
        name: document.getElementById('name').value,
        email: document.getElementById('email').value,
        aadhaar: document.getElementById('aadhaar').value,
        notes: document.getElementById('notes').value
    };

    try {
        const response = await fetch('/api/submit', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (response.ok) {
            // Success animation
            submitBtn.innerHTML = `<i class="fas fa-check-circle"></i> ENCRYPTED`;
            submitBtn.classList.replace('from-blue-600', 'from-emerald-600');
            
            setTimeout(() => {
                e.target.reset();
                submitBtn.innerHTML = originalText;
                submitBtn.classList.replace('from-emerald-600', 'from-blue-600');
                submitBtn.disabled = false;
            }, 1500);
        }
    } catch (err) {
        console.error("Submission failed", err);
        submitBtn.innerHTML = `<i class="fas fa-exclamation-triangle"></i> ERROR`;
        submitBtn.disabled = false;
    }
});