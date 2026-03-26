/**
 * PII SHIELD - Global Orchestrator
 * Integrates: Tab Switching, Disk Previews, and Secure Decryption Handshake.
 */

document.addEventListener('DOMContentLoaded', () => {
    console.log("🛡️ PII Shield Engine: Fully Integrated");

    // 1. DISK PREVIEW REFRESH (The Proof of Work)
    const rawView = document.getElementById('raw-file-view');
    const sanitizedView = document.getElementById('sanitized-file-view');

    if (rawView && sanitizedView) {
        setInterval(async () => {
            try {
                const res = await fetch('/api/get-logs');
                const data = await res.json();
                rawView.innerText = data.raw;
                sanitizedView.innerText = data.sanitized;
                // Auto-scroll to show newest logs
                rawView.scrollTop = rawView.scrollHeight;
                sanitizedView.scrollTop = sanitizedView.scrollHeight;
            } catch (e) { console.warn("Log sync pending..."); }
        }, 3000);
    }
});

// 2. TAB SWITCHING (Regex vs NER)
window.switchTab = function(tab) {
    document.querySelectorAll('.tab-view').forEach(v => v.classList.add('hidden'));
    document.querySelectorAll('button[id^="btn-"]').forEach(b => {
        b.classList.remove('bg-blue-600', 'text-white', 'shadow-lg');
        b.classList.add('text-slate-500');
    });

    document.getElementById(`view-${tab}`).classList.remove('hidden');
    const btn = document.getElementById(`btn-${tab}`);
    btn.classList.add('bg-blue-600', 'text-white', 'shadow-lg');
    btn.classList.remove('text-slate-500');
};

// 3. SECURE DECRYPTION HANDSHAKE
window.openRevealModal = function(tokenId) {
    const modal = document.getElementById('decryptModal');
    document.getElementById('modalTokenID').innerText = tokenId;
    document.getElementById('revealResult').classList.add('hidden');
    modal.classList.remove('hidden');
};

window.closeModal = function() {
    document.getElementById('decryptModal').classList.add('hidden');
    document.getElementById('auditKey').value = '';
    document.getElementById('accessReason').value = '';
};

window.submitDecryption = async function() {
    const btn = document.getElementById('verifyBtn');
    const token = document.getElementById('modalTokenID').innerText;
    const key = document.getElementById('auditKey').value;
    const reason = document.getElementById('accessReason').value;

    if (!key || !reason) {
        alert("Compliance Audit Key and Reason are required.");
        return;
    }

    btn.innerHTML = `<i class="fas fa-spinner animate-spin"></i> VERIFYING...`;
    btn.disabled = true;

    try {
        // CALL THE INTEGRATED FLASK ROUTE
        const response = await fetch('/api/unlock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: token, key: key, reason: reason })
        });

        const result = await response.json();

        if (result.success) {
            document.getElementById('originalPII').innerText = result.value;
            document.getElementById('revealResult').classList.remove('hidden');
            btn.innerHTML = `<i class="fas fa-check"></i> GRANTED`;
            btn.classList.replace('bg-indigo-600', 'bg-emerald-600');
        } else {
            btn.innerHTML = `<i class="fas fa-times"></i> DENIED`;
            btn.classList.replace('bg-indigo-600', 'bg-red-600');
            setTimeout(() => {
                btn.innerHTML = "Authorize Reveal";
                btn.classList.replace('bg-red-600', 'bg-indigo-600');
                btn.disabled = false;
            }, 2000);
        }
    } catch (err) {
        btn.innerHTML = "Error";
        btn.disabled = false;
    }
};

// 4. DOCTOR NOTES (NER) SUBMISSION
window.submitDocNotes = async function() {
    const notes = document.getElementById('notes').value;
    if (!notes) return;

    await fetch('/api/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'UNSTRUCTURED', notes: notes })
    });
    document.getElementById('notes').value = '';
};



// Missing Canary Token Logic
window.triggerCanary = function() {
    const canaryCard = document.getElementById('canary-card');
    const canaryText = document.getElementById('canary-text');
    
    // Simulate the breach alert
    canaryCard.classList.remove('bg-slate-900/40', 'border-slate-800');
    canaryCard.classList.add('bg-red-500/20', 'border-red-500', 'animate-shake');
    
    canaryText.classList.remove('text-emerald-500');
    canaryText.classList.add('text-red-500');
    canaryText.innerHTML = '<i class="fas fa-biohazard"></i> BREACH DETECTED';
    
    // Push a fake log to the terminal to make it look real
    const terminal = document.getElementById('terminal');
    terminal.innerHTML = `<div class="animate-in border-l-2 border-red-500 pl-4 py-2 bg-red-500/10 rounded-r-lg text-red-400 font-mono text-xs mb-2">
        <span class="font-bold">[CRITICAL]</span> Downstream analytics pipeline attempted to query Honey-Token [canary_email_7f3a@logshield.test]. Possible data exfiltration in progress!
    </div>` + terminal.innerHTML;

    setTimeout(() => {
        canaryCard.classList.remove('animate-shake');
    }, 500);
};
