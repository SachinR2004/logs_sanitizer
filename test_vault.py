# test_vault.py
from pii_shield.regex_engine import RegexEngine
from pii_shield.entropy_engine import EntropyEngine
from pii_shield.vault import Vault

print("Initializing engines...")
regex = RegexEngine()
entropy = EntropyEngine(threshold=3.5) 
vault = Vault(db_path="pii_shield/test_vault.db") 

# A nasty log line with mixed PII and secrets
test_line = "Admin logan.smith@company.com password:logan123456 adhar:4234 5339 2351  authenticated via AWS key AKIAIOSFODNN7EXAMPLE from IP 192.168.1.50"

print("\n--- 1. DETECTION ---")
print(f"Original: {test_line}")

# Combine hits from both engines
hits = regex.scan(test_line) + entropy.scan(test_line)
print(f"Found {len(hits)} potential PII items/secrets.")

print("\n--- 2. MASKING & ENCRYPTION ---")
# Pass the raw line and the hits into the vault
masked_line, tokens_created = vault.mask(test_line, hits)

print(f"Masked:   {masked_line}")

print("\n--- 3. VAULT STORAGE ---")
for t in tokens_created:
    print(f"Saved to SQLite: {t['token']}  ->  [Encrypted AES-256 Blob]")

print("\n--- 4. DECRYPTION TEST (ALL TOKENS) ---")
if not tokens_created:
    print("No tokens to decrypt.")
else:
    # First, let's just show one deliberate failure to prove the security still blocks bad actors
    print("[Security Check] Using WRONG audit key on the first token...")
    try:
        vault.unlock(tokens_created[0]['token'], "wrong_password_123")
        print("  ❌ UH OH! It unlocked with the wrong key!")
    except Exception as e:
        print("  ✅ Blocked successfully! (Authentication tag verification failed)\n")

    print("[Bulk Decryption] Using CORRECT audit key for all tokens...")
    real_key = "hackathon_super_secret_audit_key_2026"
    
    # Loop through every single token we just created
    for item in tokens_created:
        target_token = item['token']
        try:
            # Decrypting
            real_value = vault.unlock(target_token, real_key)
            # Format the output so the tokens align beautifully in the terminal
            print(f"  🔓 {target_token:35} -> '{real_value}' (Type: {item['type']})")
        except Exception as e:
            print(f"  ❌ Failed to decrypt {target_token}: {e}")
