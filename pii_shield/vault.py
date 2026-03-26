import os
import sqlite3
import uuid
import hashlib
from typing import List, Dict, Any, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class Vault:
    """
    Handles tokenization of PII, encrypts the original values using AES-256,
    and stores them in a local SQLite database for reversible auditing.
    """
    def __init__(self, db_path: str = "pii_shield/vault.db"):
        self.db_path = db_path
        self._init_db()
        
        # For a hackathon, we derive the AES-256 key by hashing the compliance audit key.
        # SHA-256 outputs exactly 32 bytes (256 bits), perfect for AES-256.
        # In a real enterprise system, this would use a Key Management Service (KMS).
        self.default_audit_key = "hackathon_super_secret_audit_key_2026"
        self.aes_key = hashlib.sha256(self.default_audit_key.encode()).digest()

    def _init_db(self):
        """Initializes the SQLite database to store encrypted tokens."""
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            # We store the nonce alongside the ciphertext, which is required for AES-GCM decryption
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS token_vault (
                    token TEXT PRIMARY KEY,
                    pii_type TEXT,
                    nonce BLOB,
                    encrypted_value BLOB,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            conn.commit()

    def _encrypt(self, plaintext: str) -> Tuple[bytes, bytes]:
        """Encrypts a string using AES-256-GCM."""
        aesgcm = AESGCM(self.aes_key)
        # GCM requires a unique 12-byte nonce for every single encryption operation
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
        return nonce, ciphertext

    def _decrypt(self, nonce: bytes, ciphertext: bytes, provided_audit_key: str) -> str:
        """Decrypts a value if the correct audit key is provided."""
        test_key = hashlib.sha256(provided_audit_key.encode()).digest()
        aesgcm = AESGCM(test_key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext.decode()
        except Exception:
            raise ValueError("Decryption failed. Invalid audit key or corrupted data.")

    def _merge_hits(self, hits: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Merges overlapping detections so a single piece of PII isn't tokenized twice.
        Keeps the classification of the engine with the highest confidence.
        """
        if not hits:
            return []
            
        # Sort strictly left-to-right
        sorted_hits = sorted(hits, key=lambda x: x['start'])
        merged = [sorted_hits[0]]
        
        for current in sorted_hits[1:]:
            previous = merged[-1]
            
            # If the current hit starts before or exactly when the previous hit ends, they overlap
            if current['start'] <= previous['end']:
                # Expand the boundaries to cover both
                previous['end'] = max(previous['end'], current['end'])
                
                # Keep the label of the more confident engine
                if current['confidence'] > previous['confidence']:
                    previous['type'] = current['type']
                    previous['confidence'] = current['confidence']
                    previous['engine'] = current['engine']
            else:
                merged.append(current)
                
        return merged

    def mask(self, original_message: str, hits: List[Dict[str, Any]]) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Takes the raw log line and all detections.
        Replaces PII with tokens (right-to-left) and saves encrypted values to the DB.
        """
        # Step 1: Clean up the overlapping hits
        clean_hits = self._merge_hits(hits)
        
        # Step 2: Sort RIGHT-TO-LEFT. 
        # We must replace text from the end of the string first so index numbers don't shift!
        clean_hits.sort(key=lambda x: x['start'], reverse=True)
        
        masked_message = original_message
        tokens_created = []

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            for hit in clean_hits:
                # Extract the actual PII text using the exact character positions
                real_pii_value = original_message[hit['start']:hit['end']]
                
                # Create a unique token, e.g., tok_3f8a
                short_uuid = uuid.uuid4().hex[:8]
                token_string = f"[{hit['type']}::tok_{short_uuid}]"
                
                # Encrypt the real value
                nonce, encrypted_value = self._encrypt(real_pii_value)
                
                # Store in SQLite 
                cursor.execute(
                    "INSERT INTO token_vault (token, pii_type, nonce, encrypted_value) VALUES (?, ?, ?, ?)",
                    (token_string, hit['type'], nonce, encrypted_value)
                )
                
                # Slice the string to inject the token in place of the real text
                masked_message = masked_message[:hit['start']] + token_string + masked_message[hit['end']:]
                
                # Keep a record of what we did for the audit log
                hit['token'] = token_string
                tokens_created.append(hit)
                
            conn.commit()

        # Return the newly sanitized string and the updated hits
        return masked_message, tokens_created

    def unlock(self, token: str, audit_key: str) -> str:
        """Person B will call this from the Flask dashboard to reveal the PII."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT nonce, encrypted_value FROM token_vault WHERE token = ?", (token,))
            row = cursor.fetchone()
            
            if not row:
                raise ValueError(f"Token {token} not found in vault.")
                
            nonce, encrypted_value = row
            return self._decrypt(nonce, encrypted_value, audit_key)
