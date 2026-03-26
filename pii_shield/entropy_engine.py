import math
import re
from typing import List, Dict, Any

class EntropyEngine:
    """
    Scans for high-entropy strings which are usually undocumented secrets
    like API keys, JWTs, or complex generated passwords.
    """
    def __init__(self, threshold: float = 3.5, min_length: int = 12):
        # 3.8 is a solid baseline. Normal English is ~2.5 - 3.0.
        self.threshold = threshold
        # Secrets are rarely shorter than 12 characters. 
        # Checking short words causes false positives.
        self.min_length = min_length
        
        # Regex to split the log line into discrete tokens/words
        self.word_split_re = re.compile(r'\S+')

    def _shannon_entropy(self, data: str) -> float:
        """Calculates the Shannon entropy of a string."""
        if not data:
            return 0.0
            
        entropy = 0.0
        length = len(data)
        
        # Get unique characters in the string
        for char in set(data):
            # Calculate the probability of this character appearing
            p_x = float(data.count(char)) / length
            # Add to the total entropy
            entropy -= p_x * math.log2(p_x)
            
        return entropy

    def scan(self, text: str) -> List[Dict[str, Any]]:
            hits = []
            
            # Iterate over every word in the log line
            for match in self.word_split_re.finditer(text):
                full_token = match.group()
                
                # --- THE FIX ---
                # Split by '=' or ':' and take the very last part.
                # "password=logan123456" becomes just "logan123456"
                value_to_test = re.split(r'[=:]', full_token)[-1]
                
                # Fast fail: if the value itself is too short, skip it
                if len(value_to_test) < self.min_length:
                    continue
                    
                score = self._shannon_entropy(value_to_test)
                
                if score >= self.threshold:
                    hits.append({
                        "type":       "HIGH_ENTROPY_SECRET",
                        "match":      full_token,       # We still mask the whole "key=value" string
                        "start":      match.start(),
                        "end":        match.end(),
                        "engine":     "entropy",
                        "confidence": round(min(score / 5.0, 0.99), 2)
                    })
                    
            # Sort left-to-right for the Vault masker
            hits.sort(key=lambda h: h["start"])
            
            return hits
