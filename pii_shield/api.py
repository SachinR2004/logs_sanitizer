# pii_shield/api.py
import queue
from typing import Dict, Any, Tuple
from pii_shield.vault import Vault

# Global event queue for Server-Sent Events (SSE)
# The interceptor pushes logs here, and Person B's Flask app reads from it
_event_queue = queue.Queue(maxsize=1000)

# Instantiate a single vault for API access
_vault = Vault()

def get_event_stream() -> queue.Queue:
    """
    Returns the live event queue. 
    Person B uses this to push updates to the dashboard without page refreshes.
    """
    return _event_queue

def unlock_token(token: str, audit_key: str) -> str:
    """
    Takes a token (e.g., [EMAIL::tok_1234]) and the compliance audit key.
    Returns the original PII value if the key is correct, raises error otherwise.
    """
    return _vault.unlock(token, audit_key)

def sanitize(log_line: str) -> Tuple[str, list]:
    """
    Optional direct-call method for sanitizing strings outside of the standard logger.
    (Your interceptor.py already handles the automatic logging hook).
    """
    from pii_shield.regex_engine import RegexEngine
    from pii_shield.ner_engine import NEREngine
    from pii_shield.entropy_engine import EntropyEngine
    
    # Initialize engines (in a production app, these would be cached/singletons)
    regex = RegexEngine()
    ner = NEREngine()
    entropy = EntropyEngine()
    
    hits = regex.scan(log_line) + ner.scan(log_line) + entropy.scan(log_line)
    masked_message, tokens_created = _vault.mask(log_line, hits)
    
    return masked_message, tokens_created
