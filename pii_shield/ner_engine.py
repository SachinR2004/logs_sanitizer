# pii_shield/ner_engine.py
import spacy
from typing import List, Dict, Any

class NEREngine:
    """
    Uses AI (spaCy) to detect unstructured PII like human names, 
    cities, and company names in free-flowing text.
    """
    def __init__(self):
        # Load the small English model (en_core_web_sm) 
        # This runs entirely locally on your CPU.
        try:
            self.nlp = spacy.load("en_core_web_sm")
        except OSError:
            raise RuntimeError(
                "spaCy model not found. Run: python -m spacy download en_core_web_sm"
            )

        # We map spaCy's internal labels to our dashboard's clean labels
        self.label_map = {
            "PERSON": "PERSON_NAME",
            "GPE":    "LOCATION",    # Geo-Political Entity (cities, countries)
            "LOC":    "LOCATION",    # Non-GPE locations (mountains, waters)
            "ORG":    "ORGANIZATION"
        }

    def scan(self, text: str) -> List[Dict[str, Any]]:
        hits = []
        
        # Pass the log line through the NLP pipeline
        doc = self.nlp(text)
        
        # doc.ents contains all recognized entities
        for ent in doc.ents:
            if ent.label_ in self.label_map:
                hits.append({
                    "type":       self.label_map[ent.label_],
                    "match":      ent.text,
                    "start":      ent.start_char,
                    "end":        ent.end_char,
                    "engine":     "ner",
                    # AI is probabilistic, so confidence is lower than strict regex
                    "confidence": 0.85 
                })
                
        # Sort left-to-right for the Vault masker
        hits.sort(key=lambda h: h["start"])
        return hits
