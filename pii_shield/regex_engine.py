import re
from typing import List, Dict, Any


# ─────────────────────────────────────────────────────────────────────────────
# PATTERN LIBRARY
#
# Each entry is a dictionary describing one type of PII.
# Keys:
#   type        →  human-readable name for audit logs and dashboard labels
#   pattern     →  the regex pattern string
#   confidence  →  how sure are we this is real PII? (0.0 to 1.0)
#                  regex is very precise for structured data, so most are 0.95+
#   flags       →  optional regex flags (re.IGNORECASE for emails/urls)
# ─────────────────────────────────────────────────────────────────────────────

PATTERNS = [

    # ── EMAIL ─────────────────────────────────────────────────────────────────
    # Shape: characters @ domain . tld
    # Examples: john@gmail.com, john.doe+tag@company.co.in
    # [\w.\-+]+   = one or more of: word char, dot, dash, plus (the local part)
    # @           = literal @
    # [\w\-]+     = domain name
    # \.          = literal dot (escaped because . means "any char" in regex)
    # [\w\-]+     = subdomain or second part of domain
    # (\.[a-zA-Z]{2,6})+ = one or more .tld extensions (.com, .co.in, etc.)
    {
        "type"      : "EMAIL",
        "pattern"   : r"[\w.\-+]+@[\w\-]+(\.[\w\-]+)*(\.[a-zA-Z]{2,6})+",
        "confidence": 0.97,
        "flags"     : re.IGNORECASE,
    },

    {
            "type"      : "PASSWORD_CONTEXT",
            # Looks for "pwd=", "password:", "pass ", etc., then grabs the next word
            "pattern"   : r"(?i)(?:password|passwd|pass|pwd)[\s=:]+([^\s]+)",
            "confidence": 0.85,
            "flags"     : re.IGNORECASE,
        },

    # ── INDIAN PHONE NUMBER ───────────────────────────────────────────────────
    # India mobiles are 10 digits, starting with 6, 7, 8, or 9.
    # Optionally prefixed with +91 or 0.
    # Examples: 9876543210, +91-9876543210, 091 9876543210
    #
    # (\+91|0)?   = optionally starts with +91 or 0
    # [\s\-]?     = optional space or dash separator
    # [6-9]       = first digit must be 6, 7, 8, or 9 (Indian mobile rule)
    # \d{9}       = followed by exactly 9 more digits (total = 10)
    # \b          = word boundary — stops matching inside longer numbers
    {
        "type"      : "PHONE_IN",
        "pattern"   : r"(\+91|0)?[\s\-]?[6-9]\d{9}\b",
        "confidence": 0.92,
        "flags"     : 0,
    },

    # ── INTERNATIONAL PHONE ───────────────────────────────────────────────────
    # Catches phones from other countries: +1-800-555-0199, +44 20 7946 0958
    # \+          = literal + (escape it, + means "one or more" in regex)
    # [1-9]       = country code first digit (no country code starts with 0)
    # \d{1,3}     = 1 to 3 digits for country code
    # [\s\-]?     = optional separator
    # \(?\d{1,4}  = optional opening paren + area code
    # \)?         = optional closing paren
    # [\s\-]?     = separator
    # \d{1,4}     = number group
    # (repeated for typical phone formatting)
    {
        "type"      : "PHONE_INTL",
        "pattern"   : r"\+[1-9]\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{1,4}[\s\-]?\d{1,9}\b",
        "confidence": 0.85,
        "flags"     : 0,
    },

    # ── AADHAAR NUMBER ────────────────────────────────────────────────────────
    # India's national ID. Exactly 12 digits.
    # Always written as groups of 4: XXXX XXXX XXXX or XXXX-XXXX-XXXX
    # First digit is never 0 or 1 (UIDAI specification).
    #
    # \b          = word boundary (don't match inside a 16-digit card number)
    # [2-9]       = first digit is 2-9
    # \d{3}       = three more digits (first group of 4 done)
    # [\s\-]?     = optional space or dash separator
    # \d{4}       = second group of 4
    # [\s\-]?     = optional separator
    # \d{4}       = third group of 4
    # \b          = end boundary
    {
        "type"      : "AADHAAR",
        "pattern"   : r"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b",
        "confidence": 0.93,
        "flags"     : 0,
    },

    # ── PAN CARD ──────────────────────────────────────────────────────────────
    # India's tax ID. Strict format: AAAAA9999A
    # Exactly 5 uppercase letters, then 4 digits, then 1 uppercase letter.
    # Example: ABCDE1234F
    #
    # [A-Z]{5}   = exactly 5 uppercase letters
    # [0-9]{4}   = exactly 4 digits
    # [A-Z]      = exactly 1 uppercase letter
    # This pattern is SO specific that confidence is very high.
    {
        "type"      : "PAN_CARD",
        "pattern"   : r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        "confidence": 0.98,
        "flags"     : 0,
    },

    # ── CREDIT / DEBIT CARD ───────────────────────────────────────────────────
    # Most cards are 16 digits, written in groups of 4.
    # Visa starts with 4, Mastercard with 5, Rupay with 6.
    # Amex is 15 digits (4-6-5 format) — covered by the wider pattern.
    #
    # \b          = word boundary
    # [3-6]       = first digit is 3,4,5, or 6 (covers Visa/MC/Amex/Rupay)
    # \d{3}       = three more digits (first group of 4)
    # [\s\-]?     = optional separator (space or dash)
    # \d{4}       = second group
    # [\s\-]?     = optional separator
    # \d{4}       = third group
    # [\s\-]?     = optional separator
    # \d{1,4}     = fourth group (1-4 because Amex last group is 5 digits total)
    # \b          = end boundary
    {
        "type"      : "CREDIT_CARD",
        "pattern"   : r"\b[3-6]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{1,4}\b",
        "confidence": 0.95,
        "flags"     : 0,
    },

    # ── IPv4 ADDRESS ──────────────────────────────────────────────────────────
    # Four groups of 1-3 digits separated by dots.
    # Example: 192.168.1.105
    #
    # \b                = word boundary
    # (25[0-5]          = 250 to 255
    # |2[0-4]\d         = 200 to 249
    # |[01]?\d\d?)      = 0 to 199 (the ? makes the leading digit optional)
    # \.                = literal dot
    # (repeated 4 times for the four octets)
    {
        "type"      : "IP_ADDRESS",
        "pattern"   : r"\b(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        "confidence": 0.96,
        "flags"     : 0,
    },

    # ── DATE OF BIRTH ─────────────────────────────────────────────────────────
    # Common formats: 14/03/1992, 14-03-1992, 1992/03/14
    # We look for any 2-digit / 2-digit / 4-digit (or reversed year-first).
    #
    # \b            = word boundary
    # \d{1,2}       = day or month (1 or 2 digits)
    # [\/\-\.]      = separator: slash, dash, or dot
    # \d{1,2}       = month or day
    # [\/\-\.]      = separator
    # \d{2,4}       = year (2 or 4 digits)
    # \b            = end boundary
    {
        "type"      : "DATE_OF_BIRTH",
        "pattern"   : r"\b\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{2,4}\b",
        "confidence": 0.75,  # lower confidence — dates appear in non-PII contexts too
        "flags"     : 0,
    },

    # ── US SOCIAL SECURITY NUMBER ─────────────────────────────────────────────
    # Format: AAA-BB-CCCC (always 3-2-4 digit groups)
    # Example: 432-56-7890
    #
    # \b      = boundary
    # \d{3}   = three digits
    # \-      = literal dash
    # \d{2}   = two digits
    # \-      = literal dash
    # \d{4}   = four digits
    # \b      = boundary
    {
        "type"      : "SSN",
        "pattern"   : r"\b\d{3}\-\d{2}\-\d{4}\b",
        "confidence": 0.96,
        "flags"     : 0,
    },

]


# ─────────────────────────────────────────────────────────────────────────────
# THE ENGINE CLASS
# ─────────────────────────────────────────────────────────────────────────────

class RegexEngine:
    """
    Scans a single log line against all PII patterns.
    Returns a list of 'hits' — each hit describes one piece of PII found.
    """

    def __init__(self):
        # Pre-compile all patterns once at startup.
        #
        # What does "compile" mean?
        # When Python sees a regex pattern string like r"\d{4}", it needs to
        # parse it and build an internal search machine from it. This takes
        # a tiny amount of time. If you have 10,000 log lines and you parse
        # the same pattern 10,000 times, that's wasted work.
        #
        # re.compile() does the parsing ONCE and gives you back a ready-to-use
        # compiled pattern object. Much faster in a logging pipeline.
        #
        # We store them as a list of (compiled_pattern, original_config) tuples.
        self.compiled = []
        for config in PATTERNS:
            compiled_pattern = re.compile(config["pattern"], config.get("flags", 0))
            self.compiled.append((compiled_pattern, config))

    def scan(self, text: str) -> List[Dict[str, Any]]:
        """
        Scan one log line. Return a list of hit dictionaries.

        Each hit looks like:
        {
            "type"      : "EMAIL",
            "match"     : "john@gmail.com",   ← the actual text found
            "start"     : 5,                   ← character position in the line
            "end"       : 19,
            "engine"    : "regex",
            "confidence": 0.97,
        }

        The 'start' and 'end' positions are critical — the vault uses them
        to know exactly which part of the string to replace with a token.
        """

        hits = []

        for compiled_pattern, config in self.compiled:
            # finditer() returns an iterator of all non-overlapping matches.
            # Unlike findall() which just gives you strings, finditer() gives
            # you match OBJECTS that know their start and end position.
            for match in compiled_pattern.finditer(text):

                hit = {
                    "type"      : config["type"],
                    "match"     : match.group(),   # the actual matched text
                    "start"     : match.start(),   # index where it starts in the string
                    "end"       : match.end(),     # index where it ends
                    "engine"    : "regex",
                    "confidence": config["confidence"],
                }
                hits.append(hit)

        # Sort hits by their start position (left to right in the string).
        # The vault needs them in order so it can replace them one by one
        # without the positions shifting on it.
        hits.sort(key=lambda h: h["start"])

        return hits
