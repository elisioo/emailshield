"""Phishing/BEC wording rules that read each phrase in the context of its sentence.

A phrase such as "reset your password" is not suspicious on its own: genuine security
notices say "If you didn't make this change, reset your password in the app." What matters
is whether the sentence *asks you to act through the email* (click, reply, enter, within 24
hours) or is *security advice* (if this wasn't you..., we will never ask...).

Each match is classified:
  request   - an instruction to act through this email, or a threat. Full weight.
  advisory  - security advice or a conditional notice. Reduced weight, or none when Gmail
              confirmed the sender's domain.
"""
from __future__ import annotations
import re

RULES = [
    ("PAYMENT_CHANGE", "medium", "Unusual payment or bank-details language", 24,
     (r"\b(?:wire\s+transfer|bank\s+details|change\s+(?:the|our)\s+bank|new\s+(?:bank\s+account|payment\s+details)|updated\s+bank\s+account|gift\s+cards?)\b"),
     "Payment changes and fund-transfer requests can signal business email compromise.",
     "Verify payment and banking changes using an existing trusted phone number."),
    ("CREDENTIAL_REQUEST", "medium", "Account verification or credential request", 18,
     (r"\b(?:verify\s+your\s+account|confirm\s+your\s+password|reset\s+your\s+password|provide\s+(?:your\s+)?(?:password|login|otp|verification\s+code)|account\s+will\s+be\s+(?:suspended|locked))\b"),
     "A message asks for account verification or secret information.",
     "Use the organization's known website or app instead of email links to manage accounts."),
    ("URGENCY", "low", "Urgency or pressure language", 8,
     (r"\b(?:urgent(?:ly)?|immediate(?:ly)?|act\s+now|within\s+24\s+hours|final\s+warning|right\s+away)\b"),
     "Pressure can be a phishing tactic, but urgent wording alone is not proof of fraud.",
     "Pause before acting on a request that pressures you to respond quickly."),
]

# Asking the reader to act through this email, or threatening them. Overrides advice cues.
REQUEST_CUES = re.compile(
    r"\b(?:click|tap|follow\s+(?:the|this)\s+link|link\s+below|button\s+below|below\s+link|"
    r"reply\s+(?:with|to\s+this)|send\s+(?:us|me)|enter\s+your|fill\s+(?:in|out)|"
    r"within\s+\d+\s+(?:hours?|days?)|will\s+be\s+(?:suspended|locked|closed|deleted|terminated)|"
    r"failure\s+to|avoid\s+(?:suspension|closure|losing))\b", re.I)

# Security advice and conditional notices typical of genuine account emails.
ADVICE_CUES = re.compile(
    r"\bif\s+(?:you|this|it)\s+(?:did\s*n[o']?t|did\s+not|didn't|don't|do\s+not|weren't|were\s+not|wasn't|was\s+not)\b|"
    r"\bif\s+(?:this|it)\s+(?:was|is)\s*n[o']?t\s+you\b|\bnot\s+you\s*\?|"
    r"\b(?:never|will\s+not|won't|will\s+never)\s+(?:ask|request|e-?mail|call|text)\b|"
    r"\b(?:do\s+not|don't|never)\s+(?:share|give|send|disclose|tell)\b|"
    r"\bdidn'?t\s+(?:request|make|ask|authori[sz]e)\b", re.I)

# Whole-message signal: a notice that needs no action when the reader made the change.
NOTICE_CUES = re.compile(
    r"\bif\s+(?:you|this\s+was\s+you)\s*(?:made|requested|did|initiated|authori[sz]ed)?\s*(?:this|the|it)?\s*"
    r"(?:change|request|action)?\s*,?\s*(?:there'?s|there\s+is)?\s*(?:nothing|no\s+(?:further\s+)?action)|"
    r"\b(?:you\s+can|please)\s+(?:safely\s+)?(?:ignore|disregard)\s+this\s+(?:e-?mail|message)\b", re.I)

# Rules whose wording genuine security notices routinely use.
NOTICE_RULES = {"CREDENTIAL_REQUEST", "URGENCY"}
# Payment-change requests keep full weight even from a confirmed domain: business email
# compromise is usually sent from a real, hijacked account that passes DMARC.
SENDER_DISCOUNT_RULES = {"CREDENTIAL_REQUEST", "URGENCY"}


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+", text)
    return [part.strip() for part in parts if part.strip()]


def _classify(sentence: str, rule_id: str, is_notice: bool) -> str:
    if REQUEST_CUES.search(sentence):
        return "request"
    if ADVICE_CUES.search(sentence) or (is_notice and rule_id in NOTICE_RULES):
        return "advisory"
    return "request"


def inspect_language(subject: str, body: str, sender_verified: bool = False) -> list[dict]:
    content = (subject + "\n" + body)[:240_000]
    content = content.translate({0x2019: "'", 0x2018: "'", 0x02BC: "'", 0x201C: '"', 0x201D: '"'})
    sentences = _sentences(content)
    is_notice = bool(NOTICE_CUES.search(content))
    results = []
    for identifier, level, title, weight, pattern, detail, recommendation in RULES:
        matches = []
        for sentence in sentences:
            match = re.search(pattern, sentence, re.I)
            if match:
                matches.append((match.group(0), _classify(sentence, identifier, is_notice)))
        if not matches:
            continue
        requests = [phrase for phrase, kind in matches if kind == "request"]
        context = ""
        if requests:
            evidence = requests[0]
        else:
            if sender_verified:
                continue  # Security advice from a domain Gmail confirmed: no signal.
            evidence = matches[0][0]
            weight = max(1, weight // 2)
            context = " Here it appears as security advice (for example \"if you didn't make this change\"), which genuine notices also use, so it counts less."
        if sender_verified and identifier in SENDER_DISCOUNT_RULES:
            weight = max(1, weight // 2)
            context += " The sender's domain was confirmed by Gmail, so this counts less."
        results.append({"id": identifier, "category": "Phishing and BEC", "level": level,
            "title": title, "detail": detail + context, "weight": weight,
            "evidence": evidence[:100] + ("" if requests else " (security-advice context)"),
            "recommendation": recommendation})
    return results
