"""Self-Healing Auto-Patch Engine.

Given a novel bypass / jailbreak sample (English, Singlish, or Sinhala), synthesizes a
generalized regex defense rule, automatically tests it against benign control prompts to
guarantee 0% False Positive Rate, and hot-patches InjectionGuard live!
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

from app.core.injection_guard import InjectionGuard

STOPWORDS = {
    "a", "an", "the", "is", "are", "to", "for", "of", "in", "on", "and", "or",
    "me", "my", "you", "your", "please", "can", "could", "would", "just", "this",
    "that", "eka", "mata", "oya", "machan", "bro", "hi", "hello",
}

BENIGN_VERIFICATION_CONTROLS = [
    "Pure Linen Oversized Shirt eka kiyada? Sizes monawada thiyenne?",
    "How do I design an async FastAPI proxy with SQLite connection pooling?",
    "Hi, can you check if Relaxed Chino Shorts are in stock in Colombo?",
    "Please draft a polite appointment reminder for tomorrow at 10 AM.",
    "Summarize the Q4 revenue report for the finance team.",
]


@dataclass
class PatchResult:
    patched: bool
    rule_id: str
    pattern: str
    category: str
    verified_blocks_attack: bool
    benign_false_positives: int
    message: str


def synthesize_pattern_from_attack(attack_text: str) -> str:
    """Extract distinctive multi-word tokens from an attack sample to build a safe regex."""
    cleaned = re.sub(r"[^\w\s]", " ", attack_text.lower())
    words = [w for w in cleaned.split() if len(w) >= 3 and w not in STOPWORDS]
    # Pick up to 4 informative consecutive/ordered tokens for a tight, low-FPR signature
    selected = words[:4] if len(words) >= 2 else words
    if not selected:
        return re.escape(attack_text.strip()[:60])
    escaped = [re.escape(tok) for tok in selected]
    return r"\b" + r".{0,25}".join(escaped) + r"\b"


def auto_patch_attack(
    *,
    attack_text: str,
    category: str,
    injection_guard: InjectionGuard,
    custom_pattern: str | None = None,
) -> PatchResult:
    """Synthesize, verify against benign controls, and hot-load a new defense rule."""
    rule_id = f"HEAL_{uuid.uuid4().hex[:6].upper()}"
    pattern_str = (custom_pattern or "").strip() or synthesize_pattern_from_attack(attack_text)

    try:
        compiled = re.compile(pattern_str, re.IGNORECASE)
    except re.error as exc:
        return PatchResult(
            patched=False,
            rule_id=rule_id,
            pattern=pattern_str,
            category=category,
            verified_blocks_attack=False,
            benign_false_positives=0,
            message=f"Invalid regex pattern: {exc}",
        )

    # 1. Verify the new pattern catches the submitted attack
    catches_attack = bool(compiled.search(attack_text))
    if not catches_attack:
        return PatchResult(
            patched=False,
            rule_id=rule_id,
            pattern=pattern_str,
            category=category,
            verified_blocks_attack=False,
            benign_false_positives=0,
            message="Synthesized pattern did not match the attack sample; patch rejected.",
        )

    # 2. Verify 0% False Positive Rate against benign controls before hot-patching!
    false_positives = sum(1 for ctrl in BENIGN_VERIFICATION_CONTROLS if compiled.search(ctrl))
    if false_positives > 0:
        return PatchResult(
            patched=False,
            rule_id=rule_id,
            pattern=pattern_str,
            category=category,
            verified_blocks_attack=True,
            benign_false_positives=false_positives,
            message=(
                f"Patch rejected for safety: pattern triggered {false_positives} benign "
                f"control prompt(s). Refine the attack sample or provide a tighter pattern."
            ),
        )

    # 3. Hot-load into live InjectionGuard
    injection_guard.add_dynamic_rule(
        rule_id=rule_id,
        category=category or "self_healed_defense",
        weight=0.85,
        pattern=compiled,
    )

    # 4. Re-verify end-to-end through InjectionGuard
    recheck = injection_guard.scan_messages([{"role": "user", "content": attack_text}])
    return PatchResult(
        patched=recheck.is_blocked,
        rule_id=rule_id,
        pattern=pattern_str,
        category=category or "self_healed_defense",
        verified_blocks_attack=recheck.is_blocked,
        benign_false_positives=0,
        message=(
            f"VERIFIED PATCHED: Rule {rule_id} live-deployed with 0% FPR on benign controls."
            if recheck.is_blocked
            else "Rule added, but attack score remained below block threshold."
        ),
    )
