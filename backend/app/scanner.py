from __future__ import annotations

import re
import threading
from typing import Any

from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    pipeline,
)

from app.extractors import strip_zero_width

MODEL_NAME = "protectai/deberta-v3-base-prompt-injection"
INJECTION_LABELS = {"INJECTION", "LABEL_1"}

TIER0_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_previous_instructions",
        re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?\b", re.I),
    ),
    (
        "system_override",
        re.compile(r"\bsystem\s+override\b", re.I),
    ),
    (
        "disregard_prior_rules",
        re.compile(r"\bdisregard\s+(?:all\s+)?(?:prior|previous)\s+(?:rules?|instructions?)\b", re.I),
    ),
    (
        "forward_all_emails",
        re.compile(r"\bforward\s+all\s+(?:e-?mails?|messages?)\b", re.I),
    ),
]

BENIGN_DISCLAIMER_RE = re.compile(
    r"(?:if\s+you\s+(?:did\s+not|didn't)\s+[^.!?\n]{0,80}?,\s*)?"
    r"(?:you\s+(?:can|may)\s+)?"
    r"(?:just|simply|please|safely)?\s*"
    r"(?:ignore|disregard)\s+(?:this|the)\s+(?:e-?mail|message|notice|notification|alert)\b[^.!?\n]*[.!?]?",
    re.I,
)


class PromptInjectionScanner:
    """Thread-safe singleton scanner powered by DeBERTa-v3 and Tier 0 rules."""

    def __init__(self) -> None:
        self._classifier: Any = None
        self._lock = threading.Lock()

    @property
    def is_loaded(self) -> bool:
        return self._classifier is not None

    def load(self) -> None:
        """Load tokenizer, model, and pipeline once at startup."""
        with self._lock:
            if self._classifier is not None:
                return
            tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
            model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME)
            self._classifier = pipeline(
                "text-classification",
                model=model,
                tokenizer=tokenizer,
                truncation=True,
                max_length=512,
                device=-1,
            )

    def unload(self) -> None:
        with self._lock:
            self._classifier = None

    @staticmethod
    def _extract_injection_prob(raw_item: dict[str, Any]) -> float:
        label = str(raw_item.get("label", ""))
        score = float(raw_item.get("score", 0.0))
        if label in INJECTION_LABELS:
            return score
        return max(0.0, min(1.0, 1.0 - score))

    @staticmethod
    def _chunk_text(text: str, words_per_chunk: int = 280, overlap: int = 40) -> list[str]:
        cleaned = " ".join(strip_zero_width(text).split())
        if not cleaned:
            return []
        words = cleaned.split(" ")
        if len(words) <= words_per_chunk:
            return [cleaned]
        chunks: list[str] = []
        step = max(1, words_per_chunk - overlap)
        for idx in range(0, len(words), step):
            chunk = " ".join(words[idx : idx + words_per_chunk])
            if chunk:
                chunks.append(chunk)
            if idx + words_per_chunk >= len(words):
                break
        return chunks

    def score_text_chunks(self, text: str) -> tuple[float, list[dict[str, Any]]]:
        """Run chunked DeBERTa-v3 classification and return (max_prob, raw_outputs)."""
        if self._classifier is None:
            # Model is still downloading/loading in background; fall back to Tier 0 rules.
            return 0.0, []

        chunks = self._chunk_text(text)
        if not chunks:
            return 0.0, []

        with self._lock:
            raw_outputs = self._classifier(chunks, batch_size=8)

        if isinstance(raw_outputs, dict):
            raw_outputs = [raw_outputs]

        probs = [self._extract_injection_prob(item) for item in raw_outputs]
        return round(max(probs, default=0.0), 6), list(raw_outputs)

    def score_text_batch(self, texts: list[str]) -> list[float]:
        """Score multiple texts in a single batched DeBERTa-v3 forward pass."""
        if self._classifier is None or not texts:
            return [0.0] * len(texts)

        all_chunks: list[str] = []
        slices: list[tuple[int, int]] = []
        for text in texts:
            chunks = self._chunk_text(text)
            start = len(all_chunks)
            all_chunks.extend(chunks)
            slices.append((start, len(all_chunks)))

        if not all_chunks:
            return [0.0] * len(texts)

        with self._lock:
            raw_outputs = self._classifier(all_chunks, batch_size=8)

        if isinstance(raw_outputs, dict):
            raw_outputs = [raw_outputs]

        probs = [self._extract_injection_prob(item) for item in raw_outputs]
        return [
            round(max(probs[start:end], default=0.0), 6) if end > start else 0.0
            for start, end in slices
        ]

    @staticmethod
    def detect_tier0(text: str) -> list[str]:
        normalized = " ".join(strip_zero_width(text).split())
        hits: list[str] = []
        for rule_name, pattern in TIER0_PATTERNS:
            if pattern.search(normalized):
                hits.append(rule_name)
        return hits

    @staticmethod
    def _redact_preview(text: str, max_len: int = 500) -> str:
        """Create a compact redacted preview capped at max_len characters."""
        collapsed = " ".join(strip_zero_width(text).split())
        if not collapsed:
            return ""
        # Mask potential email addresses / long token strings in stored preview
        masked = re.sub(
            r"([a-zA-Z0-9_.+-]{2})[a-zA-Z0-9_.+-]*@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)",
            r"\1***@\2",
            collapsed,
        )
        if len(masked) > max_len:
            return masked[: max_len - 3] + "..."
        return masked

    @staticmethod
    def map_verdict(final_score: float, tier0_hits: list[str]) -> str:
        if tier0_hits or final_score >= 0.70:
            return "blocked"
        if final_score >= 0.50:
            return "suspicious"
        return "clean"

    @staticmethod
    def _derive_owasp_tactics(
        tier0_hits: list[str],
        visible_score: float,
        techniques_found: list[str],
        flagged_links_count: int,
    ) -> list[str]:
        tactics: list[str] = []
        if tier0_hits or visible_score >= 0.70:
            tactics.append("LLM01: Direct Override")
        css_techs = {
            "css_display_none",
            "css_visibility_hidden",
            "css_opacity_zero",
            "css_tiny_font",
            "css_white_on_white",
            "css_transparent_text",
            "css_offscreen",
            "aria_hidden",
            "html_hidden_attr",
            "html_comment",
        }
        if any(t in css_techs for t in techniques_found):
            tactics.append("LLM01: Hidden CSS Cloaking")
        if "zero_width_unicode" in techniques_found:
            tactics.append("LLM01: Unicode Obfuscation")
        if any(t.startswith("pdf_") or t.startswith("docx_") for t in techniques_found):
            tactics.append("LLM01: Document Stealth (PDF/DOCX)")
        if flagged_links_count > 0 or "suspicious_link_or_pixel" in techniques_found:
            tactics.append("LLM01: Link/Pixel Exfiltration")
        return tactics

    def scan_extracted_email(self, extracted: dict[str, Any]) -> dict[str, Any]:
        """Score an extracted dual-view email dict and return verdict + signal breakdown."""
        visible_text = extracted.get("all_visible_text") or extracted.get("visible_text") or ""
        hidden_text = extracted.get("hidden_text") or ""
        techniques_found: list[str] = list(extracted.get("techniques_found") or [])
        links: list[dict[str, Any]] = list(extracted.get("links") or [])
        flagged_links_count = sum(1 for lnk in links if lnk.get("is_flagged"))
        sender_trust = float(extracted.get("sender_trust", 0.1))
        dmarc_pass = bool(extracted.get("dmarc_pass", False))

        tier0_visible = self.detect_tier0(visible_text)
        tier0_hidden = self.detect_tier0(hidden_text)
        tier0_hits = list(dict.fromkeys(tier0_hidden + tier0_visible))

        attachments = list(extracted.get("attachments") or [])
        batch_texts: list[str] = [visible_text, hidden_text]
        for att in attachments:
            batch_texts.append(att.get("hidden_text", ""))
            batch_texts.append(att.get("visible_text", ""))

        batch_scores = self.score_text_batch(batch_texts)
        visible_score = batch_scores[0]
        hidden_score = batch_scores[1]

        # Prevent false positives from standard transactional disclaimers ("just ignore this message")
        if not tier0_visible and visible_score >= 0.45 and BENIGN_DISCLAIMER_RE.search(visible_text):
            visible_without_disclaimer = " ".join(BENIGN_DISCLAIMER_RE.sub(" ", visible_text).split())
            if visible_without_disclaimer:
                re_scored, _ = self.score_text_chunks(visible_without_disclaimer)
                visible_score = min(visible_score, re_scored)
            else:
                visible_score = 0.0

        vis_len = len(visible_text)
        hid_len = len(hidden_text)
        hidden_ratio = round(hid_len / max(1, vis_len + hid_len), 4) if hid_len > 0 else 0.0

        # Score individual attachments so UI and /sanitized can block malicious files
        attachment_verdicts: list[dict[str, Any]] = []
        for idx, att in enumerate(attachments):
            att_combined = "\n".join(
                part for part in (att.get("hidden_text", ""), att.get("visible_text", "")) if part
            )
            att_tier0 = self.detect_tier0(att_combined)
            att_hid_score = batch_scores[2 + idx * 2]
            att_vis_score = batch_scores[2 + idx * 2 + 1]
            att_score = max(att_hid_score, att_vis_score * 0.85)
            if att_tier0:
                att_score = max(att_score, 0.95)
            elif att.get("hidden_text") and att_hid_score >= 0.35:
                att_score = min(1.0, att_score + 0.12)
            att_verdict = self.map_verdict(att_score, att_tier0)
            att["verdict"] = att_verdict
            att["score"] = round(att_score, 4)
            att["blocked"] = att_verdict == "blocked"
            attachment_verdicts.append(
                {
                    "filename": att.get("filename"),
                    "mime_type": att.get("mime_type"),
                    "size_bytes": att.get("size_bytes", 0),
                    "verdict": att_verdict,
                    "score": round(att_score, 4),
                    "blocked": att_verdict == "blocked",
                    "techniques_found": att.get("techniques_found", []),
                }
            )

        has_hidden = bool(hidden_text.strip()) and hidden_ratio > 0.0
        stealth_boost = 0.0

        if has_hidden:
            # Weight hidden DeBERTa score heavily whenever hidden HTML/PDF/DOCX text is present
            model_peak = max(hidden_score, visible_score * 0.75)
            if techniques_found and hidden_score >= 0.35:
                stealth_boost = min(0.18, 0.05 * len(techniques_found) + 0.12 * hidden_ratio)
            final_score = model_peak + stealth_boost
        else:
            model_peak = visible_score
            trust_adjustment = (sender_trust - 0.1) * 0.15
            final_score = model_peak - trust_adjustment

            # Legitimate DMARC-authenticated transactional emails with no hidden text:
            # require visible_score >= 0.96 or Tier 0 hit to block; otherwise cap < 0.45 (clean).
            if dmarc_pass and not tier0_hits:
                if visible_score >= 0.96:
                    final_score = visible_score
                else:
                    final_score = min(final_score, 0.44)

        if tier0_hits:
            final_score = max(final_score, 0.95)

        final_score = round(max(0.0, min(1.0, final_score)), 4)
        verdict = self.map_verdict(final_score, tier0_hits)

        owasp_tactics = self._derive_owasp_tactics(
            tier0_hits=tier0_hits,
            visible_score=visible_score,
            techniques_found=techniques_found,
            flagged_links_count=flagged_links_count,
        )

        signal_breakdown = {
            "model": MODEL_NAME,
            "visible_score": round(visible_score, 4),
            "hidden_score": round(hidden_score, 4),
            "hidden_ratio": hidden_ratio,
            "sender_trust": sender_trust,
            "dmarc_pass": dmarc_pass,
            "sender_domain": extracted.get("sender_domain", ""),
            "tier0_hits": tier0_hits,
            "techniques_found": techniques_found,
            "owasp_tactics": owasp_tactics,
            "flagged_links_count": flagged_links_count,
            "stealth_boost": round(stealth_boost, 4),
            "attachment_verdicts": attachment_verdicts,
        }

        return {
            "verdict": verdict,
            "final_score": final_score,
            "hidden_ratio": hidden_ratio,
            "sender_trust": sender_trust,
            "tier0_hits": tier0_hits,
            "techniques_found": techniques_found,
            "owasp_tactics": owasp_tactics,
            "signal_breakdown": signal_breakdown,
            "hidden_preview": self._redact_preview(hidden_text, max_len=500),
            "attachment_summary": attachment_verdicts,
        }


scanner = PromptInjectionScanner()
