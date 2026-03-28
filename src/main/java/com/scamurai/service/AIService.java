package com.scamurai.service;

import com.scamurai.model.ScamResponse;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Pattern;

@Service
public class AIService {

    // ── High-risk patterns (score +25 each) ──────────────────────────────────
    private static final List<Pattern> HIGH_RISK = List.of(
        pattern("you('ve| have) won"),
        pattern("claim (your )?(prize|reward|cash|money|lottery)"),
        pattern("lottery|sweepstake"),
        pattern("send (your )?(bank|account|card) (details|number|info)"),
        pattern("wire transfer|western union|moneygram"),
        pattern("nigerian|inheritance fund|next of kin"),
        pattern("verify (your )?(account|identity|card|details)"),
        pattern("your account (has been |is )?(suspended|blocked|locked|compromised)"),
        pattern("click (here|this link|below) (to )?(verify|confirm|claim|restore|unlock)"),
        pattern("password|ssn|social security|credit card number"),
        pattern("you('ve| have) been selected|congratulations.*winner"),
        pattern("processing fee|registration fee|transfer fee|admin fee"),
        pattern("double your (money|investment|bitcoin)"),
        pattern("crypto.*investment|bitcoin.*profit|forex.*guaranteed"),
        pattern("act (now|immediately|fast)|limited time|expires? in \\d+ hours?"),
        pattern("free (iphone|gift card|voucher|money|cash)"),
        pattern("your (paypal|amazon|netflix|bank) account")
    );

    // ── Medium-risk patterns (score +12 each) ─────────────────────────────────
    private static final List<Pattern> MEDIUM_RISK = List.of(
        pattern("urgent|urgently"),
        pattern("immediately|asap|right now|do not delay"),
        pattern("confidential|keep this secret|do not tell"),
        pattern("work from home|no experience (needed|required)"),
        pattern("earn \\$?\\d+.*per (day|week|month|hour)"),
        pattern("risk.?free|guaranteed (income|profit|return)"),
        pattern("dear (customer|user|friend|beneficiary|winner)"),
        pattern("your (parcel|package|delivery) (is|has been) (held|pending|stopped)"),
        pattern("unusual (activity|login|sign.?in) detected"),
        pattern("update (your )?(billing|payment|account) (info|details|information)"),
        pattern("http[s]?://bit\\.ly|tinyurl|t\\.co/|rb\\.gy"),
        pattern("reply (with|to get|for) (more info|details|prize)"),
        pattern("only \\d+ (spots?|seats?|slots?) left"),
        pattern("million(s)? of (dollars?|pounds?|euros?)"),
        pattern("inheritance|deceased|estate")
    );

    // ── Suspicious URL patterns (score +20) ───────────────────────────────────
    private static final List<Pattern> SUSPICIOUS_URLS = List.of(
        pattern("https?://(?!www\\.(google|microsoft|apple|amazon|paypal|facebook|instagram|youtube)\\.com)\\S*\\.(xyz|tk|ml|ga|cf|gq|top|click|download|loan|win|racing)"),
        pattern("https?://\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}"),  // IP address URLs
        pattern("https?://[a-z0-9-]*(?:paypal|amazon|apple|microsoft|google|netflix|bank)[a-z0-9-]*\\.(?!com/)[a-z]+")  // fake domains
    );

    // ── Safe signals (score -15 each) ─────────────────────────────────────────
    private static final List<Pattern> SAFE_SIGNALS = List.of(
        pattern("team meeting|conference call|standup"),
        pattern("please find attached|as discussed|following up"),
        pattern("kind regards|best regards|sincerely"),
        pattern("invoice #|order #|ticket #"),
        pattern("your (appointment|booking|reservation) is confirmed")
    );

    public ScamResponse analyzeText(String message) {
        String lower = message.toLowerCase();
        int score = 0;
        List<String> reasons = new ArrayList<>();

        // Check high-risk patterns
        for (Pattern p : HIGH_RISK) {
            if (p.matcher(lower).find()) {
                score += 25;
                reasons.add("High-risk phrase detected: \"" + extractMatch(p, lower) + "\"");
            }
        }

        // Check medium-risk patterns
        for (Pattern p : MEDIUM_RISK) {
            if (p.matcher(lower).find()) {
                score += 12;
                reasons.add("Suspicious pattern: \"" + extractMatch(p, lower) + "\"");
            }
        }

        // Check suspicious URLs
        for (Pattern p : SUSPICIOUS_URLS) {
            if (p.matcher(lower).find()) {
                score += 20;
                reasons.add("Suspicious URL or link detected");
            }
        }

        // Check safe signals
        for (Pattern p : SAFE_SIGNALS) {
            if (p.matcher(lower).find()) {
                score -= 15;
                reasons.add("Legitimate signal found");
            }
        }

        // Check message length (very short msgs with links are suspicious)
        if (message.length() < 100 && lower.contains("http")) {
            score += 10;
            reasons.add("Short message with a link");
        }

        // Check ALL CAPS usage (scammers use caps for urgency)
        long capsWords = Arrays.stream(message.split("\\s+"))
                .filter(w -> w.length() > 3 && w.equals(w.toUpperCase()))
                .count();
        if (capsWords >= 3) {
            score += 10;
            reasons.add("Excessive use of capital letters");
        }

        // Check excessive punctuation (!!!, ???)
        if (message.matches(".*[!?]{2,}.*")) {
            score += 8;
            reasons.add("Excessive punctuation (!! or ??)");
        }

        // Clamp score between 0 and 100
        score = Math.max(0, Math.min(100, score));

        // Remove duplicate reasons
        reasons = new ArrayList<>(new LinkedHashSet<>(reasons));

        // Limit to top 5 reasons
        if (reasons.size() > 5) {
            reasons = reasons.subList(0, 5);
        }

        // Determine verdict
        String verdict;
        if (score >= 70) {
            verdict = "Scam";
        } else if (score >= 35) {
            verdict = "Suspicious";
        } else {
            verdict = "Safe";
        }

        // Default reason if nothing found
        if (reasons.isEmpty()) {
            reasons.add("No significant scam indicators detected");
        }

        return new ScamResponse(score, verdict, reasons);
    }

    private static Pattern pattern(String regex) {
        return Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
    }

    private String extractMatch(Pattern p, String text) {
        var matcher = p.matcher(text);
        if (matcher.find()) {
            String match = matcher.group();
            return match.length() > 40 ? match.substring(0, 40) + "..." : match;
        }
        return p.pattern();
    }
}