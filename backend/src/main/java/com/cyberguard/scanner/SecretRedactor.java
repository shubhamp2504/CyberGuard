package com.cyberguard.scanner;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class SecretRedactor {

    private static final List<Pattern> SECRET_TOKEN_PATTERNS = List.of(
            Pattern.compile("(sqp_|squ_|sqa_)[A-Za-z0-9]{16,}"),
            Pattern.compile("AKIA[0-9A-Z]{16}"),
            Pattern.compile("(ghp_|gho_|ghs_|ghr_)[A-Za-z0-9]{20,}"),
            Pattern.compile("github_pat_[A-Za-z0-9_]{20,}"),
            Pattern.compile("xox[baprs]-[A-Za-z0-9-]{10,}"),
            Pattern.compile("AIza[0-9A-Za-z\\-_]{20,}"),
            Pattern.compile("eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}")
    );

    private static final Pattern KEY_VALUE_SECRET = Pattern.compile(
            "(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)"
                    + "(\\s*[:=]\\s*[\"']?)([^\\s\"',;&}]{4,})"
    );

    private static final Pattern PEM_BLOCK = Pattern.compile(
            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
    );

    private SecretRedactor() {
    }

    public static String maskToken(String raw) {
        if (raw == null || raw.isBlank()) {
            return "[REDACTED]";
        }
        String trimmed = raw.trim();
        if (trimmed.length() <= 6) {
            return "[REDACTED]";
        }
        int prefix = Math.min(4, trimmed.length());
        return trimmed.substring(0, prefix) + "...[REDACTED](" + trimmed.length() + " chars)";
    }

    public static String redactText(String input) {
        if (input == null) {
            return null;
        }
        String output = PEM_BLOCK.matcher(input).replaceAll("[REDACTED PRIVATE KEY BLOCK]");

        for (Pattern pattern : SECRET_TOKEN_PATTERNS) {
            Matcher matcher = pattern.matcher(output);
            StringBuilder sb = new StringBuilder();
            while (matcher.find()) {
                matcher.appendReplacement(sb, Matcher.quoteReplacement(maskToken(matcher.group())));
            }
            matcher.appendTail(sb);
            output = sb.toString();
        }

        Matcher kvMatcher = KEY_VALUE_SECRET.matcher(output);
        StringBuilder sb = new StringBuilder();
        while (kvMatcher.find()) {
            String replacement = kvMatcher.group(1) + kvMatcher.group(2) + "[REDACTED]";
            kvMatcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        kvMatcher.appendTail(sb);
        output = sb.toString();

        return output.length() <= 1900 ? output : output.substring(0, 1900) + "...";
    }
}
