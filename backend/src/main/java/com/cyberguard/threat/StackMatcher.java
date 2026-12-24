package com.cyberguard.threat;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public final class StackMatcher {

    private record Rule(String tag, Pattern pattern) {}

    private static final List<Rule> RULES = List.of(
            rule("Spring", "\\bspring(\\s+framework|\\s+boot|\\s+security|\\s+mvc|\\s+cloud)?\\b"),
            rule("Apache", "\\bapache\\b"),
            rule("Tomcat", "\\btomcat\\b"),
            rule("Struts", "\\bstruts\\b"),
            rule("Shiro", "\\bshiro\\b"),
            rule("Log4j", "\\blog4j\\b"),
            rule("Jackson", "\\bjackson\\b"),
            rule("Commons", "\\bcommons-(collections|httpclient|lang|io|text|fileupload)\\b"),
            rule("Java", "\\b(java|jdk|jre|openjdk)\\b"),
            rule("Oracle", "\\boracle\\b"),
            rule("WebLogic", "\\bweblogic\\b"),
            rule("JBoss / WildFly", "\\b(jboss|wildfly)\\b"),
            rule("Redis", "\\bredis\\b"),
            rule("PostgreSQL", "\\bpostgres(ql)?\\b"),
            rule("Nginx", "\\bnginx\\b"),
            rule("OpenSSL", "\\bopenssl\\b"),
            rule("Jenkins", "\\bjenkins\\b"),
            rule("iText", "\\bitext\\b"),
            rule("Node.js", "\\bnode\\.?js\\b"),
            rule("OpenSSH", "\\bopenssh\\b")
    );

    private StackMatcher() {
    }

    private static Rule rule(String tag, String regex) {
        return new Rule(tag, Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
    }

    /**
     * Matches primary stack keywords strictly against vendor, product, and vulnerability title
     * (intentionally excludes free-text descriptions to prevent prose false positives such as
     * PHP/PBX products merely mentioning PostgreSQL or Java).
     */
    public static List<String> match(String vendor, String product, String vulnerabilityName, String description) {
        String haystack = String.join(" ", safe(vendor), safe(product), safe(vulnerabilityName));
        List<String> matched = new ArrayList<>();
        for (Rule rule : RULES) {
            if (rule.pattern().matcher(haystack).find()) {
                matched.add(rule.tag());
            }
        }
        return matched;
    }

    private static String safe(String value) {
        return value == null ? "" : value;
    }
}
