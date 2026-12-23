package com.cyberguard.endpoint;

import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

@Component
public class SpringMvcRouteExtractor {

    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "dist", "build", "bower_components");
    private static final Pattern CLASS_PATTERN = Pattern.compile("\\bclass\\s+([A-Za-z0-9_]+)");
    private static final Pattern MAPPING_PATTERN = Pattern.compile(
            "@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\\s*(?:\\(([^)]*)\\))?"
    );
    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile("\"([^\"]+)\"");
    private static final Pattern VALUE_OR_PATH_PATTERN = Pattern.compile(
            "(?:value|path)\\s*=\\s*(?:\\{([^}]*)\\}|\"([^\"]+)\")"
    );
    private static final Pattern REQUEST_METHOD_PATTERN = Pattern.compile(
            "RequestMethod\\.(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)"
    );
    private static final Pattern METHOD_SIG_PATTERN = Pattern.compile(
            "(?:public|protected|private)\\s+[\\w<>\\[\\],?\\s]+\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*\\("
    );
    private static final Pattern PATH_PARAM_PATTERN = Pattern.compile("\\{[^/]+}");
    private static final Pattern SHIRO_LINE_PATTERN = Pattern.compile("^\\s*(/[^\\s=]+)\\s*=\\s*([^\\s<]+)");
    private static final Pattern HDIV_EXEMPT_PATTERN = Pattern.compile(
            "<hdiv:mapping[^>]*url\\s*=\\s*\"([^\"]+)\"[^>]*parameters\\s*=\\s*\"([^\"]+)\""
    );

    public ExtractionResult extractFromWorkspace(Path workspace) throws IOException {
        List<String> shiroAnonPatterns = new ArrayList<>();
        List<String> shiroAuthPatterns = new ArrayList<>();
        List<String> hdivExemptPatterns = new ArrayList<>();
        List<Path> javaFiles = new ArrayList<>();

        try (Stream<Path> walk = Files.walk(workspace)) {
            for (Path file : walk.filter(Files::isRegularFile).toList()) {
                if (isInSkippedDir(workspace, file)) continue;
                String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                if (name.equals("shiro.xml")) {
                    parseShiroXml(file, shiroAnonPatterns, shiroAuthPatterns);
                } else if (name.equals("hdiv.xml")) {
                    parseHdivXml(file, hdivExemptPatterns);
                } else if (name.endsWith(".java")) {
                    javaFiles.add(file);
                }
            }
        }

        Map<String, DiscoveredEndpoint> unique = new LinkedHashMap<>();
        for (Path javaFile : javaFiles) {
            String relPath = workspace.relativize(javaFile).toString().replace('\\', '/');
            extractFromJavaFile(javaFile, relPath, shiroAnonPatterns, shiroAuthPatterns, hdivExemptPatterns, unique);
        }

        List<String> notes = new ArrayList<>();
        notes.add("Scanned " + javaFiles.size() + " Java files; discovered " + unique.size() + " source-derived routes.");
        if (!shiroAnonPatterns.isEmpty() || !shiroAuthPatterns.isEmpty()) {
            notes.add("Cross-referenced shiro.xml rules (anon=" + shiroAnonPatterns.size()
                    + ", protected=" + shiroAuthPatterns.size() + ").");
        }
        if (!hdivExemptPatterns.isEmpty()) {
            notes.add("Cross-referenced hdiv.xml validation exemptions (" + hdivExemptPatterns.size() + ").");
        }
        notes.add("Source-derived inventory only — does not prove runtime authentication enforcement or BOLA/IDOR.");

        return new ExtractionResult(new ArrayList<>(unique.values()), notes);
    }

    private void extractFromJavaFile(Path file, String relPath,
                                     List<String> shiroAnon, List<String> shiroAuth,
                                     List<String> hdivExempt,
                                     Map<String, DiscoveredEndpoint> out) throws IOException {
        String content = Files.readString(file, StandardCharsets.UTF_8);
        if (!content.contains("Mapping") && !content.contains("@Controller") && !content.contains("@RestController")) {
            return;
        }
        boolean isRestController = content.contains("@RestController");
        String[] lines = content.split("\\R");

        int classLineIndex = -1;
        String className = file.getFileName().toString().replace(".java", "");
        for (int i = 0; i < lines.length; i++) {
            Matcher cm = CLASS_PATTERN.matcher(lines[i]);
            if (cm.find() && !lines[i].trim().startsWith("//") && !lines[i].trim().startsWith("*")) {
                className = cm.group(1);
                classLineIndex = i;
                break;
            }
        }
        if (classLineIndex < 0) return;

        // Class-level @RequestMapping prefixes
        List<String> classPrefixes = new ArrayList<>();
        for (int i = Math.max(0, classLineIndex - 15); i < classLineIndex; i++) {
            Matcher mm = MAPPING_PATTERN.matcher(lines[i]);
            while (mm.find()) {
                List<String> extracted = extractPaths(mm.group(2));
                classPrefixes.addAll(extracted);
            }
        }
        if (classPrefixes.isEmpty()) {
            classPrefixes.add("");
        }

        // Method-level mappings
        for (int i = classLineIndex + 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.trim().startsWith("//") || line.trim().startsWith("*")) continue;

            Matcher mm = MAPPING_PATTERN.matcher(line);
            while (mm.find()) {
                String annotation = mm.group(1);
                String args = mm.group(2);
                List<String> methodPaths = extractPaths(args);
                if (methodPaths.isEmpty()) {
                    methodPaths = List.of("");
                }
                List<String> httpMethods = extractHttpMethods(annotation, args);

                boolean hasResponseBody = isRestController;
                String handlerMethod = null;
                // Check annotations immediately preceding this method (stop at previous method brace)
                for (int j = i - 1; j >= Math.max(classLineIndex + 1, i - 5); j--) {
                    String prev = lines[j].trim();
                    if (prev.contains("}") || prev.contains(";") || prev.isEmpty()) break;
                    if (prev.contains("@ResponseBody")) hasResponseBody = true;
                }
                // Check annotations and signature immediately following this line (stop at method body '{')
                for (int j = i; j <= Math.min(lines.length - 1, i + 6); j++) {
                    String cur = lines[j].trim();
                    if (cur.contains("@ResponseBody")) hasResponseBody = true;
                    if (handlerMethod == null) {
                        Matcher sig = METHOD_SIG_PATTERN.matcher(lines[j]);
                        if (sig.find()) {
                            handlerMethod = sig.group(1);
                        }
                    }
                    if (cur.contains("{") && handlerMethod != null) break;
                }
                String responseMode = hasResponseBody ? "JSON_BODY" : "VIEW_OR_JSP";

                for (String prefix : classPrefixes) {
                    for (String mp : methodPaths) {
                        String fullPath = combinePaths(prefix, mp);
                        for (String verb : httpMethods) {
                            String key = verb + " " + fullPath;
                            if (out.containsKey(key)) continue;

                            Set<String> flags = new LinkedHashSet<>();
                            EndpointAuthStatus authStatus = EndpointAuthStatus.MISSING;
                            String secDetails = "No Shiro rule matched (verify runtime filter chain manually)";

                            String matchedAnon = matchShiro(fullPath, shiroAnon);
                            String matchedAuth = matchShiro(fullPath, shiroAuth);
                            if (matchedAnon != null) {
                                authStatus = EndpointAuthStatus.ANON_OR_PUBLIC;
                                secDetails = "Matches shiro.xml anon rule: " + matchedAnon;
                                flags.add("ANON_RULE_MATCH");
                            } else if (matchedAuth != null) {
                                authStatus = EndpointAuthStatus.DECLARED;
                                secDetails = "Matches shiro.xml auth rule: " + matchedAuth;
                            }

                            if (matchesAnyRegex(fullPath, hdivExempt)) {
                                flags.add("HDIV_EXEMPTION");
                            }
                            if (PATH_PARAM_PATTERN.matcher(fullPath).find()) {
                                flags.add("BOLA_MANUAL_REVIEW");
                            }

                            out.put(key, new DiscoveredEndpoint(
                                    EndpointSourceKind.SPRING_MVC_SOURCE,
                                    verb,
                                    fullPath,
                                    className,
                                    handlerMethod,
                                    responseMode,
                                    authStatus,
                                    secDetails,
                                    new ArrayList<>(flags),
                                    relPath,
                                    i + 1
                            ));
                        }
                    }
                }
            }
        }
    }

    private List<String> extractPaths(String args) {
        if (args == null || args.isBlank()) {
            return List.of();
        }
        List<String> paths = new ArrayList<>();
        Matcher vp = VALUE_OR_PATH_PATTERN.matcher(args);
        if (vp.find()) {
            String arrayBody = vp.group(1);
            String singleVal = vp.group(2);
            if (singleVal != null) {
                paths.add(singleVal);
            } else if (arrayBody != null) {
                Matcher sm = STRING_LITERAL_PATTERN.matcher(arrayBody);
                while (sm.find()) paths.add(sm.group(1));
            }
            return paths;
        }
        // Fallback: bare @GetMapping("/foo")
        Matcher sm = STRING_LITERAL_PATTERN.matcher(args);
        while (sm.find()) {
            paths.add(sm.group(1));
        }
        return paths;
    }

    private List<String> extractHttpMethods(String annotation, String args) {
        return switch (annotation) {
            case "GetMapping" -> List.of("GET");
            case "PostMapping" -> List.of("POST");
            case "PutMapping" -> List.of("PUT");
            case "DeleteMapping" -> List.of("DELETE");
            case "PatchMapping" -> List.of("PATCH");
            default -> {
                List<String> found = new ArrayList<>();
                if (args != null) {
                    Matcher rm = REQUEST_METHOD_PATTERN.matcher(args);
                    while (rm.find()) found.add(rm.group(1));
                }
                yield found.isEmpty() ? List.of("ANY") : found;
            }
        };
    }

    private String combinePaths(String prefix, String sub) {
        String p = (prefix == null ? "" : prefix.trim()) + "/" + (sub == null ? "" : sub.trim());
        p = p.replaceAll("/+", "/");
        if (!p.startsWith("/")) p = "/" + p;
        if (p.length() > 1 && p.endsWith("/")) p = p.substring(0, p.length() - 1);
        return p;
    }

    private void parseShiroXml(Path file, List<String> anon, List<String> auth) throws IOException {
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            Matcher m = SHIRO_LINE_PATTERN.matcher(line);
            if (m.find()) {
                String pattern = m.group(1);
                String chain = m.group(2).toLowerCase(Locale.ROOT);
                if (chain.contains("anon")) {
                    anon.add(pattern);
                } else {
                    auth.add(pattern);
                }
            }
        }
    }

    private void parseHdivXml(Path file, List<String> exemptions) throws IOException {
        String content = Files.readString(file, StandardCharsets.UTF_8);
        Matcher m = HDIV_EXEMPT_PATTERN.matcher(content);
        while (m.find()) {
            String urlRegex = m.group(1);
            String params = m.group(2);
            if (params.equals(".*")) {
                exemptions.add(urlRegex);
            }
        }
    }

    private String matchShiro(String path, List<String> patterns) {
        for (String pat : patterns) {
            if (antMatch(pat, path)) {
                return pat;
            }
        }
        return null;
    }

    private boolean antMatch(String pattern, String path) {
        StringBuilder regex = new StringBuilder("^");
        int i = 0;
        while (i < pattern.length()) {
            char c = pattern.charAt(i);
            if (c == '*' && i + 1 < pattern.length() && pattern.charAt(i + 1) == '*') {
                regex.append(".*");
                i += 2;
            } else if (c == '*') {
                regex.append("[^/]*");
                i++;
            } else if (c == '?') {
                regex.append("[^/]");
                i++;
            } else {
                regex.append(Pattern.quote(String.valueOf(c)));
                i++;
            }
        }
        regex.append("$");
        return path.matches(regex.toString());
    }

    private boolean matchesAnyRegex(String path, List<String> regexes) {
        for (String r : regexes) {
            try {
                if (path.matches(r)) return true;
            } catch (Exception ignored) {
                // Skip invalid regexes safely.
            }
        }
        return false;
    }

    private boolean isInSkippedDir(Path workspace, Path file) {
        Path rel = workspace.relativize(file);
        for (int i = 0; i < rel.getNameCount() - 1; i++) {
            if (SKIP_DIRS.contains(rel.getName(i).toString().toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    public record ExtractionResult(List<DiscoveredEndpoint> endpoints, List<String> notes) {
    }
}
