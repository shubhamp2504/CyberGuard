package com.cyberguard.threat;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.common.PageResponse;
import com.cyberguard.user.UserAccount;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

@Service
public class ThreatIntelService {

    public static final String CISA_KEV_SOURCE = "CISA_KEV";
    public static final URI CISA_KEV_URI =
            URI.create("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    private static final int MAX_FEED_BYTES = 15 * 1024 * 1024;
    private static final int MAX_SEARCH_LENGTH = 200;
    private static final Duration SYNC_COOLDOWN = Duration.ofSeconds(60);

    private final ThreatAdvisoryRepository advisoryRepository;
    private final ThreatFeedSyncRepository syncRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public ThreatIntelService(ThreatAdvisoryRepository advisoryRepository,
                              ThreatFeedSyncRepository syncRepository,
                              AuditService auditService,
                              ObjectMapper objectMapper) {
        this.advisoryRepository = advisoryRepository;
        this.syncRepository = syncRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public record ParsedFeed(
            String catalogVersion,
            String dateReleased,
            List<ThreatAdvisory> advisories,
            int stackMatchedCount,
            int ransomwareCount
    ) {}

    public record ThreatAdvisoryDto(
            String cveId,
            String vendorProject,
            String product,
            String vulnerabilityName,
            LocalDate dateAdded,
            String shortDescription,
            String requiredAction,
            LocalDate dueDate,
            boolean knownRansomwareUse,
            List<String> cwes,
            boolean stackMatched,
            List<String> stackMatches,
            List<String> referenceUrls,
            String source,
            Instant syncedAt
    ) {
        static ThreatAdvisoryDto from(ThreatAdvisory a) {
            return new ThreatAdvisoryDto(
                    a.getCveId(),
                    a.getVendorProject(),
                    a.getProduct(),
                    a.getVulnerabilityName(),
                    a.getDateAdded(),
                    a.getShortDescription(),
                    a.getRequiredAction(),
                    a.getDueDate(),
                    a.isKnownRansomwareUse(),
                    splitList(a.getCwes()),
                    a.isStackMatched(),
                    splitList(a.getStackMatches()),
                    extractSafeHttpsUrls(a.getNotes()),
                    a.getSource(),
                    a.getSyncedAt()
            );
        }
    }

    public record ThreatIntelSummaryDto(
            String source,
            boolean synced,
            String catalogVersion,
            String dateReleased,
            String lastSyncStatus,
            Instant lastSyncedAt,
            String lastSyncMessage,
            long totalAdvisories,
            long stackMatchedCount,
            long ransomwareCount,
            long addedLast30Days,
            List<ThreatAdvisoryDto> recentStackMatches
    ) {}

    public record ThreatSyncResultDto(
            String status,
            String catalogVersion,
            String dateReleased,
            int totalEntries,
            int stackMatchedCount,
            int ransomwareCount,
            String message,
            Instant syncedAt
    ) {}

    @Transactional(readOnly = true)
    public ThreatIntelSummaryDto summary() {
        ThreatFeedSync last = syncRepository.findTopByOrderBySyncedAtDesc().orElse(null);
        long total = advisoryRepository.count();
        long stackCount = advisoryRepository.countByStackMatchedTrue();
        long ransomwareCount = advisoryRepository.countByKnownRansomwareUseTrue();
        long last30 = advisoryRepository.countByDateAddedGreaterThanEqual(LocalDate.now().minusDays(30));

        List<ThreatAdvisoryDto> topMatches = advisoryRepository
                .findTop6ByStackMatchedTrueOrderByDateAddedDescCveIdDesc()
                .stream()
                .map(ThreatAdvisoryDto::from)
                .toList();

        return new ThreatIntelSummaryDto(
                CISA_KEV_SOURCE,
                last != null && total > 0,
                last != null ? last.getCatalogVersion() : null,
                last != null ? last.getDateReleased() : null,
                last != null ? last.getStatus() : "NEVER_SYNCED",
                last != null ? last.getSyncedAt() : null,
                last != null ? last.getMessage() : "Not synced yet. An admin can sync the official CISA KEV catalog.",
                total,
                stackCount,
                ransomwareCount,
                last30,
                topMatches
        );
    }

    @Transactional(readOnly = true)
    public PageResponse<ThreatAdvisoryDto> list(String search, Boolean stackOnly, Boolean ransomwareOnly,
                                                int page, int size) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize,
                Sort.by(Sort.Order.desc("dateAdded"), Sort.Order.desc("cveId")));

        Specification<ThreatAdvisory> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (Boolean.TRUE.equals(stackOnly)) {
                predicates.add(cb.isTrue(root.get("stackMatched")));
            }
            if (Boolean.TRUE.equals(ransomwareOnly)) {
                predicates.add(cb.isTrue(root.get("knownRansomwareUse")));
            }
            if (search != null && !search.isBlank()) {
                String trimmed = truncate(search.trim(), MAX_SEARCH_LENGTH).toLowerCase(Locale.ROOT);
                String escaped = trimmed
                        .replace("\\", "\\\\")
                        .replace("%", "\\%")
                        .replace("_", "\\_");
                String pattern = "%" + escaped + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("cveId")), pattern, '\\'),
                        cb.like(cb.lower(root.get("vendorProject")), pattern, '\\'),
                        cb.like(cb.lower(root.get("product")), pattern, '\\'),
                        cb.like(cb.lower(root.get("vulnerabilityName")), pattern, '\\'),
                        cb.like(cb.lower(root.get("stackMatches")), pattern, '\\')
                ));
            }
            return predicates.isEmpty() ? cb.conjunction() : cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<ThreatAdvisory> result = advisoryRepository.findAll(spec, pageable);
        return PageResponse.from(result.map(ThreatAdvisoryDto::from));
    }

    @Transactional
    public ThreatSyncResultDto syncFromCisa(UserAccount actor, String ipAddress) {
        return syncFromCisa(actor, ipAddress, false);
    }

    @Transactional
    public ThreatSyncResultDto syncFromCisa(UserAccount actor, String ipAddress, boolean forceReindex) {
        Instant now = Instant.now();
        ThreatFeedSync last = syncRepository.findTopByOrderBySyncedAtDesc().orElse(null);
        if (!forceReindex && last != null && last.getSyncedAt() != null
                && Duration.between(last.getSyncedAt(), now).compareTo(SYNC_COOLDOWN) < 0) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                    "Threat feed was synced moments ago. Please wait up to 60 seconds before syncing again.");
        }

        String json;
        try {
            json = fetchOfficialFeed();
        } catch (Exception ex) {
            String msg = "Could not reach CISA KEV feed (" + ex.getClass().getSimpleName() + "). Cached entries retained.";
            syncRepository.save(new ThreatFeedSync(
                    UUID.randomUUID(), CISA_KEV_SOURCE, null, null, "FAILED",
                    0, 0, 0, truncate(msg, 1000), actor, now));
            auditService.record(actor, "THREAT_FEED_SYNC", "THREAT_INTEL", CISA_KEV_SOURCE,
                    "FAILURE", truncate(msg, 500), ipAddress);
            throw new ApiException(HttpStatus.BAD_GATEWAY, msg);
        }

        ParsedFeed parsed;
        try {
            parsed = parseAndScoreFeed(json, now);
        } catch (IOException ex) {
            String msg = "Received invalid JSON from CISA KEV feed.";
            syncRepository.save(new ThreatFeedSync(
                    UUID.randomUUID(), CISA_KEV_SOURCE, null, null, "FAILED",
                    0, 0, 0, msg, actor, now));
            auditService.record(actor, "THREAT_FEED_SYNC", "THREAT_INTEL", CISA_KEV_SOURCE,
                    "FAILURE", msg, ipAddress);
            throw new ApiException(HttpStatus.BAD_GATEWAY, msg);
        }

        if (!forceReindex && last != null && "SUCCESS".equals(last.getStatus())
                && parsed.catalogVersion() != null
                && parsed.catalogVersion().equals(last.getCatalogVersion())
                && advisoryRepository.count() == parsed.advisories().size()) {
            String upToDateMsg = "CISA KEV v" + parsed.catalogVersion() + " is already up to date ("
                    + parsed.advisories().size() + " entries).";
            return new ThreatSyncResultDto(
                    "UP_TO_DATE",
                    parsed.catalogVersion(),
                    parsed.dateReleased(),
                    parsed.advisories().size(),
                    (int) advisoryRepository.countByStackMatchedTrue(),
                    (int) advisoryRepository.countByKnownRansomwareUseTrue(),
                    upToDateMsg,
                    now
            );
        }

        advisoryRepository.saveAll(parsed.advisories());
        String msg = "Synced " + parsed.advisories().size() + " CISA KEV entries ("
                + parsed.stackMatchedCount() + " stack-matched, "
                + parsed.ransomwareCount() + " known ransomware use).";
        syncRepository.save(new ThreatFeedSync(
                UUID.randomUUID(), CISA_KEV_SOURCE, parsed.catalogVersion(), parsed.dateReleased(),
                "SUCCESS", parsed.advisories().size(), parsed.stackMatchedCount(),
                parsed.ransomwareCount(), msg, actor, now));
        auditService.record(actor, "THREAT_FEED_SYNC", "THREAT_INTEL", CISA_KEV_SOURCE,
                "SUCCESS", msg, ipAddress);

        return new ThreatSyncResultDto(
                "SUCCESS",
                parsed.catalogVersion(),
                parsed.dateReleased(),
                parsed.advisories().size(),
                parsed.stackMatchedCount(),
                parsed.ransomwareCount(),
                msg,
                now
        );
    }

    public ParsedFeed parseAndScoreFeed(String json, Instant syncedAt) throws IOException {
        JsonNode root = objectMapper.readTree(json);
        String catalogVersion = truncate(textOrNull(root, "catalogVersion"), 64);
        String dateReleased = truncate(textOrNull(root, "dateReleased"), 64);
        JsonNode vulns = root.path("vulnerabilities");
        if (!vulns.isArray()) {
            throw new IOException("Missing vulnerabilities array");
        }

        List<ThreatAdvisory> advisories = new ArrayList<>();
        int stackMatchesTotal = 0;
        int ransomwareTotal = 0;

        for (JsonNode node : vulns) {
            String cveId = truncate(textOrNull(node, "cveID"), 32);
            if (cveId == null || cveId.isBlank()) {
                continue;
            }
            String vendor = orDefault(textOrNull(node, "vendorProject"), "Unknown");
            String product = orDefault(textOrNull(node, "product"), "Unknown");
            String vulnName = orDefault(textOrNull(node, "vulnerabilityName"), cveId);
            String desc = textOrNull(node, "shortDescription");
            String action = textOrNull(node, "requiredAction");
            String notes = textOrNull(node, "notes");
            boolean ransomware = "Known".equalsIgnoreCase(textOrNull(node, "knownRansomwareCampaignUse"));
            if (ransomware) ransomwareTotal++;

            List<String> cweList = new ArrayList<>();
            JsonNode cwesNode = node.path("cwes");
            if (cwesNode.isArray()) {
                for (JsonNode cwe : cwesNode) {
                    if (cwe.isTextual() && !cwe.asText().isBlank()) {
                        cweList.add(cwe.asText().trim());
                    }
                }
            }

            List<String> tags = StackMatcher.match(vendor, product, vulnName, desc);
            boolean matched = !tags.isEmpty();
            if (matched) stackMatchesTotal++;

            advisories.add(new ThreatAdvisory(
                    cveId,
                    truncate(vendor, 200),
                    truncate(product, 255),
                    truncate(vulnName, 500),
                    parseDate(textOrNull(node, "dateAdded")),
                    truncate(desc, 2000),
                    truncate(action, 2000),
                    parseDate(textOrNull(node, "dueDate")),
                    ransomware,
                    truncate(notes, 2000),
                    truncate(String.join(",", cweList), 500),
                    matched,
                    truncate(String.join(",", tags), 500),
                    CISA_KEV_SOURCE,
                    syncedAt
            ));
        }

        return new ParsedFeed(catalogVersion, dateReleased, advisories, stackMatchesTotal, ransomwareTotal);
    }

    private String fetchOfficialFeed() throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(CISA_KEV_URI)
                .timeout(Duration.ofSeconds(15))
                .header("Accept", "application/json")
                .header("User-Agent", "CyberGuard-Defensive-Scanner/0.1")
                .GET()
                .build();

        HttpResponse<InputStream> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream in = resp.body()) {
            if (resp.statusCode() != 200) {
                throw new IOException("HTTP " + resp.statusCode());
            }
            byte[] bytes = in.readNBytes(MAX_FEED_BYTES + 1);
            if (bytes.length > MAX_FEED_BYTES) {
                throw new IOException("Feed exceeded max size limit");
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode child = node.path(field);
        return child.isTextual() ? child.asText().trim() : null;
    }

    private static String orDefault(String val, String fallback) {
        return (val == null || val.isBlank()) ? fallback : val;
    }

    private static LocalDate parseDate(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            return LocalDate.parse(raw);
        } catch (DateTimeParseException ex) {
            return null;
        }
    }

    private static String truncate(String val, int max) {
        if (val == null) return null;
        return val.length() <= max ? val : val.substring(0, max);
    }

    private static List<String> splitList(String raw) {
        if (raw == null || raw.isBlank()) return List.of();
        return Arrays.stream(raw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    private static List<String> extractSafeHttpsUrls(String notes) {
        if (notes == null || notes.isBlank()) return List.of();
        List<String> urls = new ArrayList<>();
        for (String token : notes.split("[\\s;|]+")) {
            String cleaned = token.trim().replaceAll("[,.)]+$", "");
            if (cleaned.startsWith("https://") && cleaned.length() <= 500 && !cleaned.contains("\"")) {
                try {
                    URI uri = URI.create(cleaned);
                    if ("https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null) {
                        urls.add(cleaned);
                    }
                } catch (IllegalArgumentException ignored) {
                    // skip malformed reference strings
                }
            }
            if (urls.size() >= 5) break;
        }
        return urls;
    }
}
