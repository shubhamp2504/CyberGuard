package com.cyberguard.security;

import com.cyberguard.allowlist.AllowlistEntry;
import com.cyberguard.allowlist.AllowlistEntryRepository;
import com.cyberguard.allowlist.AllowlistEntryType;
import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class SsrfGuardService {

    private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");
    private static final Set<String> ALWAYS_BLOCKED_HOSTNAMES = Set.of(
            "metadata.google.internal",
            "metadata.goog",
            "instance-data.ec2.internal"
    );
    private static final List<String> CLOUD_METADATA_CIDRS = List.of(
            "169.254.169.254/32",
            "169.254.170.2/32",
            "100.100.100.200/32",
            "fd00:ec2::254/128"
    );
    private static final List<String> RESTRICTED_CIDRS = List.of(
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8"
    );

    private final DnsResolver dnsResolver;
    private final AllowlistEntryRepository allowlistEntryRepository;

    public SsrfGuardService(DnsResolver dnsResolver, AllowlistEntryRepository allowlistEntryRepository) {
        this.dnsResolver = dnsResolver;
        this.allowlistEntryRepository = allowlistEntryRepository;
    }

    public TargetValidationResult validateNetworkTarget(String rawUrl) {
        List<String> reasons = new ArrayList<>();
        if (rawUrl == null || rawUrl.isBlank()) {
            return denied(null, null, List.of(), "Target URL is empty.");
        }
        String trimmed = rawUrl.trim();
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return denied(null, null, List.of(), "Target URL contains control characters.");
            }
        }

        final URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            return denied(null, null, List.of(), "Target URL is malformed.");
        }

        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "";
        if (!ALLOWED_SCHEMES.contains(scheme)) {
            return denied(null, null, List.of(), "Only http and https URLs are permitted.");
        }
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isEmpty()) {
            return denied(null, null, List.of(), "Embedded credentials in target URL are not permitted.");
        }
        if (uri.getRawFragment() != null) {
            return denied(null, null, List.of(), "URL fragments are not permitted in canonical targets.");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return denied(null, null, List.of(), "Target URL is missing a valid hostname.");
        }
        String normalizedHost = stripBrackets(host).toLowerCase(Locale.ROOT);
        if (normalizedHost.endsWith(".")) {
            normalizedHost = normalizedHost.substring(0, normalizedHost.length() - 1);
        }

        if (CidrMatcher.isObfuscatedNumericIpv4(normalizedHost)) {
            return denied(null, normalizedHost, List.of(), "Obfuscated numeric IP addresses are blocked.");
        }

        if (ALWAYS_BLOCKED_HOSTNAMES.contains(normalizedHost)) {
            return denied(null, normalizedHost, List.of(), "Cloud metadata endpoints are permanently blocked.");
        }

        int port = uri.getPort();
        String canonicalUrl = buildCanonicalUrl(scheme, normalizedHost, port, uri.getRawPath(), uri.getRawQuery());

        List<AllowlistEntry> activeEntries = allowlistEntryRepository.findActiveEntries(Instant.now());
        AllowlistEntry hostMatch = findHostnameAllowlistMatch(normalizedHost, activeEntries);

        InetAddress[] addresses;
        try {
            addresses = dnsResolver.resolveAll(normalizedHost);
        } catch (UnknownHostException ex) {
            return denied(canonicalUrl, normalizedHost, List.of(),
                    "Unable to resolve target hostname at validation time.");
        }
        if (addresses == null || addresses.length == 0) {
            return denied(canonicalUrl, normalizedHost, List.of(), "Target hostname resolved to no IP addresses.");
        }

        List<String> resolvedIps = new ArrayList<>();
        boolean usedAllowlist = false;
        String matchedEntryText = null;

        for (InetAddress address : addresses) {
            String ip = address.getHostAddress();
            resolvedIps.add(ip);

            if (isCloudMetadataAddress(address)) {
                reasons.add("Resolved IP " + ip + " is a permanently blocked cloud metadata address.");
                continue;
            }

            if (isRestrictedAddress(address) || isLocalHostname(normalizedHost)) {
                AllowlistEntry cidrMatch = findCidrAllowlistMatch(address, activeEntries);
                AllowlistEntry effectiveMatch = hostMatch != null ? hostMatch : cidrMatch;
                if (effectiveMatch == null) {
                    reasons.add("Destination " + normalizedHost + " (" + ip
                            + ") is restricted/internal and is not covered by an active staging allowlist entry.");
                } else {
                    usedAllowlist = true;
                    matchedEntryText = effectiveMatch.getHostOrCidr();
                }
            }
        }

        if (!reasons.isEmpty()) {
            return new TargetValidationResult(false, canonicalUrl, normalizedHost, resolvedIps,
                    usedAllowlist, matchedEntryText, reasons);
        }

        List<String> okReasons = new ArrayList<>();
        okReasons.add(usedAllowlist
                ? "Target passed SSRF checks via active staging allowlist entry (" + matchedEntryText + ")."
                : "Target resolved exclusively to public, non-restricted IP addresses.");

        return new TargetValidationResult(true, canonicalUrl, normalizedHost, resolvedIps,
                usedAllowlist, matchedEntryText, okReasons);
    }

    public static boolean isCloudMetadataAddress(InetAddress address) {
        for (String cidr : CLOUD_METADATA_CIDRS) {
            if (CidrMatcher.matches(cidr, address)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isRestrictedAddress(InetAddress address) {
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }
        for (String cidr : RESTRICTED_CIDRS) {
            if (CidrMatcher.matches(cidr, address)) {
                return true;
            }
        }
        return false;
    }

    private boolean isLocalHostname(String host) {
        return host.equals("localhost")
                || host.endsWith(".localhost")
                || host.endsWith(".local");
    }

    private AllowlistEntry findHostnameAllowlistMatch(String normalizedHost, List<AllowlistEntry> entries) {
        for (AllowlistEntry entry : entries) {
            if (entry.getEntryType() == AllowlistEntryType.HOSTNAME
                    && entry.getHostOrCidr().equalsIgnoreCase(normalizedHost)) {
                return entry;
            }
        }
        return null;
    }

    private AllowlistEntry findCidrAllowlistMatch(InetAddress address, List<AllowlistEntry> entries) {
        for (AllowlistEntry entry : entries) {
            if (entry.getEntryType() == AllowlistEntryType.CIDR) {
                try {
                    if (CidrMatcher.matches(entry.getHostOrCidr(), address)) {
                        return entry;
                    }
                } catch (IllegalArgumentException ignored) {
                    // Malformed entries cannot grant access.
                }
            }
        }
        return null;
    }

    private String stripBrackets(String host) {
        if (host.startsWith("[") && host.endsWith("]")) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private String buildCanonicalUrl(String scheme, String host, int port, String rawPath, String rawQuery) {
        StringBuilder sb = new StringBuilder();
        sb.append(scheme).append("://");
        if (host.contains(":")) {
            sb.append('[').append(host).append(']');
        } else {
            sb.append(host);
        }
        boolean defaultPort = (scheme.equals("http") && port == 80) || (scheme.equals("https") && port == 443);
        if (port > 0 && !defaultPort) {
            sb.append(':').append(port);
        }
        sb.append(rawPath == null || rawPath.isEmpty() ? "/" : rawPath);
        if (rawQuery != null && !rawQuery.isEmpty()) {
            sb.append('?').append(rawQuery);
        }
        return sb.toString();
    }

    private TargetValidationResult denied(String normalized, String host, List<String> ips, String reason) {
        return new TargetValidationResult(false, normalized, host, ips, false, null, List.of(reason));
    }
}
