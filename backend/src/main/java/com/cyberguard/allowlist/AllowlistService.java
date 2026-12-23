package com.cyberguard.allowlist;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.security.CidrMatcher;
import com.cyberguard.user.UserAccount;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

@Service
public class AllowlistService {

    private static final Duration MAX_EXPIRY = Duration.ofDays(365);

    private final AllowlistEntryRepository repository;
    private final AuditService auditService;

    public AllowlistService(AllowlistEntryRepository repository, AuditService auditService) {
        this.repository = repository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<AllowlistEntryResponse> list() {
        return repository.findAllWithCreator().stream()
                .map(AllowlistEntryResponse::from)
                .toList();
    }

    @Transactional
    public AllowlistEntryResponse create(CreateAllowlistEntryRequest request, UserAccount actor, String ipAddress) {
        String normalized = request.hostOrCidr().trim().toLowerCase(Locale.ROOT);
        validateEntry(normalized, request.entryType(), request.expiresAt());

        if (repository.existsByHostOrCidrIgnoreCase(normalized)) {
            throw new ApiException(HttpStatus.CONFLICT, "An allowlist entry for this host or CIDR already exists.");
        }

        AllowlistEntry entry = new AllowlistEntry(
                UUID.randomUUID(),
                normalized,
                request.entryType(),
                request.authorisationReference().trim(),
                request.justification().trim(),
                actor,
                request.expiresAt()
        );
        AllowlistEntry saved = repository.save(entry);
        auditService.record(actor, "ALLOWLIST_ENTRY_CREATED", "ALLOWLIST", saved.getId().toString(),
                "SUCCESS", "Added " + saved.getEntryType() + " " + saved.getHostOrCidr()
                        + " (ref: " + saved.getAuthorisationReference() + ", expires: " + saved.getExpiresAt() + ")",
                ipAddress);
        return AllowlistEntryResponse.from(saved);
    }

    @Transactional
    public AllowlistEntryResponse update(UUID entryId, UpdateAllowlistEntryRequest request,
                                         UserAccount actor, String ipAddress) {
        AllowlistEntry entry = repository.findByIdWithCreator(entryId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Allowlist entry not found."));
        if (request.expiresAt() != null) {
            validateExpiry(request.expiresAt());
            entry.setExpiresAt(request.expiresAt());
        }
        if (request.active() != null) {
            entry.setActive(request.active());
        }
        AllowlistEntry saved = repository.save(entry);
        auditService.record(actor, "ALLOWLIST_ENTRY_UPDATED", "ALLOWLIST", saved.getId().toString(),
                "SUCCESS", "Updated " + saved.getHostOrCidr() + " active=" + saved.isActive()
                        + " expires=" + saved.getExpiresAt(), ipAddress);
        return AllowlistEntryResponse.from(saved);
    }

    @Transactional
    public void delete(UUID entryId, UserAccount actor, String ipAddress) {
        AllowlistEntry entry = repository.findById(entryId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Allowlist entry not found."));
        String target = entry.getHostOrCidr();
        repository.delete(entry);
        auditService.record(actor, "ALLOWLIST_ENTRY_DELETED", "ALLOWLIST", entryId.toString(),
                "SUCCESS", "Deleted allowlist entry " + target, ipAddress);
    }

    private void validateEntry(String normalized, AllowlistEntryType type, Instant expiresAt) {
        validateExpiry(expiresAt);

        if (normalized.contains("*") || normalized.contains("://") || normalized.contains(" ")) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Allowlist entry must be an exact hostname or CIDR without wildcards or URL schemes.");
        }

        if (type == AllowlistEntryType.CIDR) {
            CidrMatcher.ParsedCidr parsed;
            try {
                parsed = CidrMatcher.parse(normalized);
            } catch (IllegalArgumentException ex) {
                throw new ApiException(HttpStatus.BAD_REQUEST, ex.getMessage());
            }
            if (parsed.isIpv4() && parsed.prefixLength() < 16) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "IPv4 allowlist CIDRs must be /16 or narrower.");
            }
            if (!parsed.isIpv4() && parsed.prefixLength() < 48) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "IPv6 allowlist CIDRs must be /48 or narrower.");
            }
            // Reject CIDRs containing permanently blocked metadata IPs
            try {
                for (String metaIp : List.of("169.254.169.254", "169.254.170.2", "100.100.100.200")) {
                    if (parsed.contains(InetAddress.getByName(metaIp))) {
                        throw new ApiException(HttpStatus.BAD_REQUEST,
                                "Allowlist CIDRs must never include cloud metadata addresses.");
                    }
                }
            } catch (UnknownHostException ignored) {
                // Static IP literals always parse.
            }
        } else {
            if (normalized.contains("/")) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Hostname entries must not contain '/'.");
            }
            if (normalized.equals("metadata.google.internal")
                    || normalized.equals("169.254.169.254")
                    || normalized.equals("instance-data.ec2.internal")) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "Cloud metadata hosts can never be allowlisted.");
            }
            if (CidrMatcher.isObfuscatedNumericIpv4(normalized)) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "Obfuscated numeric IP addresses are not permitted.");
            }
            if (!normalized.matches("^[a-z0-9]([a-z0-9\\-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9\\-]{0,61}[a-z0-9])?)*$")
                    && !CidrMatcher.isLiteralIp(normalized)) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid hostname format.");
            }
        }
    }

    private void validateExpiry(Instant expiresAt) {
        Instant now = Instant.now();
        if (expiresAt == null || !expiresAt.isAfter(now)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Allowlist expiry must be in the future.");
        }
        if (expiresAt.isAfter(now.plus(MAX_EXPIRY))) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Allowlist expiry cannot exceed 365 days.");
        }
    }
}
