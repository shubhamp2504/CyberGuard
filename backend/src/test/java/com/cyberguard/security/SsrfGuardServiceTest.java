package com.cyberguard.security;

import com.cyberguard.allowlist.AllowlistEntry;
import com.cyberguard.allowlist.AllowlistEntryRepository;
import com.cyberguard.allowlist.AllowlistEntryType;
import com.cyberguard.user.UserAccount;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SsrfGuardServiceTest {

    private DnsResolver dnsResolver;
    private AllowlistEntryRepository allowlistRepo;
    private SsrfGuardService guard;

    @BeforeEach
    void setUp() {
        dnsResolver = mock(DnsResolver.class);
        allowlistRepo = mock(AllowlistEntryRepository.class);
        when(allowlistRepo.findActiveEntries(any())).thenReturn(List.of());
        guard = new SsrfGuardService(dnsResolver, allowlistRepo);
    }

    @Test
    void allowsPublicHttpsUrl() throws Exception {
        when(dnsResolver.resolveAll("example.org"))
                .thenReturn(new InetAddress[]{InetAddress.getByName("93.184.216.34")});

        TargetValidationResult result = guard.validateNetworkTarget("https://example.org/app");

        assertThat(result.allowed()).isTrue();
        assertThat(result.allowlistMatched()).isFalse();
        assertThat(result.resolvedAddresses()).containsExactly("93.184.216.34");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "file:///etc/passwd",
            "ftp://example.org/file",
            "gopher://127.0.0.1:70/",
            "javascript:alert(1)",
            "http://user:pass@example.org/",
            "https://example.org/#fragment",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://metadata.google.internal/computeMetadata/v1/"
    })
    void blocksDangerousSchemesObfuscatedIpsAndMetadataHosts(String url) {
        TargetValidationResult result = guard.validateNetworkTarget(url);
        assertThat(result.allowed()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.10",
            "192.168.1.50",
            "169.254.169.254",
            "::1"
    })
    void blocksPrivateLoopbackAndMetadataResolvedIpsByDefault(String ip) throws Exception {
        when(dnsResolver.resolveAll("target.test"))
                .thenReturn(new InetAddress[]{InetAddress.getByName(ip)});

        TargetValidationResult result = guard.validateNetworkTarget("https://target.test/");
        assertThat(result.allowed()).isFalse();
    }

    @Test
    void blocksDnsRebindingDualRecordWithOnePrivateIp() throws Exception {
        when(dnsResolver.resolveAll("rebind.example.org"))
                .thenReturn(new InetAddress[]{
                        InetAddress.getByName("93.184.216.34"),
                        InetAddress.getByName("10.10.0.5")
                });

        TargetValidationResult result = guard.validateNetworkTarget("https://rebind.example.org/");
        assertThat(result.allowed()).isFalse();
        assertThat(result.reasons()).anyMatch(r -> r.contains("10.10.0.5"));
    }

    @Test
    void allowsInternalStagingHostWhenCoveredByActiveHostnameAllowlist() throws Exception {
        UserAccount admin = new UserAccount(UUID.randomUUID(), "admin@local", "Admin", "hash");
        AllowlistEntry entry = new AllowlistEntry(
                UUID.randomUUID(),
                "staging.portal.internal",
                AllowlistEntryType.HOSTNAME,
                "TICKET-101",
                "Approved staging assessment",
                admin,
                Instant.now().plus(7, ChronoUnit.DAYS)
        );
        when(allowlistRepo.findActiveEntries(any())).thenReturn(List.of(entry));
        when(dnsResolver.resolveAll("staging.portal.internal"))
                .thenReturn(new InetAddress[]{InetAddress.getByName("10.20.30.40")});

        TargetValidationResult result = guard.validateNetworkTarget("https://staging.portal.internal/login");
        assertThat(result.allowed()).isTrue();
        assertThat(result.allowlistMatched()).isTrue();
        assertThat(result.matchedAllowlistEntry()).isEqualTo("staging.portal.internal");
    }

    @Test
    void allowsInternalStagingIpWhenCoveredByActiveCidrAllowlist() throws Exception {
        UserAccount admin = new UserAccount(UUID.randomUUID(), "admin@local", "Admin", "hash");
        AllowlistEntry entry = new AllowlistEntry(
                UUID.randomUUID(),
                "10.20.30.0/24",
                AllowlistEntryType.CIDR,
                "TICKET-102",
                "Staging VLAN",
                admin,
                Instant.now().plus(7, ChronoUnit.DAYS)
        );
        when(allowlistRepo.findActiveEntries(any())).thenReturn(List.of(entry));
        when(dnsResolver.resolveAll("app-01.internal"))
                .thenReturn(new InetAddress[]{InetAddress.getByName("10.20.30.55")});

        assertThat(guard.validateNetworkTarget("https://app-01.internal/").allowed()).isTrue();
    }

    @Test
    void neverAllowsCloudMetadataEvenIfHostnameMatchesAllowlist() throws Exception {
        UserAccount admin = new UserAccount(UUID.randomUUID(), "admin@local", "Admin", "hash");
        AllowlistEntry entry = new AllowlistEntry(
                UUID.randomUUID(),
                "evil-staging.internal",
                AllowlistEntryType.HOSTNAME,
                "TICKET-BAD",
                "Should still block metadata IP",
                admin,
                Instant.now().plus(7, ChronoUnit.DAYS)
        );
        when(allowlistRepo.findActiveEntries(any())).thenReturn(List.of(entry));
        when(dnsResolver.resolveAll("evil-staging.internal"))
                .thenReturn(new InetAddress[]{InetAddress.getByName("169.254.169.254")});

        TargetValidationResult result = guard.validateNetworkTarget("http://evil-staging.internal/latest/meta-data/");
        assertThat(result.allowed()).isFalse();
        assertThat(result.reasons()).anyMatch(r -> r.contains("cloud metadata"));
    }

    @Test
    void blocksWhenDnsResolutionFails() throws Exception {
        when(dnsResolver.resolveAll("missing.invalid")).thenThrow(new UnknownHostException("NXDOMAIN"));

        TargetValidationResult result = guard.validateNetworkTarget("https://missing.invalid/");
        assertThat(result.allowed()).isFalse();
    }
}
