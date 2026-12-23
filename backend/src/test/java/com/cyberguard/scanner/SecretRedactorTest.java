package com.cyberguard.scanner;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SecretRedactorTest {

    @Test
    void masksTokensAndPropertySecretsWithoutLeakingRawValues() {
        String fakeSonar = "sqp_" + "a1b2c3d4e5f6g7h8i9j0k1l2";
        String fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
        String input = "# token=" + fakeSonar + "\naws_key=" + fakeAws + "\ndb.password=SuperSecret123!";

        String redacted = SecretRedactor.redactText(input);

        assertThat(redacted).doesNotContain(fakeSonar);
        assertThat(redacted).doesNotContain(fakeAws);
        assertThat(redacted).doesNotContain("SuperSecret123!");
        assertThat(redacted).contains("[REDACTED]");
    }

    @Test
    void masksPrivateKeyBlocks() {
        String pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----";
        assertThat(SecretRedactor.redactText(pem)).isEqualTo("[REDACTED PRIVATE KEY BLOCK]");
    }
}
