package com.cyberguard.security;

import java.net.InetAddress;
import java.net.UnknownHostException;

public final class CidrMatcher {

    private CidrMatcher() {
    }

    public static ParsedCidr parse(String cidr) {
        if (cidr == null || !cidr.contains("/")) {
            throw new IllegalArgumentException("CIDR must be in address/prefix format.");
        }
        String[] parts = cidr.trim().split("/", -1);
        if (parts.length != 2) {
            throw new IllegalArgumentException("Invalid CIDR format.");
        }
        String ipPart = parts[0].trim();
        if (!isLiteralIp(ipPart)) {
            throw new IllegalArgumentException("CIDR base must be a literal IPv4 or IPv6 address.");
        }
        final int prefix;
        try {
            prefix = Integer.parseInt(parts[1].trim());
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("CIDR prefix length must be numeric.");
        }
        InetAddress addr;
        try {
            addr = InetAddress.getByName(ipPart);
        } catch (UnknownHostException ex) {
            throw new IllegalArgumentException("Invalid IP address in CIDR.");
        }
        int maxBits = addr.getAddress().length * 8;
        if (prefix < 0 || prefix > maxBits) {
            throw new IllegalArgumentException("CIDR prefix length out of range.");
        }
        return new ParsedCidr(addr.getAddress(), prefix);
    }

    public static boolean matches(String cidr, InetAddress candidate) {
        ParsedCidr parsed = parse(cidr);
        return parsed.contains(candidate);
    }

    public static boolean isLiteralIp(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String trimmed = host.trim();
        if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            trimmed = trimmed.substring(1, trimmed.length() - 1);
        }
        // Strict dotted-quad IPv4 check (rejects decimal/hex/octal obfuscated forms here)
        String[] ipv4 = trimmed.split("\\.", -1);
        if (ipv4.length == 4) {
            for (String octet : ipv4) {
                if (octet.isEmpty() || octet.length() > 3) return false;
                if (octet.length() > 1 && octet.startsWith("0")) return false;
                for (int i = 0; i < octet.length(); i++) {
                    if (!Character.isDigit(octet.charAt(i))) return false;
                }
                int val = Integer.parseInt(octet);
                if (val < 0 || val > 255) return false;
            }
            return true;
        }
        // IPv6 literal contains ':' and only hex digits, ':', or '.'
        if (trimmed.contains(":")) {
            for (int i = 0; i < trimmed.length(); i++) {
                char c = trimmed.charAt(i);
                boolean ok = (c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F')
                        || c == ':' || c == '.';
                if (!ok) return false;
            }
            return true;
        }
        return false;
    }

    public static boolean isObfuscatedNumericIpv4(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String h = host.trim().toLowerCase();
        // Single integer like 2130706433 or hex like 0x7f000001
        if (h.matches("^0x[0-9a-f]+$") || h.matches("^\\d+$")) {
            return true;
        }
        // Dotted numeric form with leading zeros (octal) or hex segments
        String[] parts = h.split("\\.", -1);
        if (parts.length >= 2 && parts.length <= 4) {
            boolean allNumericOrHex = true;
            boolean hasObfuscation = false;
            for (String p : parts) {
                if (p.matches("^0x[0-9a-f]+$")) {
                    hasObfuscation = true;
                } else if (p.matches("^\\d+$")) {
                    if (p.length() > 1 && p.startsWith("0")) {
                        hasObfuscation = true;
                    }
                } else {
                    allNumericOrHex = false;
                    break;
                }
            }
            if (allNumericOrHex && (parts.length < 4 || hasObfuscation)) {
                return true;
            }
        }
        return false;
    }

    public record ParsedCidr(byte[] networkBytes, int prefixLength) {
        public boolean isIpv4() {
            return networkBytes.length == 4;
        }

        public boolean contains(InetAddress candidate) {
            byte[] cand = candidate.getAddress();
            if (cand.length != networkBytes.length) {
                return false;
            }
            int fullBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (networkBytes[i] != cand[i]) {
                    return false;
                }
            }
            if (remainingBits > 0) {
                int mask = (0xFF << (8 - remainingBits)) & 0xFF;
                return (networkBytes[fullBytes] & mask) == (cand[fullBytes] & mask);
            }
            return true;
        }
    }
}
