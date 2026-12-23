package com.cyberguard.security;

import java.net.InetAddress;
import java.net.UnknownHostException;

public interface DnsResolver {
    InetAddress[] resolveAll(String hostname) throws UnknownHostException;
}
