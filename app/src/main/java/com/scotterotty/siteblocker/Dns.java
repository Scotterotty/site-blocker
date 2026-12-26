package com.scotterotty.siteblocker;

import java.util.Locale;
import java.util.Set;

/** Just enough DNS and IPv4/UDP handling to answer the phone's lookups. */
final class Dns {
    /** The name being looked up, or null if the message is malformed. */
    static String queryName(byte[] m) {
        StringBuilder name = new StringBuilder();
        int i = 12;
        while (i < m.length) {
            int len = m[i++] & 0xff;
            if (len == 0) return name.toString().toLowerCase(Locale.ROOT);
            if (len > 63 || i + len > m.length) return null;
            if (name.length() > 0) name.append('.');
            for (int k = 0; k < len; k++) name.append((char) (m[i++] & 0xff));
        }
        return null;
    }

    /** Secure DNS servers a browser could use to go around the filter (subdomains included). */
    private static final Set<String> BYPASS = Set.of(
            "dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one",
            "dns.nextdns.io", "doh.cleanbrowsing.org", "doh.opendns.com", "doh.familyshield.opendns.com",
            "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
            "dns.adguard.com", "dns.adguard-dns.com", "unfiltered.adguard-dns.com",
            "doh.dns.sb", "dns.mullvad.net", "doh.mullvad.net", "freedns.controld.com",
            "doh.xfinity.com", "dns.sb", "doh.applied-privacy.net", "public.dns.iij.jp");

    static boolean isBlocked(String name, Set<String> sites) {
        // Tells Firefox not to go around the phone's DNS.
        if (name.equals("use-application-dns.net")) return true;
        for (String s = name; ; s = s.substring(s.indexOf('.') + 1)) {
            if (sites.contains(s) || BYPASS.contains(s)) return true;
            if (s.indexOf('.') < 0) return false;
        }
    }

    /** "no such site" answer: the query with the response and NXDOMAIN flags set. */
    static byte[] notFound(byte[] query) {
        int end = 12;
        while (query[end] != 0) end += (query[end] & 0xff) + 1;
        end += 5; // zero byte, type, class
        byte[] r = new byte[end];
        System.arraycopy(query, 0, r, 0, end);
        r[2] = (byte) 0x81;
        r[3] = (byte) 0x83;
        r[4] = 0; r[5] = 1;
        for (int i = 6; i < 12; i++) r[i] = 0;
        return r;
    }

    /** Wraps a DNS answer in IPv4 and UDP headers, swapping the request's addresses and ports. */
    static byte[] reply(byte[] request, byte[] dns) {
        int ihl = (request[0] & 0x0f) * 4;
        byte[] p = new byte[28 + dns.length];
        p[0] = 0x45;
        p[2] = (byte) (p.length >> 8); p[3] = (byte) p.length;
        p[8] = 64; p[9] = 17;
        System.arraycopy(request, 16, p, 12, 4);
        System.arraycopy(request, 12, p, 16, 4);
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        p[10] = (byte) (~sum >> 8); p[11] = (byte) ~sum;
        System.arraycopy(request, ihl + 2, p, 20, 2);
        System.arraycopy(request, ihl, p, 22, 2);
        int udp = 8 + dns.length;
        p[24] = (byte) (udp >> 8); p[25] = (byte) udp; // checksum 0 is valid over IPv4
        System.arraycopy(dns, 0, p, 28, dns.length);
        return p;
    }
}
