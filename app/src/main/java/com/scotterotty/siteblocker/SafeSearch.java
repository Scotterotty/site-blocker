package com.scotterotty.siteblocker;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

/** Answers search engine lookups with the address of their locked SafeSearch version. */
final class SafeSearch {
    private static final Pattern GOOGLE =
            Pattern.compile("(www\\.)?google\\.(com|[a-z]{2}|co\\.[a-z]{2}|com\\.[a-z]{2})");

    /** The SafeSearch host to use instead of this name, or null if it isn't a search engine. */
    static String target(String name) {
        if (GOOGLE.matcher(name).matches()) return "forcesafesearch.google.com";
        switch (name) {
            case "bing.com": case "www.bing.com": case "edgeservices.bing.com":
                return "strict.bing.com";
            case "duckduckgo.com": case "www.duckduckgo.com": case "start.duckduckgo.com":
            case "html.duckduckgo.com": case "lite.duckduckgo.com":
                return "safe.duckduckgo.com";
            case "search.brave.com":
                return "forcesafe.search.brave.com";
            default:
                return null;
        }
    }

    /** The record type asked for (1 is IPv4, 28 is IPv6). */
    static int type(byte[] query) {
        int i = questionEnd(query) - 4;
        return u16(query, i);
    }

    /** A lookup for host, with the same id and record type as the original. */
    static byte[] lookup(byte[] query, String host) {
        ByteArrayOutputStream q = new ByteArrayOutputStream();
        q.write(query, 0, 2);
        q.write(new byte[]{1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 0, 10);
        byte[] name = encode(host);
        q.write(name, 0, name.length);
        q.write(query, questionEnd(query) - 4, 4);
        return q.toByteArray();
    }

    /**
     * The reply to the original query: "this name is an alias of host", then host's addresses.
     * Types other than IPv4 and IPv6 get an empty answer, so no other route to the unfiltered site
     * is handed out. Returns null if the upstream answer is unusable, so nothing unfiltered leaks.
     */
    static byte[] answer(byte[] query, String host, byte[] upstream) {
        int type = type(query);
        List<byte[]> addresses = new ArrayList<>();
        if (type == 1 || type == 28) {
            try {
                if (upstream == null || (upstream[3] & 0x0f) != 0) return null;
                int i = 12;
                for (int q = u16(upstream, 4); q > 0; q--) i = skipName(upstream, i) + 4;
                for (int a = u16(upstream, 6); a > 0; a--) {
                    i = skipName(upstream, i);
                    int length = u16(upstream, i + 8);
                    if (u16(upstream, i) == type) {
                        addresses.add(Arrays.copyOfRange(upstream, i + 10, i + 10 + length));
                    }
                    i += 10 + length;
                }
            } catch (IndexOutOfBoundsException | IllegalArgumentException e) {
                return null;
            }
        }
        int end = questionEnd(query);
        ByteArrayOutputStream r = new ByteArrayOutputStream();
        r.write(query, 0, 2);
        int count = type == 1 || type == 28 ? 1 + addresses.size() : 0;
        r.write(new byte[]{(byte) 0x81, (byte) 0x80, 0, 1, 0, (byte) count, 0, 0, 0, 0}, 0, 10);
        r.write(query, 12, end - 12);
        if (count == 0) return r.toByteArray();
        byte[] name = encode(host);
        record(r, 12, 5, name);
        int alias = end + 12; // where the host name starts in the record just written
        for (byte[] address : addresses) record(r, alias, type, address);
        return r.toByteArray();
    }

    private static void record(ByteArrayOutputStream r, int nameAt, int type, byte[] data) {
        byte[] head = {(byte) (0xc0 | nameAt >> 8), (byte) nameAt, 0, (byte) type, 0, 1,
                0, 0, 1, 44, (byte) (data.length >> 8), (byte) data.length};
        r.write(head, 0, head.length);
        r.write(data, 0, data.length);
    }

    private static byte[] encode(String host) {
        ByteArrayOutputStream n = new ByteArrayOutputStream();
        for (String label : host.split("\\.")) {
            n.write(label.length());
            for (char c : label.toCharArray()) n.write(c);
        }
        n.write(0);
        return n.toByteArray();
    }

    private static int questionEnd(byte[] m) {
        return skipName(m, 12) + 4;
    }

    private static int skipName(byte[] m, int i) {
        while (true) {
            int length = m[i] & 0xff;
            if (length == 0) return i + 1;
            if ((length & 0xc0) == 0xc0) return i + 2;
            i += length + 1;
        }
    }

    private static int u16(byte[] m, int i) {
        return (m[i] & 0xff) << 8 | (m[i + 1] & 0xff);
    }
}
