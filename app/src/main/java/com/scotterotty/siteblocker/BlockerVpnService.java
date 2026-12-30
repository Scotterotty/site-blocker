package com.scotterotty.siteblocker;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.URL;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;

/**
 * Only DNS lookups go through this VPN. Everything else uses the normal connection.
 * Lookups are answered by Cloudflare's family filter (blocks adult and malware sites).
 */
public class BlockerVpnService extends VpnService {
    private static final String ADDRESS = "10.111.222.1";
    private static final String DNS = "10.111.222.2";
    private static final String[] UPSTREAM = {"1.1.1.3", "1.0.0.3"};

    /** Whether the latest lookup was sent encrypted. Null until the first one. */
    static volatile Boolean encrypted;

    private final ExecutorService pool = Executors.newFixedThreadPool(8);
    private volatile ParcelFileDescriptor tun;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("on", "Protection",
                NotificationManager.IMPORTANCE_LOW));
        startForeground(1, new Notification.Builder(this, "on")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("Site Blocker is on")
                .build());
        if (!Store.isOn(this)) {
            shutdown();
            return START_NOT_STICKY;
        }
        if (tun == null) {
            tun = new Builder()
                    .setSession("Site Blocker")
                    .addAddress(ADDRESS, 32)
                    .addDnsServer(DNS)
                    .addRoute(DNS, 32)
                    .allowFamily(OsConstants.AF_INET6)
                    .establish();
            if (tun == null) {
                stopSelf();
                return START_NOT_STICKY;
            }
            ParcelFileDescriptor fd = tun;
            new Thread(() -> read(fd)).start();
        }
        return START_STICKY;
    }

    private void read(ParcelFileDescriptor fd) {
        byte[] buffer = new byte[32767];
        FileInputStream in = new FileInputStream(fd.getFileDescriptor());
        FileOutputStream out = new FileOutputStream(fd.getFileDescriptor());
        StructPollfd poll = new StructPollfd();
        poll.fd = fd.getFileDescriptor();
        poll.events = (short) OsConstants.POLLIN;
        try {
            while (tun == fd) {
                if (Os.poll(new StructPollfd[]{poll}, 500) <= 0) continue;
                int n = in.read(buffer);
                if (n < 28 || (buffer[0] >> 4) != 4 || buffer[9] != 17) continue; // IPv4 UDP only
                byte[] packet = Arrays.copyOf(buffer, n);
                pool.execute(() -> answer(packet, out));
            }
        } catch (IOException | ErrnoException e) {
            // The interface was closed.
        }
    }

    private void answer(byte[] packet, FileOutputStream out) {
        int ihl = (packet[0] & 0x0f) * 4;
        if (packet.length < ihl + 8 + 12) return;
        int port = ((packet[ihl + 2] & 0xff) << 8) | (packet[ihl + 3] & 0xff);
        if (port != 53) return;
        byte[] query = Arrays.copyOfRange(packet, ihl + 8, packet.length);
        String name = Dns.queryName(query);
        if (name == null) return;
        byte[] result;
        String safe = SafeSearch.target(name);
        if (Dns.isBlocked(name, Store.sites(this))) {
            result = Dns.notFound(query);
        } else if (safe != null) {
            try {
                result = SafeSearch.answer(query, safe, ask(SafeSearch.lookup(query, safe)));
            } catch (IndexOutOfBoundsException e) {
                return; // malformed question
            }
        } else {
            result = ask(query);
        }
        if (result == null) return;
        byte[] reply = Dns.reply(packet, result);
        try {
            synchronized (out) {
                out.write(reply);
            }
        } catch (IOException e) {
            // The interface was closed.
        }
    }

    /** Encrypted (DNS over HTTPS) first; plain DNS if a network won't allow it, so sites still load. */
    private byte[] ask(byte[] query) {
        for (String server : UPSTREAM) {
            try {
                HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + server + "/dns-query").openConnection();
                c.setConnectTimeout(2000);
                c.setReadTimeout(3000);
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/dns-message");
                c.setRequestProperty("Accept", "application/dns-message");
                try (OutputStream body = c.getOutputStream()) {
                    body.write(query);
                }
                if (c.getResponseCode() != 200) throw new IOException("HTTP " + c.getResponseCode());
                // Reading to the end and closing lets the connection be reused.
                try (InputStream in = c.getInputStream()) {
                    ByteArrayOutputStream result = new ByteArrayOutputStream();
                    byte[] chunk = new byte[4096];
                    for (int n; (n = in.read(chunk)) > 0; ) result.write(chunk, 0, n);
                    encrypted = true;
                    return result.toByteArray();
                }
            } catch (IOException e) {
                // Try the next server.
            }
        }
        encrypted = false;
        for (String server : UPSTREAM) {
            try (DatagramSocket socket = new DatagramSocket()) {
                protect(socket);
                socket.setSoTimeout(3000);
                socket.send(new DatagramPacket(query, query.length, InetAddress.getByName(server), 53));
                DatagramPacket response = new DatagramPacket(new byte[4096], 4096);
                socket.receive(response);
                return Arrays.copyOf(response.getData(), response.getLength());
            } catch (IOException e) {
                // Try the next server.
            }
        }
        return null;
    }

    private void shutdown() {
        ParcelFileDescriptor fd = tun;
        tun = null;
        if (fd != null) {
            try {
                fd.close();
            } catch (IOException ignored) {
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onRevoke() {
        shutdown();
    }

    @Override
    public void onDestroy() {
        shutdown();
        pool.shutdownNow();
    }
}
