package com.scotterotty.siteblocker;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.LongConsumer;

public class MainActivity extends Activity {
    private static final int VPN = 1;
    private LinearLayout list;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        list.setPadding(pad, pad * 3, pad, pad);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(list);
        setContentView(scroll);
    }

    @Override
    protected void onResume() {
        super.onResume();
        draw();
    }

    private void draw() {
        list.removeAllViews();
        boolean on = Store.isOn(this);
        text(on ? "Protection is ON" : "Protection is OFF", 26);
        Boolean encrypted = BlockerVpnService.encrypted;
        if (on && encrypted != null) {
            text(encrypted ? "Site lookups: encrypted" : "Site lookups: NOT encrypted on this network", 16);
        }
        if (!on) {
            button("Turn on protection", this::turnOn);
        } else {
            // VPN can be dropped by the system or in settings; this puts it back.
            if (VpnService.prepare(this) == null) startBlocker();
            else button("VPN is disconnected. Reconnect", this::turnOn);
            if (!admin().isAdminActive(adminName())) button("Turn on uninstall protection", this::askAdmin);
            button("Open VPN settings (turn on Always-on)",
                    () -> startActivity(new Intent(Settings.ACTION_VPN_SETTINGS)));
        }

        text("\nBlock an extra site", 18);
        EditText input = new EditText(this);
        input.setHint("example.com");
        input.setSingleLine();
        list.addView(input);
        button("Block it", () -> add(input.getText().toString()));
        Set<String> sites = new TreeSet<>(Store.sites(this));
        if (!sites.isEmpty()) {
            text(sites.size() + " extra site(s) blocked", 14);
            button("Remove them all (needs unlock)", () -> ifUnlocked(() -> {
                Store.setSites(this, new TreeSet<>());
                draw();
            }));
        }

        if (on) {
            text("\nTurning it off takes a 30 day wait, then you have 48 hours to do it.", 14);
            if (Store.requestedAt(this) == 0) {
                button("Start the 30 day unlock wait", this::confirmWait);
            } else {
                button("Check unlock / turn off", () -> ifUnlocked(this::turnOff));
            }
        }
    }

    private void text(String s, int size) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        list.addView(t);
    }

    private void button(String label, Runnable action) {
        Button b = new Button(this);
        b.setText(label);
        b.setOnClickListener(v -> action.run());
        list.addView(b);
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    private DevicePolicyManager admin() {
        return getSystemService(DevicePolicyManager.class);
    }

    private ComponentName adminName() {
        return new ComponentName(this, AdminReceiver.class);
    }

    private void turnOn() {
        Intent ask = VpnService.prepare(this);
        if (ask != null) startActivityForResult(ask, VPN);
        else onActivityResult(VPN, RESULT_OK, null);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request != VPN || result != RESULT_OK) return;
        Store.setOn(this, true);
        startBlocker();
        if (!admin().isAdminActive(adminName())) askAdmin();
        draw();
    }

    private void startBlocker() {
        startForegroundService(new Intent(this, BlockerVpnService.class));
    }

    private void askAdmin() {
        startActivity(new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
                .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, adminName())
                .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                        "Stops Site Blocker from being uninstalled on impulse."));
    }

    private void add(String raw) {
        String s = raw.trim().toLowerCase(Locale.ROOT)
                .replaceFirst("^[a-z]+://", "")
                .replaceFirst("[/?#:].*$", "")
                .replaceFirst("^www\\.", "");
        if (!s.matches("[a-z0-9-]+(\\.[a-z0-9-]+)+")) {
            toast("Type a site like example.com");
            return;
        }
        Set<String> sites = Store.sites(this);
        sites.add(s);
        Store.setSites(this, sites);
        draw();
    }

    private void confirmWait() {
        new AlertDialog.Builder(this)
                .setMessage("Start the 30 day wait to unlock?")
                .setNegativeButton("No, stay locked", null)
                .setPositiveButton("Start", (d, w) -> withTime(now -> {
                    Store.setRequestedAt(this, now);
                    draw();
                }))
                .show();
    }

    private void ifUnlocked(Runnable action) {
        if (Store.requestedAt(this) == 0) {
            toast(Store.isOn(this) ? "Locked. Start the 30 day wait first." : "Turn protection on first.");
            return;
        }
        withTime(now -> {
            long asked = Store.requestedAt(this);
            switch (Lock.state(asked, now)) {
                case OPEN:
                    action.run();
                    break;
                case WAITING:
                    long days = (asked + Lock.WAIT - now) / 86_400_000L + 1;
                    toast("Still locked. About " + days + " day(s) to go.");
                    break;
                default:
                    Store.setRequestedAt(this, 0);
                    toast("The window passed. Locked again.");
                    draw();
            }
        });
    }

    private void turnOff() {
        Store.setOn(this, false);
        Store.setRequestedAt(this, 0);
        startBlocker(); // sees it's off and closes the VPN
        if (admin().isAdminActive(adminName())) admin().removeActiveAdmin(adminName());
        draw();
    }

    /** Uses a web server's clock, so changing the phone's date doesn't skip the wait. */
    private void withTime(LongConsumer then) {
        new Thread(() -> {
            long now = 0;
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("https://www.google.com").openConnection();
                c.setRequestMethod("HEAD");
                c.setUseCaches(false);
                c.setConnectTimeout(8000);
                c.setReadTimeout(8000);
                now = c.getHeaderFieldDate("Date", 0);
                c.disconnect();
            } catch (IOException ignored) {
            }
            long time = now;
            runOnUiThread(() -> {
                if (time > 0) then.accept(time);
                else toast("Couldn't check the time. Connect to the internet.");
            });
        }).start();
    }
}
