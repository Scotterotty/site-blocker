package com.scotterotty.siteblocker;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.HashSet;
import java.util.Set;

final class Store {
    private static SharedPreferences p(Context c) {
        return c.getSharedPreferences("blocker", Context.MODE_PRIVATE);
    }
    static boolean isOn(Context c) { return p(c).getBoolean("on", false); }
    static void setOn(Context c, boolean on) { p(c).edit().putBoolean("on", on).apply(); }
    static long requestedAt(Context c) { return p(c).getLong("requestedAt", 0); }
    static void setRequestedAt(Context c, long t) { p(c).edit().putLong("requestedAt", t).apply(); }
    static Set<String> sites(Context c) {
        return new HashSet<>(p(c).getStringSet("sites", new HashSet<>()));
    }
    static void setSites(Context c, Set<String> s) { p(c).edit().putStringSet("sites", s).apply(); }
}
