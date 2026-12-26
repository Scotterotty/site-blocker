package com.scotterotty.siteblocker;

import android.app.admin.DeviceAdminReceiver;
import android.content.Context;
import android.content.Intent;

public class AdminReceiver extends DeviceAdminReceiver {
    @Override
    public CharSequence onDisableRequested(Context context, Intent intent) {
        return "You set this up to protect yourself. Turning it off lets Site Blocker be uninstalled. "
                + "You can cancel and wait out the urge.";
    }
}
