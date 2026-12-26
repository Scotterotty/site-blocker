package com.scotterotty.siteblocker;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (Store.isOn(context) && VpnService.prepare(context) == null) {
            context.startForegroundService(new Intent(context, BlockerVpnService.class));
        }
    }
}
