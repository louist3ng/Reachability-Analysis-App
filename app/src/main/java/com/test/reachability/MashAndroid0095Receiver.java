package com.test.reachability;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * MASH-ANDROID-0095 — SECRET_CODE BroadcastReceiver
 *
 * Registered in AndroidManifest.xml for android.provider.Telephony.SECRET_CODE
 * with data scheme android_secret_code. This receiver is the target of the
 * CWE-200 detection rule.
 */
public class MashAndroid0095Receiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        // VULNERABILITY: This receiver is triggered by dialer code *#*#1234#*#*
        // or programmatically by any app — exposes hidden functionality
        Log.d("MashAndroid0095", "SECRET_CODE broadcast received: " + intent.getAction());
    }
}
