package com.test.reachability;

import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

/**
 * MASH-ANDROID-0095 — CWE-200: SECRET_CODE Broadcast Receiver
 *
 * The vulnerability is in the AndroidManifest.xml where a BroadcastReceiver
 * is registered with:
 *   <action android:name="android.provider.Telephony.SECRET_CODE" />
 *   <data android:scheme="android_secret_code" android:host="1234" />
 *
 * This exposes hidden functionality through dialer codes like *#*#1234#*#*
 * and can be triggered programmatically by other apps without user interaction.
 *
 * The vulnerability is in the manifest declaration, not in the Java code.
 */
public class MashAndroid0095Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("SECRET_CODE receiver demo — vulnerability is in manifest declaration");

        Button btnShowInfo = new Button(this);
        btnShowInfo.setText("Show SECRET_CODE Receiver Info");
        btnShowInfo.setOnClickListener(v -> showSecretCodeInfo());

        layout.addView(btnShowInfo);
        layout.addView(tvResult);

        setContentView(layout);
    }

    private void showSecretCodeInfo() {
        String info = "SECRET_CODE Receiver Vulnerability (CWE-200)\n\n"
                + "AndroidManifest.xml declares a BroadcastReceiver with:\n"
                + "  action: android.provider.Telephony.SECRET_CODE\n"
                + "  scheme: android_secret_code\n"
                + "  host: 1234\n\n"
                + "This receiver responds to dialer code *#*#1234#*#*\n"
                + "and can be invoked programmatically by any app via:\n"
                + "  sendBroadcast(new Intent(\n"
                + "    \"android.provider.Telephony.SECRET_CODE\",\n"
                + "    Uri.parse(\"android_secret_code://1234\")))\n\n"
                + "Fix: Remove from release builds or isolate in\n"
                + "debug-only manifest variant.";
        tvResult.setText(info);
    }
}
