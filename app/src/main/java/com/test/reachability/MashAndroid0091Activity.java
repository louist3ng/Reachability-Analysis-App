package com.test.reachability;

import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

/**
 * MASH-ANDROID-0091 — CWE-477: Deprecated/Obsolete minSdkVersion
 *
 * The vulnerability is in the build configuration, not Java code:
 *   build.gradle.kts:  minSdk = 21   (below the safe threshold of 29)
 *
 * API level 21 (Android 5.0) no longer receives security patches. Devices
 * running these versions retain known platform vulnerabilities that cannot
 * be fixed by the user, so the app's data and runtime protections may be
 * undermined by issues in the underlying OS.
 *
 * This activity exists so the MASH-ANDROID-0091 rule has a corresponding
 * activity in the test app. The actual detection target is the Gradle file
 * and/or manifest attribute.
 */
public class MashAndroid0091Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("Deprecated minSdkVersion demo — vulnerability is in build.gradle.kts");

        Button btnShowInfo = new Button(this);
        btnShowInfo.setText("Show minSdkVersion Info");
        btnShowInfo.setOnClickListener(v -> showMinSdkInfo());

        layout.addView(btnShowInfo);
        layout.addView(tvResult);

        setContentView(layout);
    }

    private void showMinSdkInfo() {
        int currentMinSdk = android.os.Build.VERSION.SDK_INT;
        String info = "Deprecated minSdkVersion (CWE-477)\n\n"
                + "build.gradle.kts declares: minSdk = 21\n"
                + "Safe minimum threshold: 29 (Android 10)\n\n"
                + "Current device API level: " + currentMinSdk + "\n\n"
                + "API levels 28 and below no longer receive Android\n"
                + "security patches. The app can install on devices with\n"
                + "unpatched OS-level vulnerabilities.\n\n"
                + "Fix: Raise minSdk to 29 or above in build.gradle.kts.";
        tvResult.setText(info);
    }
}
