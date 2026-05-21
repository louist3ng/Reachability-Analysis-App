package com.test.reachability;

import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

/**
 * MASH-ANDROID-0089 — CWE-384: StrandHogg Task Hijacking
 *
 * This activity is declared in AndroidManifest.xml with:
 *   android:taskAffinity="com.test.reachability"
 *   android:allowTaskReparenting="true"
 *
 * These attributes allow a malicious app sharing the same task affinity to
 * reparent its activity into this app's task stack, replacing the visible
 * screen with attacker-controlled UI that can capture credentials.
 *
 * The vulnerability is in the manifest declaration, not in the Java code.
 */
public class MashAndroid0089Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("StrandHogg task hijacking demo — vulnerability is in manifest attributes");

        Button btnShowInfo = new Button(this);
        btnShowInfo.setText("Show Task Affinity Info");
        btnShowInfo.setOnClickListener(v -> showTaskInfo());

        layout.addView(btnShowInfo);
        layout.addView(tvResult);

        setContentView(layout);
    }

    private void showTaskInfo() {
        // Display the current task affinity information to demonstrate the vulnerability
        String info = "StrandHogg Vulnerability (CWE-384)\n\n"
                + "This activity is declared with:\n"
                + "  android:taskAffinity=\"com.test.reachability\"\n"
                + "  android:allowTaskReparenting=\"true\"\n\n"
                + "A malicious app with the same taskAffinity can insert its\n"
                + "own activity into this app's task stack, replacing the\n"
                + "visible screen with attacker-controlled UI.\n\n"
                + "Fix: Set android:taskAffinity=\"\" on the activity or\n"
                + "application element.";
        tvResult.setText(info);
    }
}
