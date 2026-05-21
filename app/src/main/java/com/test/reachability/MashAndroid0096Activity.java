package com.test.reachability;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.preference.PreferenceManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

/**
 * MASH-ANDROID-0096 — CWE-311: Unencrypted SharedPreferences
 *
 * Demonstrates using standard (unencrypted) SharedPreferences API instead
 * of EncryptedSharedPreferences. Standard SharedPreferences writes plaintext
 * XML under the app data directory, readable via physical access with debug
 * enabled, root, or a device backup.
 */
public class MashAndroid0096Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("Unencrypted SharedPreferences demo results will appear here");

        Button btnGetSharedPrefs = new Button(this);
        btnGetSharedPrefs.setText("getSharedPreferences (unencrypted)");
        btnGetSharedPrefs.setOnClickListener(v -> useGetSharedPreferences());

        Button btnDefaultPrefs = new Button(this);
        btnDefaultPrefs.setText("getDefaultSharedPreferences (unencrypted)");
        btnDefaultPrefs.setOnClickListener(v -> useDefaultSharedPreferences());

        layout.addView(btnGetSharedPrefs);
        layout.addView(btnDefaultPrefs);
        layout.addView(tvResult);

        setContentView(layout);
    }

    // VULNERABILITY: Context.getSharedPreferences() — unencrypted plaintext XML storage
    // Semgrep Rule: unencrypted_shared_preferences_get (MASH-ANDROID-0096)
    // Pattern: $CTX.getSharedPreferences(...)
    // CWE: CWE-311 | OWASP Mobile: M2 | MASVS: storage-1
    private void useGetSharedPreferences() {
        // VULNERABILITY: Plaintext SharedPreferences — keys and values stored unencrypted
        SharedPreferences prefs = getSharedPreferences("user_data", MODE_PRIVATE);
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("session_token", "abc123-fake-token");
        editor.putString("username", "admin");
        editor.apply();

        String token = prefs.getString("session_token", "none");
        tvResult.setText("Wrote to unencrypted SharedPreferences (getSharedPreferences):\n"
                + "  session_token = " + token + "\n\n"
                + "Stored as plaintext XML in app data directory.\n"
                + "Fix: Use EncryptedSharedPreferences.create() with MasterKey.");
    }

    // VULNERABILITY: PreferenceManager.getDefaultSharedPreferences() — unencrypted plaintext
    // Semgrep Rule: unencrypted_shared_preferences_get (MASH-ANDROID-0096)
    // Pattern: PreferenceManager.getDefaultSharedPreferences(...)
    // CWE: CWE-311 | OWASP Mobile: M2 | MASVS: storage-1
    @SuppressWarnings("deprecation")
    private void useDefaultSharedPreferences() {
        // VULNERABILITY: Default SharedPreferences — also unencrypted plaintext XML
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("api_key", "sk-fake-api-key-12345");
        editor.apply();

        String apiKey = prefs.getString("api_key", "none");
        tvResult.setText("Wrote to unencrypted SharedPreferences (getDefaultSharedPreferences):\n"
                + "  api_key = " + apiKey + "\n\n"
                + "Stored as plaintext XML in app data directory.\n"
                + "Fix: Use EncryptedSharedPreferences.create() with MasterKey.");
    }
}
