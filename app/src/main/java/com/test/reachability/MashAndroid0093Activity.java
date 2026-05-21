package com.test.reachability;

import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import java.security.KeyPairGenerator;

/**
 * MASH-ANDROID-0093 — CWE-326: Inadequate RSA Key Size (< 2048 bits)
 *
 * Demonstrates RSA key pair generation with key sizes below the minimum
 * safe threshold of 2048 bits. Smaller keys can be factored using modern
 * hardware, exposing all data ever encrypted or signed under the key.
 */
public class MashAndroid0093Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("RSA key size demo results will appear here");

        Button btnRsa512 = new Button(this);
        btnRsa512.setText("RSA KeyPairGenerator — 512 bits");
        btnRsa512.setOnClickListener(v -> generateRsa512());

        Button btnRsa1024 = new Button(this);
        btnRsa1024.setText("RSA KeyPairGenerator — 1024 bits");
        btnRsa1024.setOnClickListener(v -> generateRsa1024());

        Button btnRsa1024Inline = new Button(this);
        btnRsa1024Inline.setText("RSA KeyPairGenerator — 1024 inline");
        btnRsa1024Inline.setOnClickListener(v -> generateRsa1024Inline());

        layout.addView(btnRsa512);
        layout.addView(btnRsa1024);
        layout.addView(btnRsa1024Inline);
        layout.addView(tvResult);

        setContentView(layout);
    }

    // VULNERABILITY: KeyPairGenerator.initialize(512) — RSA key size far below 2048 minimum
    // Semgrep Rule: rsa_keypairgenerator_initialize_under_2048 (MASH-ANDROID-0093)
    // Pattern: $KPG = KeyPairGenerator.getInstance("RSA"); ... $KPG.initialize($N); where N < 2048
    // CWE: CWE-326 | OWASP Mobile: M5 | MASVS: crypto-1
    private void generateRsa512() {
        try {
            // VULNERABILITY: 512-bit RSA — trivially factorable with modern hardware
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(512);
            kpg.generateKeyPair();
            tvResult.setText("Generated 512-bit RSA key pair — trivially factorable.\n"
                    + "Fix: Use 2048 bits minimum, prefer 4096.");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }

    // VULNERABILITY: KeyPairGenerator.initialize(1024) — RSA key size below 2048 minimum
    // Semgrep Rule: rsa_keypairgenerator_initialize_under_2048 (MASH-ANDROID-0093)
    // CWE: CWE-326 | OWASP Mobile: M5 | MASVS: crypto-1
    private void generateRsa1024() {
        try {
            // VULNERABILITY: 1024-bit RSA — factorable with sufficient resources
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(1024);
            kpg.generateKeyPair();
            tvResult.setText("Generated 1024-bit RSA key pair — below safe minimum.\n"
                    + "Fix: Use 2048 bits minimum, prefer 4096.");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }

    // VULNERABILITY: Inline KeyPairGenerator.getInstance("RSA").initialize(1024)
    // Semgrep Rule: rsa_keypairgenerator_initialize_under_2048 (MASH-ANDROID-0093)
    // Pattern: KeyPairGenerator.getInstance("RSA").initialize($N)
    // CWE: CWE-326 | OWASP Mobile: M5 | MASVS: crypto-1
    private void generateRsa1024Inline() {
        try {
            // VULNERABILITY: Inline initialization with weak key size
            KeyPairGenerator.getInstance("RSA").initialize(1024);
            tvResult.setText("Inline RSA init with 1024 bits — below safe minimum.\n"
                    + "Fix: Use 2048 bits minimum, prefer 4096.");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }
}
