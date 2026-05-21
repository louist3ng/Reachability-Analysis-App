package com.test.reachability;

import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import javax.crypto.Cipher;

/**
 * MASH-ANDROID-0090 — CWE-780: RSA Cipher Without OAEP Padding
 *
 * Demonstrates Cipher.getInstance() called with RSA transformations that
 * do not use OAEP padding. Without OAEP, RSA encryption is deterministic
 * for short/predictable inputs and provides no integrity guarantee.
 */
public class MashAndroid0090Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("RSA cipher padding demo results will appear here");

        Button btnRsaPlain = new Button(this);
        btnRsaPlain.setText("RSA (no padding specified)");
        btnRsaPlain.setOnClickListener(v -> rsaPlain());

        Button btnRsaNoPadding = new Button(this);
        btnRsaNoPadding.setText("RSA/ECB/NoPadding");
        btnRsaNoPadding.setOnClickListener(v -> rsaNoPadding());

        Button btnRsaPkcs1 = new Button(this);
        btnRsaPkcs1.setText("RSA/ECB/PKCS1Padding");
        btnRsaPkcs1.setOnClickListener(v -> rsaPkcs1Padding());

        layout.addView(btnRsaPlain);
        layout.addView(btnRsaNoPadding);
        layout.addView(btnRsaPkcs1);
        layout.addView(tvResult);

        setContentView(layout);
    }

    // VULNERABILITY: Cipher.getInstance("RSA") — no padding mode specified
    // Semgrep Rule: rsa_cipher_without_oaep_padding (MASH-ANDROID-0090)
    // Pattern: Cipher.getInstance($TRANSFORM) where $TRANSFORM matches "RSA" without OAEP
    // CWE: CWE-780 | OWASP Mobile: M5 | MASVS: crypto-1
    private void rsaPlain() {
        try {
            // VULNERABILITY: Plain "RSA" — deterministic encryption, no integrity check
            Cipher cipher = Cipher.getInstance("RSA");
            tvResult.setText("Cipher.getInstance(\"RSA\") — no padding, deterministic ciphertext");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }

    // VULNERABILITY: Cipher.getInstance("RSA/ECB/NoPadding") — explicit no padding
    // Semgrep Rule: rsa_cipher_without_oaep_padding (MASH-ANDROID-0090)
    // CWE: CWE-780 | OWASP Mobile: M5 | MASVS: crypto-1
    private void rsaNoPadding() {
        try {
            // VULNERABILITY: RSA/ECB/NoPadding — textbook RSA, fully deterministic
            Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
            tvResult.setText("Cipher.getInstance(\"RSA/ECB/NoPadding\") — textbook RSA, no padding");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }

    // VULNERABILITY: Cipher.getInstance("RSA/ECB/PKCS1Padding") — weak PKCS#1 v1.5 padding
    // Semgrep Rule: rsa_cipher_without_oaep_padding (MASH-ANDROID-0090)
    // CWE: CWE-780 | OWASP Mobile: M5 | MASVS: crypto-1
    private void rsaPkcs1Padding() {
        try {
            // VULNERABILITY: PKCS1Padding is vulnerable to Bleichenbacher attacks, not OAEP
            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            tvResult.setText("Cipher.getInstance(\"RSA/ECB/PKCS1Padding\") — PKCS#1 v1.5, not OAEP");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }
}
