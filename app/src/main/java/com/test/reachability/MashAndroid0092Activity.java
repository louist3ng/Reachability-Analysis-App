package com.test.reachability;

import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import javax.crypto.Cipher;

/**
 * MASH-ANDROID-0092 — CWE-649: AES/CBC with PKCS Padding (Padding Oracle)
 *
 * Demonstrates Cipher.getInstance() called with AES in CBC mode and PKCS
 * padding, which is vulnerable to padding oracle attacks whenever decryption
 * errors are distinguishable to the caller.
 */
public class MashAndroid0092Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("AES/CBC padding oracle demo results will appear here");

        Button btnPkcs5 = new Button(this);
        btnPkcs5.setText("AES/CBC/PKCS5Padding");
        btnPkcs5.setOnClickListener(v -> cbcPkcs5());

        Button btnPkcs7 = new Button(this);
        btnPkcs7.setText("AES/CBC/PKCS7Padding");
        btnPkcs7.setOnClickListener(v -> cbcPkcs7());

        layout.addView(btnPkcs5);
        layout.addView(btnPkcs7);
        layout.addView(tvResult);

        setContentView(layout);
    }

    // VULNERABILITY: Cipher.getInstance("AES/CBC/PKCS5Padding") — padding oracle vulnerable
    // Semgrep Rule: cbc_pkcs_padding_oracle_vulnerable_cipher (MASH-ANDROID-0092)
    // Pattern: Cipher.getInstance($T) where $T matches "AES/CBC/PKCS[57]Padding"
    // CWE: CWE-649 | OWASP Mobile: M5 | MASVS: crypto-1
    private void cbcPkcs5() {
        try {
            // VULNERABILITY: AES/CBC/PKCS5Padding — no integrity check, padding oracle attack vector
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            tvResult.setText("Cipher.getInstance(\"AES/CBC/PKCS5Padding\")\n"
                    + "Vulnerable to padding oracle attacks — no integrity check before decryption.\n"
                    + "Fix: Use AES/GCM/NoPadding instead.");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }

    // VULNERABILITY: Cipher.getInstance("AES/CBC/PKCS7Padding") — padding oracle vulnerable
    // Semgrep Rule: cbc_pkcs_padding_oracle_vulnerable_cipher (MASH-ANDROID-0092)
    // CWE: CWE-649 | OWASP Mobile: M5 | MASVS: crypto-1
    private void cbcPkcs7() {
        try {
            // VULNERABILITY: AES/CBC/PKCS7Padding — same padding oracle issue as PKCS5
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS7Padding");
            tvResult.setText("Cipher.getInstance(\"AES/CBC/PKCS7Padding\")\n"
                    + "Vulnerable to padding oracle attacks — tampered ciphertexts processed normally.\n"
                    + "Fix: Use AES/GCM/NoPadding instead.");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }
}
