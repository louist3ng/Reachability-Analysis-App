package com.test.reachability;

import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * MASH-ANDROID-0097 — CWE-798: Hardcoded IV in IvParameterSpec
 *
 * Demonstrates IvParameterSpec constructed from a hardcoded byte array
 * rather than a value generated at runtime from SecureRandom. A reused IV
 * removes per-encryption randomness, so identical plaintexts produce
 * identical ciphertexts.
 */
public class MashAndroid0097Activity extends AppCompatActivity {

    // VULNERABILITY: Static final byte array used as IV — hardcoded and reused across all operations
    // Semgrep Rule: hardcoded_iv_static_final_byte_array (MASH-ANDROID-0097)
    // Pattern: static final byte[] $IV = {...}; ... new IvParameterSpec($IV)
    // CWE: CWE-798 | OWASP Mobile: M5 | MASVS: crypto-1
    static final byte[] STATIC_IV = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                      0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};

    // Another form: static final byte[] with new byte[]{...}
    static final byte[] STATIC_IV_ALT = new byte[]{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                                     0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("Hardcoded IV demo results will appear here");

        Button btnInlineLiteral = new Button(this);
        btnInlineLiteral.setText("IvParameterSpec — inline byte[] literal");
        btnInlineLiteral.setOnClickListener(v -> inlineByteArrayIv());

        Button btnStaticFinal = new Button(this);
        btnStaticFinal.setText("IvParameterSpec — static final byte[]");
        btnStaticFinal.setOnClickListener(v -> staticFinalIv());

        layout.addView(btnInlineLiteral);
        layout.addView(btnStaticFinal);
        layout.addView(tvResult);

        setContentView(layout);
    }

    // VULNERABILITY: IvParameterSpec constructed from inline byte-array literal
    // Semgrep Rule: hardcoded_iv_byte_array_literal (MASH-ANDROID-0097)
    // Pattern: new IvParameterSpec(new byte[]{...})
    // CWE: CWE-798 | OWASP Mobile: M5 | MASVS: crypto-1
    private void inlineByteArrayIv() {
        try {
            byte[] keyBytes = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                               0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
            SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");

            // VULNERABILITY: Inline hardcoded IV — identical plaintexts yield identical ciphertexts
            IvParameterSpec iv = new IvParameterSpec(new byte[]{0x00, 0x01, 0x02, 0x03,
                    0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F});

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, key, iv);

            tvResult.setText("IvParameterSpec(new byte[]{...}) — hardcoded inline IV.\n"
                    + "Same IV reused every time = identical ciphertexts for same plaintext.\n"
                    + "Fix: Generate fresh IV with SecureRandom.nextBytes() per operation.");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }

    // VULNERABILITY: IvParameterSpec constructed from static final byte[] field
    // Semgrep Rule: hardcoded_iv_static_final_byte_array (MASH-ANDROID-0097)
    // Pattern: new IvParameterSpec($IV) where $IV is static final byte[]
    // CWE: CWE-798 | OWASP Mobile: M5 | MASVS: crypto-1
    private void staticFinalIv() {
        try {
            byte[] keyBytes = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                               0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
            SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");

            // VULNERABILITY: IV from class-scope static final field — reused across all calls
            IvParameterSpec iv = new IvParameterSpec(STATIC_IV);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, key, iv);

            tvResult.setText("IvParameterSpec(STATIC_IV) — hardcoded static final byte[] IV.\n"
                    + "Fixed IV reused for every encryption = patterns leak in ciphertext.\n"
                    + "Fix: Generate fresh IV with SecureRandom.nextBytes() per operation.");
        } catch (Exception e) {
            tvResult.setText("Error: " + e.getMessage());
        }
    }
}
