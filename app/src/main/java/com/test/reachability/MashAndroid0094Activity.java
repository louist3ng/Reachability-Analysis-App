package com.test.reachability;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.WebView;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

/**
 * MASH-ANDROID-0094 — CWE-923: WebView loadUrl with Unvalidated Intent Data
 *
 * Demonstrates WebView.loadUrl() receiving a URL taken directly from an
 * incoming Intent without scheme+host validation against an explicit allowlist.
 * Without validation, any caller can supply a file://, javascript:, or
 * arbitrary external host URL.
 */
public class MashAndroid0094Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("WebView unvalidated Intent URL demo results will appear here");

        Button btnStringExtra = new Button(this);
        btnStringExtra.setText("loadUrl from getStringExtra (unvalidated)");
        btnStringExtra.setOnClickListener(v -> loadFromStringExtra());

        Button btnDataUri = new Button(this);
        btnDataUri.setText("loadUrl from getData() (unvalidated)");
        btnDataUri.setOnClickListener(v -> loadFromDataUri());

        layout.addView(btnStringExtra);
        layout.addView(btnDataUri);
        layout.addView(tvResult);

        setContentView(layout);
    }

    // VULNERABILITY: WebView.loadUrl() with URL from intent.getStringExtra() — no validation
    // Semgrep Rule: webview_loadurl_unvalidated_intent_string_extra (MASH-ANDROID-0094)
    // Pattern: String $URL = $INTENT.getStringExtra(...); ... $WV.loadUrl($URL);
    //          (without Uri.parse() validation in between)
    // CWE: CWE-923 | OWASP Mobile: M1 | MASVS: platform-2
    private void loadFromStringExtra() {
        WebView webView = new WebView(this);
        Intent intent = getIntent();

        // VULNERABILITY: URL taken directly from Intent extra without scheme/host check
        String url = intent.getStringExtra("load_url");

        if (url == null) {
            url = "https://example.com";
        }

        // VULNERABILITY: loadUrl called with unvalidated intent data — attacker can supply
        // file://, javascript:, or arbitrary host
        webView.loadUrl(url);
        tvResult.setText("Loaded URL from getStringExtra without validation: " + url);
    }

    // VULNERABILITY: WebView.loadUrl() with URL from intent.getData() — no validation
    // Semgrep Rule: webview_loadurl_unvalidated_intent_data_uri (MASH-ANDROID-0094)
    // Pattern: $URI = $INTENT.getData(); ... $WV.loadUrl($URI.toString());
    //          (without $URI.getScheme() check in between)
    // CWE: CWE-923 | OWASP Mobile: M1 | MASVS: platform-2
    private void loadFromDataUri() {
        WebView webView = new WebView(this);
        Intent intent = getIntent();

        // VULNERABILITY: URI taken directly from Intent data without scheme/host check
        Uri uri = intent.getData();

        if (uri == null) {
            uri = Uri.parse("https://example.com");
        }

        // VULNERABILITY: loadUrl called with unvalidated intent URI — no getScheme() check
        webView.loadUrl(uri.toString());
        tvResult.setText("Loaded URL from getData() without validation: " + uri.toString());
    }
}
