package com.test.reachability;

import android.net.http.SslError;
import android.os.Bundle;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

/**
 * MASH-ANDROID-0088 — CWE-295: WebView SSL Error Handler Proceed
 *
 * Demonstrates a WebViewClient that overrides onReceivedSslError() and calls
 * handler.proceed(), silently accepting any invalid TLS certificate presented
 * to the WebView (expired, self-signed, or attacker-controlled).
 */
public class MashAndroid0088Activity extends AppCompatActivity {

    private TextView tvResult;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 32, 32, 32);

        tvResult = new TextView(this);
        tvResult.setText("WebView SSL error handler demo results will appear here");

        Button btnProceedAnonymous = new Button(this);
        btnProceedAnonymous.setText("WebView SSL proceed() — anonymous class");
        btnProceedAnonymous.setOnClickListener(v -> loadWithAnonymousClient());

        Button btnProceedOverride = new Button(this);
        btnProceedOverride.setText("WebView SSL proceed() — @Override");
        btnProceedOverride.setOnClickListener(v -> loadWithOverrideClient());

        layout.addView(btnProceedAnonymous);
        layout.addView(btnProceedOverride);
        layout.addView(tvResult);

        setContentView(layout);
    }

    // VULNERABILITY: Anonymous WebViewClient overriding onReceivedSslError and calling handler.proceed()
    // Semgrep Rule: webview_ssl_error_handler_proceed (MASH-ANDROID-0088)
    // Pattern: public void onReceivedSslError(WebView $V, SslErrorHandler $H, SslError $E) { ... $H.proceed(); ... }
    // CWE: CWE-295 | OWASP Mobile: M5 | MASVS: network-1
    private void loadWithAnonymousClient() {
        WebView webView = new WebView(this);

        webView.setWebViewClient(new WebViewClient() {
            // VULNERABILITY: Calls handler.proceed() on SSL error — accepts any invalid certificate
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.proceed();
            }
        });

        webView.loadUrl("https://self-signed.badssl.com/");
        tvResult.setText("WebView loaded with anonymous client — handler.proceed() called on SSL errors");
    }

    // VULNERABILITY: WebViewClient with @Override annotation calling handler.proceed()
    // Semgrep Rule: webview_ssl_error_handler_proceed (MASH-ANDROID-0088)
    // Pattern: @Override public void onReceivedSslError(WebView $V, SslErrorHandler $H, SslError $E) { ... $H.proceed(); ... }
    // CWE: CWE-295 | OWASP Mobile: M5 | MASVS: network-1
    private void loadWithOverrideClient() {
        WebView webView = new WebView(this);

        webView.setWebViewClient(new WebViewClient() {
            // VULNERABILITY: @Override variant — same proceed() bypass with annotation present
            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.proceed();
            }
        });

        webView.loadUrl("https://expired.badssl.com/");
        tvResult.setText("WebView loaded with @Override client — handler.proceed() called on SSL errors");
    }
}
