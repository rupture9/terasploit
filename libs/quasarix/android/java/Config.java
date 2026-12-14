package com.systemsync.service;

/**
 * Build-time configuration.
 *
 * ENDPOINT is a single string literal "host:port". The generator can either
 * rewrite this file (full rebuild) or overwrite the literal in a prebuilt
 * classes.dex (template patch, same-width replacement only). Keep it ASCII.
 */
public final class Config {

    private static final String ENDPOINT = "10.10.14.5:4444";

    private Config() { }

    static String host() {
        int split = ENDPOINT.indexOf(':');
        return (split < 0 ? ENDPOINT : ENDPOINT.substring(0, split)).trim();
    }

    static int port() {
        int split = ENDPOINT.indexOf(':');
        String raw = (split < 0 ? "4444" : ENDPOINT.substring(split + 1)).trim();
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            return 4444;
        }
    }
}
