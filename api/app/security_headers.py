"""Response headers for a JSON API that returns sensitive data."""

SECURITY_HEADERS = {
    "Cache-Control": "no-store",                      # claims must not be cached by browsers or proxies
    "X-Content-Type-Options": "nosniff",              # browsers must not guess content types
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
