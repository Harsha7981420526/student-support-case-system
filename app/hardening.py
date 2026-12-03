"""HTTP security headers and safe error handling (SR14, SR15)."""
from flask import render_template
from flask_wtf.csrf import CSRFError

# Strict Content-Security-Policy: only resources from this site, no inline
# scripts or styles, no framing. This blunts XSS (T-I4) and clickjacking.
CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

ERROR_MESSAGES = {
    400: ("Bad request", "The request could not be processed. Please go back and try again."),
    403: ("Access denied", "You do not have permission to view this page."),
    404: ("Page not found", "The page you requested does not exist or you do not have access to it."),
    405: ("Not allowed", "That action is not allowed."),
    413: ("Too large", "The information you submitted is too large."),
    429: ("Too many requests", "You have made too many attempts. Please wait a minute and try again."),
    500: ("Something went wrong", "An unexpected error occurred. The problem has been logged."),
}


def init_hardening(app):
    @app.after_request
    def set_security_headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if app.config.get("SESSION_COOKIE_SECURE"):
            # Only meaningful over HTTPS (production)
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        # Pages contain personal data: never let shared caches or the
        # browser's back button keep copies after logout.
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store"
        response.headers.pop("Server", None)
        return response

    def render_error(code):
        title, message = ERROR_MESSAGES[code]
        return render_template("errors/error.html", code=code, title=title, message=message), code

    for code in ERROR_MESSAGES:
        app.register_error_handler(code, lambda e, code=code: render_error(code))

    @app.errorhandler(CSRFError)
    def csrf_error(e):
        title, _ = ERROR_MESSAGES[400]
        return render_template("errors/error.html", code=400, title=title,
                               message="Your form expired or was invalid. Please reload the page and try again."), 400
