"""Central configuration for Cloud Guardian Lite.

Keep policy rules (allowed countries, allow-listed S3 buckets, and
simulated IP-to-country mappings) in one simple place so beginners can
read and adjust them without touching handler code.
"""

# Countries considered normal/expected for console logins.
ALLOWED_COUNTRIES = {"US", "CA", "GB"}

# S3 buckets that are intentionally public and should NOT be auto-fixed.
ALLOWLISTED_BUCKETS = {
    "public-assets-allowlisted",
    "company-static-website",
}

# Offline IP-to-country lookup table using RFC 5737 reserved documentation
# IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
# Any IP not found in this dictionary is treated as "UNKNOWN" (and flagged MEDIUM).
IP_COUNTRY_MAP = {
    "192.0.2.10": "US",
    "192.0.2.20": "GB",
    "198.51.100.25": "CA",
    "203.0.113.42": "JP",
}
