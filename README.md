# Certificate Expiry Checker

A read-only, offline CLI reports whether local X.509 certificates are valid, approaching expiration, expired, or not yet valid. It prints their UTC validity dates and SHA-256 fingerprints; JSON output is available for other local tools.

Requires Python 3.10+; no Python dependencies or OpenSSL installation required to run. From this folder:

    python certcheck.py --inventory inventory.json --as-of 2027-06-01T00:00:00Z
    python certcheck.py --inventory inventory.json --warn-days 30 --json

A certificate-only PEM file or chain of PEM blocks, or a file containing one DER certificate, is supported. Add your own entries by copying the example inventory. Paths are relative to the inventory, and each input file is bounded to 2 MiB. A local self-signed example certificate is included without its key. Never commit a private key or supply a file that contains one.

Exit codes: **0** all valid, **1** at least one expiring/expired/not-yet-valid certificate, **2** inventory/read/parse error. A malformed file does not prevent reporting on other files.

The checker only reads date fields. It does not verify signatures, identity, chains, revocation, or the certificate actually served by a web service. Its narrowly scoped DER reader is not a general-purpose X.509 validator.

## Exercise

Use the fixed date above for a valid result. Change it to `2028-12-01T00:00:00Z` to see the warning and then `2029-01-01T00:00:00Z` to see expiration. Compare the dates with `openssl x509 -in demo-certificate.pem -noout -dates` if OpenSSL is available.

## Tests

    python -m unittest -v
