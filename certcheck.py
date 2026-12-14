"""Inspect validity dates of local X.509 certificates without network requests."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

MAX_CERT_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_BYTES = 64 * 1024
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")


class CertError(ValueError):
    """Input is not a supported X.509 encoding."""


def read_bound(path, limit):
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file too large")
    return data


def value_at(buf, offset, expected):
    """Read one bounded DER value and return its view and next offset."""
    if offset + 2 > len(buf) or buf[offset] not in expected:
        raise CertError("unexpected DER type or truncated value")
    tag = buf[offset]
    lead = buf[offset + 1]
    offset += 2
    if lead < 128:
        size = lead
    else:
        width = lead & 127
        if not 1 <= width <= 4 or offset + width > len(buf) or buf[offset] == 0:
            raise CertError("invalid DER length")
        size = int.from_bytes(buf[offset:offset + width], "big")
        if size < 128:
            raise CertError("nonminimal DER length")
        offset += width
    end = offset + size
    if end > len(buf):
        raise CertError("truncated DER value")
    return tag, buf[offset:end], end


def asn_time(tag, buf):
    raw = bytes(buf)
    if tag == 0x17 and re.fullmatch(rb"\d{12}Z", raw):
        year = int(raw[:2])
        full = str(1900 + year if year >= 50 else 2000 + year) + raw[2:].decode("ascii")
    elif tag == 0x18 and re.fullmatch(rb"\d{14}Z", raw):
        full = raw.decode("ascii")
    else:
        raise CertError("expected UTC certificate validity time")
    try:
        return datetime.strptime(full, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise CertError("invalid certificate validity time") from None


def validity(der):
    _, cert, end = value_at(memoryview(der), 0, (0x30,))
    if end != len(der):
        raise CertError("unexpected bytes after certificate")
    _, tbs, end = value_at(cert, 0, (0x30,))
    _, _, end = value_at(cert, end, (0x30,))
    _, _, end = value_at(cert, end, (0x03,))
    if end != len(cert):
        raise CertError("unexpected fields after certificate signature")
    i = 0
    if len(tbs) and tbs[0] == 0xA0:
        _, _, i = value_at(tbs, i, (0xA0,))
    for kind in (0x02, 0x30, 0x30):  # serial, signature algorithm, issuer
        _, _, i = value_at(tbs, i, (kind,))
    _, dates, i = value_at(tbs, i, (0x30,))
    value_at(tbs, i, (0x30,))  # subject follows validity
    kind, first, j = value_at(dates, 0, (0x17, 0x18))
    start = asn_time(kind, first)
    kind, last, j = value_at(dates, j, (0x17, 0x18))
    finish = asn_time(kind, last)
    if j != len(dates) or start > finish:
        raise CertError("invalid validity interval")
    return start, finish


def certificates(data):
    if not data.lstrip().startswith(b"-----"):
        return [data]
    certs, end = [], 0
    for match in PEM.finditer(data):
        if data[end:match.start()].strip() or len(certs) >= 50:
            raise CertError("expected up to 50 certificate-only PEM blocks")
        try:
            der = base64.b64decode(b"".join(match.group(1).split()), validate=True)
        except ValueError:
            raise CertError("invalid PEM base64") from None
        certs.append(der)
        end = match.end()
    if not certs or data[end:].strip():
        raise CertError("expected certificate-only PEM blocks without private keys")
    return certs


def zoned_utc(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("as-of must include a timezone, such as Z")
    return stamp.astimezone(timezone.utc)


def read_inventory(path):
    data = json.loads(read_bound(path, MAX_INVENTORY_BYTES).decode("utf-8"))
    rows = data.get("certificates") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not 1 <= len(rows) <= 50:
        raise ValueError("inventory must contain 1–50 certificate entries")
    names, pairs = set(), []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("certificate entry must be an object")
        name, target = row.get("name"), row.get("path")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,63}", name):
            raise ValueError("invalid certificate name")
        if name in names:
            raise ValueError(f"duplicate certificate name: {name}")
        if not isinstance(target, str) or not target or any(ord(c) < 32 for c in target):
            raise ValueError(f"invalid path for {name}")
        names.add(name)
        pairs.append((name, path.absolute().parent / target))
    return pairs


def inspect(item, as_of, warning):
    name, path = item
    try:
        entries = []
        for index, der in enumerate(certificates(read_bound(path, MAX_CERT_BYTES)), start=1):
            start, end = validity(der)
            delta = end - as_of
            state = ("not_yet_valid" if as_of < start else "expired" if as_of > end else
                     "expiring" if delta <= warning else "valid")
            entries.append({"name": name, "certificate": index, "state": state,
                            "not_before": start.isoformat(), "not_after": end.isoformat(),
                            "remaining_days": round(delta.total_seconds() / 86400, 3),
                            "sha256": sha256(der).hexdigest()})
        return entries
    except OSError:
        return [{"name": name, "state": "error", "error": "cannot_read_file"}]
    except ValueError:
        return [{"name": name, "state": "error", "error": "not_supported_certificate"}]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inventory", required=True, type=Path)
    p.add_argument("--warn-days", type=int, default=30)
    p.add_argument("--as-of", help="ISO timestamp with timezone; defaults to current UTC")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    try:
        if not 0 <= a.warn_days <= 3650:
            raise ValueError("warn-days must be 0–3650")
        as_of = zoned_utc(a.as_of) if a.as_of else datetime.now(timezone.utc)
        items = read_inventory(a.inventory)
        records = [rec for item in items for rec in inspect(item, as_of, timedelta(days=a.warn_days))]
    except (ValueError, OSError, OverflowError, RecursionError) as exc:
        print(f"Cannot read inventory: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps({"as_of": as_of.isoformat(), "certificates": records}, indent=2))
    else:
        for rec in records:
            summary = rec.get("error") if rec["state"] == "error" else (
                f"#{rec['certificate']} ends {rec['not_after']} ({rec['remaining_days']:.3f} days)"
            )
            print(f"{rec['name']}: {rec['state']}, {summary}")
    return 2 if any(r["state"] == "error" for r in records) else int(any(r["state"] != "valid" for r in records))


if __name__ == "__main__":
    raise SystemExit(main())
