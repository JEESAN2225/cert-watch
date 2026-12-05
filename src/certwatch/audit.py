"""cert-watch: read-only TLS certificate expiry and quality check.

Targets can be PEM files, directories of PEM files, or host[:port]. For a host it connects, reads the
certificate the server presents and also tests whether the system trust store accepts it.
"""
from __future__ import annotations

import argparse
import datetime
import os
import socket
import ssl
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .certinfo import WEAK_SIGNATURES, days_left, name_matches, parse_certificates, parse_der_certificate, utcnow
from .report import Audit, add_output_args, build_report, emit, split_list

PEM_SUFFIXES = (".pem", ".crt", ".cer", ".cert")


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("targets", nargs="+", metavar="TARGET",
                   help="a PEM file, a directory of PEM files, or host[:port] (default port 443)")
    p.add_argument("--warn-days", type=int, default=21, metavar="N", help="warn when a certificate expires within N days (default 21)")
    p.add_argument("--fail-days", type=int, default=7, metavar="N", help="fail when it expires within N days (default 7)")
    p.add_argument("--timeout", type=float, default=6.0, metavar="SEC", help="connect timeout for hosts (default 6)")
    p.add_argument("--sni", metavar="NAME", help="server name to send when the target is an IP address")
    add_output_args(p)


def parse_target(text: str) -> Tuple[str, str, int]:
    """('file'|'dir'|'host', name, port)"""
    if os.path.isdir(text):
        return "dir", text, 0
    if os.path.exists(text) or text.endswith(PEM_SUFFIXES) or "/" in text:
        return "file", text, 0
    host, port = text, 443
    if text.startswith("["):  # [::1]:443
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":"):
            port = int(rest[1:])
    elif text.count(":") == 1:
        host, _, p = text.partition(":")
        if not p.isdigit() or not 0 < int(p) < 65536:
            raise ValueError("bad port in " + text)
        port = int(p)
    if not host:
        raise ValueError("empty host in " + text)
    return "host", host, port


def collect_pem_files(path: str) -> List[str]:
    found = []
    for root, _dirs, files in os.walk(path):
        for f in sorted(files):
            if f.lower().endswith(PEM_SUFFIXES):
                found.append(os.path.join(root, f))
    # letsencrypt keeps fullchain.pem next to cert.pem and chain.pem: show each certificate once
    names = {os.path.basename(f) for f in found}
    if "fullchain.pem" in names:
        found = [f for f in found if os.path.basename(f) not in ("cert.pem", "chain.pem")]
    return sorted(found)


def fetch_live(host: str, port: int, timeout: float, sni: Optional[str]) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    """(certificate, trust_error, connect_error). trust_error is None when the system trust store accepts it."""
    server_name = sni or (None if _is_ip(host) else host)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        return None, None, str(getattr(e, "reason", None) or e)
    cert = parse_der_certificate(der) if der else None
    if cert is None:
        return None, None, "the server sent a certificate that could not be read"
    trust_error: Optional[str] = None
    strict = ssl.create_default_context()
    strict.check_hostname = False  # hostname is judged from the SAN list so the message can be specific
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with strict.wrap_socket(raw, server_hostname=server_name):
                pass
    except ssl.SSLCertVerificationError as e:
        trust_error = e.verify_message or str(e)
    except (OSError, ssl.SSLError) as e:
        trust_error = str(getattr(e, "reason", None) or e)
    return cert, trust_error, None


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


def judge(audit: Audit, area: str, label: str, cert: Dict[str, Any], args: argparse.Namespace,
          host: Optional[str] = None, trust_error: Optional[str] = None, now: Optional[datetime.datetime] = None) -> None:
    """Add the findings for one certificate. `label` goes into titles so several targets stay readable."""
    left = days_left(cert["not_after"], now)
    when = cert["not_after"].strftime("%Y-%m-%d")
    names = ", ".join(cert["san"][:4]) + (" ..." if len(cert["san"]) > 4 else "") if cert["san"] else cert["subject"]
    if left < 0:
        audit.fail(area, "CERT-001", "%s expired %d day(s) ago (%s)" % (label, -left, when),
                   "Browsers and clients refuse it. Names: " + names,
                   "Renew now. For Let's Encrypt: certbot renew --force-renewal, then reload the web server.")
    elif left <= args.fail_days:
        audit.fail(area, "CERT-001", "%s expires in %d day(s) (%s)" % (label, left, when),
                   "Names: " + names, "Renew now and check that automatic renewal really runs.")
    elif left <= args.warn_days:
        audit.warn(area, "CERT-001", "%s expires in %d days (%s)" % (label, left, when),
                   "Names: " + names, "Renew soon and check that automatic renewal works.")
    else:
        audit.ok(area, "CERT-001", "%s is valid for %d more days (until %s)" % (label, left, when), "Names: " + names)
    if cert["not_before"] > (now or utcnow()):
        audit.fail(area, "CERT-002", "%s is not valid yet (starts %s)" % (label, cert["not_before"].strftime("%Y-%m-%d")),
                   "Either the certificate is new or this machine's clock is wrong.", "Check the system time with timedatectl.")
    if host and not _is_ip_name(host):
        patterns = cert["san"] or [cert["subject"]]
        if not any(name_matches(p, host) for p in patterns):
            audit.fail(area, "CERT-003", "%s does not cover the name %s" % (label, host),
                       "It is issued for: " + ", ".join(patterns[:6]) + ". Visitors get a name-mismatch error.",
                       "Issue a certificate that includes %s." % host)
    if cert["self_signed"]:
        audit.warn(area, "CERT-004", "%s is self-signed" % label, "Clients will not trust it unless they are set up to.",
                   "Use a certificate from a public CA (Let's Encrypt is free) for anything public.")
    if trust_error:
        audit.fail(area, "CERT-005", "%s is not trusted: %s" % (label, trust_error),
                   "A normal client would show a security error.",
                   "Serve the full chain (intermediate certificates included) from a public CA.")
    if cert["key_type"] == "RSA" and 0 < cert["key_bits"] < 2048:
        audit.fail(area, "CERT-006", "%s uses a %d-bit RSA key" % (label, cert["key_bits"]),
                   "Under 2048 bits is considered breakable.", "Re-issue with a 2048-bit or larger RSA key, or an ECDSA P-256 key.")
    if cert["signature"] in WEAK_SIGNATURES:
        audit.fail(area, "CERT-007", "%s is signed with %s" % (label, cert["signature"]),
                   "MD5 and SHA-1 signatures can be forged.", "Re-issue the certificate with a SHA-256 signature.")
    lifetime = (cert["not_after"] - cert["not_before"]).days
    if lifetime > 398 and not cert["self_signed"]:
        audit.info(area, "CERT-008", "%s was issued for %d days" % (label, lifetime),
                   "Public browsers reject certificates valid for more than 398 days (since 2020).",
                   "Use a CA that issues short-lived certificates.")


def _is_ip_name(host: str) -> bool:
    return _is_ip(host)


def run(args: argparse.Namespace) -> int:
    started = time.time()
    audit = Audit(split_list(args.ignore))
    if args.warn_days < args.fail_days or args.fail_days < 0 or args.timeout <= 0:
        sys.stderr.write("cert-watch: need 0 <= --fail-days <= --warn-days and a positive --timeout\n")
        return 64
    jobs: List[Tuple[str, str, int]] = []
    for t in args.targets:
        try:
            jobs.append(parse_target(t))
        except ValueError as e:
            sys.stderr.write("cert-watch: %s\n" % e)
            return 64
    checked = 0
    for kind, name, port in jobs:
        if kind == "host":
            area = "%s:%d" % (name, port)
            cert, trust, error = fetch_live(name, port, args.timeout, args.sni)
            if cert is None:
                audit.fail(area, "CERT-009", "Cannot read a certificate from %s" % area, error or "unknown error",
                           "Check that the service runs, the port is open and it speaks TLS.")
                continue
            checked += 1
            judge(audit, area, area, cert, args, host=args.sni or name, trust_error=trust)
            continue
        files = collect_pem_files(name) if kind == "dir" else [name]
        if kind == "dir" and not files:
            audit.warn(name, "CERT-010", "No certificate files found in " + name,
                       "Looked for %s files." % "/".join(PEM_SUFFIXES), "Check the path.")
        for path in files:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read(2000000)
            except OSError as e:
                audit.fail(path, "CERT-010", "Cannot read " + path, str(e.strerror or e), "Check the path and permissions.")
                continue
            certs = parse_certificates(text)
            if not certs:
                if kind == "file":
                    audit.fail(path, "CERT-010", "No certificate in " + path, "The file has no readable BEGIN CERTIFICATE block.",
                               "Pass the certificate, not the private key.")
                continue
            checked += 1
            leaf = certs[0]
            judge(audit, path, os.path.basename(os.path.dirname(path)) + "/" + os.path.basename(path)
                  if kind == "dir" else os.path.basename(path), leaf, args)
            for i, extra in enumerate(certs[1:], 2):  # intermediates in a chain file: only expiry matters
                if days_left(extra["not_after"]) < 0:
                    audit.fail(path, "CERT-011", "Certificate #%d in the chain (%s) has expired" % (i, extra["subject"] or extra["issuer"]),
                               fix="Replace the chain file with the CA's current intermediate.")
    if checked == 0 and not audit.findings:
        audit.warn("cert-watch", "CERT-010", "Nothing was checked", fix="Pass at least one certificate file or host.")
    report = build_report("cert-watch", __version__, audit, ", ".join(args.targets), started)
    return emit(report, args)
