import argparse
import datetime
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stdout

from certwatch import audit
from certwatch.certinfo import name_matches, parse_certificate, parse_certificates

HAVE_OPENSSL = shutil.which("openssl") is not None


def make_cert(directory, name="a", cn="host.test", san="DNS:host.test", days=60, bits=2048, extra=()):
    """A real self-signed certificate made by openssl. Skips the test when openssl cannot do it."""
    key, crt = os.path.join(directory, name + ".key"), os.path.join(directory, name + ".pem")
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:%d" % bits, "-nodes", "-keyout", key, "-out", crt,
           "-days", str(days), "-subj", "/CN=" + cn]
    if san:
        cmd += ["-addext", "subjectAltName=" + san]
    r = subprocess.run(cmd + list(extra), capture_output=True)
    if r.returncode != 0:
        raise unittest.SkipTest("this openssl cannot make that certificate")
    return crt, key


def slurp(path):
    with open(path) as fh:
        return fh.read()


def spit(path, text):
    with open(path, "w") as fh:
        fh.write(text)


def run(*argv):
    p = argparse.ArgumentParser()
    audit.add_arguments(p)
    args = p.parse_args(list(argv) + ["--json"])
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = audit.run(args)
    text = buf.getvalue()
    return code, (json.loads(text)["findings"] if text.startswith("{") else [])


def ids(findings):
    out = {}
    for f in findings:
        out.setdefault(f["id"], f)
    return out


class TlsServer:
    """Serves one certificate on 127.0.0.1 until closed."""

    def __init__(self, crt, key):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(crt, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self.loop, daemon=True)

    def loop(self):
        self.sock.settimeout(0.1)
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                with self.ctx.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                conn.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop = True
        self.thread.join()
        self.sock.close()


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class CertificateReader(unittest.TestCase):
    def test_fields_match_what_openssl_wrote(self):
        with tempfile.TemporaryDirectory() as d:
            crt, _ = make_cert(d, cn="a.example", san="DNS:a.example,DNS:*.b.example,IP:10.1.2.3", days=20, bits=3072)
            c = parse_certificate(slurp(crt))
        self.assertEqual(c["subject"], "a.example")
        self.assertEqual(c["san"], ["a.example", "*.b.example", "10.1.2.3"])
        self.assertEqual((c["key_type"], c["key_bits"]), ("RSA", 3072))
        self.assertTrue(c["self_signed"])
        self.assertEqual((c["not_after"] - c["not_before"]).days, 20)
        self.assertEqual(c["signature"], "sha256WithRSAEncryption")

    def test_ec_key(self):
        with tempfile.TemporaryDirectory() as d:
            key, crt = d + "/k", d + "/c.pem"
            r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                                "-nodes", "-keyout", key, "-out", crt, "-days", "5", "-subj", "/CN=e.test"], capture_output=True)
            self.assertEqual(r.returncode, 0)
            c = parse_certificate(slurp(crt))
        self.assertEqual((c["key_type"], c["key_bits"]), ("EC", 256))
        self.assertEqual(c["signature"], "ecdsa-with-SHA256")

    def test_chain_file_gives_every_certificate(self):
        with tempfile.TemporaryDirectory() as d:
            a, _ = make_cert(d, "a", cn="one.test", san="DNS:one.test")
            b, _ = make_cert(d, "b", cn="two.test", san="DNS:two.test")
            certs = parse_certificates(slurp(a) + slurp(b))
        self.assertEqual([c["subject"] for c in certs], ["one.test", "two.test"])

    def test_garbage_is_skipped_not_fatal(self):
        self.assertEqual(parse_certificates("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"), [])
        self.assertEqual(parse_certificates(""), [])
        self.assertIsNone(parse_certificate("hello"))


class NameMatching(unittest.TestCase):
    def test_wildcard_covers_exactly_one_label(self):
        self.assertTrue(name_matches("*.b.example", "x.b.example"))
        self.assertFalse(name_matches("*.b.example", "y.x.b.example"))
        self.assertFalse(name_matches("*.b.example", "b.example"))
        self.assertTrue(name_matches("A.Example.", "a.example"))


class Targets(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(audit.parse_target("example.com"), ("host", "example.com", 443))
        self.assertEqual(audit.parse_target("example.com:8443"), ("host", "example.com", 8443))
        self.assertEqual(audit.parse_target("[::1]:993"), ("host", "::1", 993))
        self.assertEqual(audit.parse_target("::1"), ("host", "::1", 443))
        self.assertEqual(audit.parse_target("/etc/ssl/x.pem")[0], "file")
        self.assertEqual(audit.parse_target("cert.crt")[0], "file")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(audit.parse_target(d)[0], "dir")
        for bad in ("host:99999", "host:abc", ":443"):
            with self.assertRaises(ValueError):
                audit.parse_target(bad)

    def test_letsencrypt_live_dir_lists_fullchain_only(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + "/live/a.test")
            for n in ("cert.pem", "chain.pem", "fullchain.pem", "privkey.pem", "README"):
                spit(d + "/live/a.test/" + n, "")
            found = [os.path.basename(f) for f in audit.collect_pem_files(d)]
        self.assertEqual(found, ["fullchain.pem", "privkey.pem"])


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class Files(unittest.TestCase):
    def test_expiry_thresholds(self):
        with tempfile.TemporaryDirectory() as d:
            crt, _ = make_cert(d, days=30)
            self.assertEqual(ids(run(crt)[1])["CERT-001"]["status"], "OK")
            self.assertEqual(ids(run(crt, "--warn-days", "60")[1])["CERT-001"]["status"], "WARN")
            code, f = run(crt, "--warn-days", "60", "--fail-days", "40")
            self.assertEqual(ids(f)["CERT-001"]["status"], "FAIL")
            self.assertEqual(code, 2)

    def test_self_signed_flagged_and_clean_otherwise(self):
        with tempfile.TemporaryDirectory() as d:
            crt, _ = make_cert(d)
            f = ids(run(crt)[1])
        self.assertEqual(f["CERT-004"]["status"], "WARN")
        self.assertNotIn("CERT-005", f)

    def test_weak_rsa_key(self):
        with tempfile.TemporaryDirectory() as d:
            crt, _ = make_cert(d, bits=1024)
            self.assertEqual(ids(run(crt)[1])["CERT-006"]["status"], "FAIL")

    def test_sha1_signature(self):
        with tempfile.TemporaryDirectory() as d:
            crt, _ = make_cert(d, extra=["-sha1"])
            if parse_certificate(slurp(crt))["signature"] != "sha1WithRSAEncryption":
                self.skipTest("this openssl will not sign with SHA-1")
            self.assertEqual(ids(run(crt)[1])["CERT-007"]["status"], "FAIL")

    def test_judge_with_a_moved_clock(self):
        class Args:
            warn_days, fail_days = 21, 7
        with tempfile.TemporaryDirectory() as d:
            crt, _ = make_cert(d, days=30)
            cert = parse_certificate(slurp(crt))
        start = cert["not_before"]
        day = datetime.timedelta(days=1)
        hour = datetime.timedelta(hours=1)
        # (clock, expected status, expected text in the CERT-001 title)
        cases = (
            (start + hour, "OK", "valid for 29 more days"),
            (start + 20 * day + hour, "WARN", "expires in 9 days"),
            (start + 25 * day + hour, "FAIL", "expires in 4 day"),
            (start + 32 * day, "FAIL", "expired 2 day"),
        )
        for now, status, text in cases:
            a = audit.Audit()
            audit.judge(a, "x", "x.pem", cert, Args, now=now)
            got = [f for f in a.findings if f["id"] == "CERT-001"][0]
            self.assertEqual(got["status"], status, got)
            self.assertIn(text, got["title"])
        a = audit.Audit()
        audit.judge(a, "x", "x.pem", cert, Args, now=start - 2 * day)
        self.assertEqual({f["id"]: f["status"] for f in a.findings}["CERT-002"], "FAIL")

    def test_not_a_certificate_and_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            junk = d + "/junk.pem"
            spit(junk, "hello")
            code, f = run(junk)
            self.assertEqual(ids(f)["CERT-010"]["status"], "FAIL")
            self.assertEqual(code, 2)
            self.assertEqual(ids(run(d + "/missing.pem")[1])["CERT-010"]["status"], "FAIL")
            self.assertEqual(ids(run(d)[1])["CERT-010"]["status"], "WARN")  # empty directory

    def test_directory_scan_checks_every_file(self):
        with tempfile.TemporaryDirectory() as d:
            make_cert(d, "one", cn="one.test", san="DNS:one.test", days=60)
            make_cert(d, "two", cn="two.test", san="DNS:two.test", days=3)
            code, f = run(d, "--warn-days", "21")
        titles = [x["title"] for x in f if x["id"] == "CERT-001"]
        self.assertEqual(len(titles), 2)
        self.assertEqual(code, 2)

    def test_ignore_flag(self):
        with tempfile.TemporaryDirectory() as d:
            crt, _ = make_cert(d)
            self.assertNotIn("CERT-004", ids(run(crt, "--ignore", "CERT-004")[1]))

    def test_bad_arguments_exit_64(self):
        p = argparse.ArgumentParser()
        audit.add_arguments(p)
        for argv in (["x", "--warn-days", "3", "--fail-days", "5"], ["host:99999"], ["x", "--timeout", "0"]):
            self.assertEqual(audit.run(p.parse_args(argv)), 64, argv)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class LiveHosts(unittest.TestCase):
    def test_untrusted_certificate_on_a_live_port(self):
        with tempfile.TemporaryDirectory() as d:
            crt, key = make_cert(d, cn="localhost", san="DNS:localhost,IP:127.0.0.1")
            with TlsServer(crt, key) as srv:
                code, f = run("localhost:%d" % srv.port)
        d = ids(f)
        self.assertEqual(d["CERT-001"]["status"], "OK")
        self.assertEqual(d["CERT-004"]["status"], "WARN")
        self.assertEqual(d["CERT-005"]["status"], "FAIL")
        self.assertIn("self", d["CERT-005"]["title"].lower())
        self.assertNotIn("CERT-003", d)
        self.assertEqual(code, 2)

    def test_name_mismatch_via_sni(self):
        with tempfile.TemporaryDirectory() as d:
            crt, key = make_cert(d, cn="localhost", san="DNS:localhost")
            with TlsServer(crt, key) as srv:
                f = ids(run("127.0.0.1:%d" % srv.port, "--sni", "other.test")[1])
        self.assertEqual(f["CERT-003"]["status"], "FAIL")
        self.assertIn("other.test", f["CERT-003"]["title"])

    def test_ip_target_does_not_demand_a_name_match(self):
        with tempfile.TemporaryDirectory() as d:
            crt, key = make_cert(d, cn="localhost", san="DNS:localhost")
            with TlsServer(crt, key) as srv:
                f = ids(run("127.0.0.1:%d" % srv.port)[1])
        self.assertNotIn("CERT-003", f)

    def test_closed_port_and_non_tls_port(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        code, f = run("127.0.0.1:%d" % port, "--timeout", "1")
        self.assertEqual(ids(f)["CERT-009"]["status"], "FAIL")
        self.assertEqual(code, 2)
        plain = socket.socket()
        plain.bind(("127.0.0.1", 0))
        plain.listen(1)
        t = threading.Thread(target=lambda: (plain.accept()[0].close()), daemon=True)
        t.start()
        try:
            f = ids(run("127.0.0.1:%d" % plain.getsockname()[1], "--timeout", "1")[1])
        finally:
            plain.close()
            t.join(2)
        self.assertEqual(f["CERT-009"]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
