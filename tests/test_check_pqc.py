import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import check_pqc


def response(stderr, code=0):
    return subprocess.CompletedProcess([], code, stderr=stderr)


class CheckerTests(unittest.TestCase):
    def test_retry_uses_same_address_and_original_hostname(self):
        mixed = response("Connecting to 2001:db8::1\nPeer Temp Key: X25519, 253 bits\n")
        cases = [
            (response("Negotiated TLS1.3 group: SecP256r1MLKEM768\n"), "Hybrid supported on retry"),
            (response("alert handshake failure", 1), "Hybrid-only offer rejected"),
            (subprocess.TimeoutExpired([], 10), "Hybrid support inconclusive"),
        ]
        for retry, expected in cases:
            with self.subTest(expected), patch.object(subprocess, "run", side_effect=[mixed, retry]) as run:
                self.assertEqual(check_pqc.check("example.com")[0], expected)
                args = run.call_args.args[0]
                self.assertEqual(args[args.index("-connect") + 1], "[2001:db8::1]:443")
                self.assertEqual(args[args.index("-verify_hostname") + 1], "example.com")

    def test_job_output_matches_summary_and_preserves_previous_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            domains = Path(directory, "list with spaces.txt")
            domains.write_text("EXAMPLE.COM # production\n\nexample.com\n")
            output = Path(directory, "outputs")
            output.write_text("previous=value\n")
            groups = ":".join(check_pqc.HYBRIDS)
            hybrid = response("Negotiated TLS1.3 group: X25519MLKEM768\n")
            summary = io.StringIO()
            with patch.dict(os.environ, GITHUB_OUTPUT=str(output)), redirect_stdout(summary):
                with patch.object(subprocess, "check_output", return_value=groups):
                    with patch.object(subprocess, "run", return_value=hybrid) as run:
                        check_pqc.main(domains)
            run.assert_called_once()
            previous, results = output.read_text().splitlines()
            self.assertEqual(previous, "previous=value")
            key, payload = results.split("=", 1)
            self.assertEqual(key, "results")
            self.assertEqual(json.loads(payload), [{
                "domain": "example.com", "result": "Hybrid negotiated",
                "mixed_offer": "X25519MLKEM768", "hybrid_only_retry": None,
            }])
            self.assertIn("| example.com | Hybrid negotiated | X25519MLKEM768 | — |", summary.getvalue())
