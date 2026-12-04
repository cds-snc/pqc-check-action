"""Report observed TLS 1.3 key exchange using OpenSSL 3.5 or newer."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path


HYBRIDS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
# Send key shares for both the common hybrid group and its classical alternative.
MIXED_OFFER = ":".join(("*" + HYBRIDS[0], "*X25519", "P-256", "P-384", *HYBRIDS[1:]))
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"


def probe(domain, groups, endpoint):
    command = [
        "openssl", "s_client", "-connect", endpoint, "-servername", domain,
        "-verify_hostname", domain, "-verify_return_error", "-tls1_3",
        "-groups", groups, "-brief", "-no_ign_eof",
    ]
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, text=True, errors="replace", timeout=10,
        )
    except subprocess.TimeoutExpired:
        return None, "Timed out", endpoint

    output = result.stderr
    if result.returncode:
        if "certificate verify failed" in output:
            return None, "Certificate verification failed", endpoint
        if "alert handshake failure" in output:
            return None, "Server rejected handshake", endpoint
        if "alert protocol version" in output:
            return None, "Server rejected TLS 1.3", endpoint
        return None, "Connection or handshake failed", endpoint

    # OpenSSL reports classical ephemeral keys and hybrid groups on different lines.
    match = re.search(r"^(?:Negotiated TLS1\.3 group|Peer Temp Key): (.+)$", output, re.M)
    if not match:
        return None, "Group unavailable", endpoint
    peer = re.search(r"^Connecting to (\S+)$", output, re.M)
    if peer:
        address = peer[1].strip("[]")
        endpoint = f"[{address}]:443" if ":" in address else f"{address}:443"
    return match[1], None, endpoint


def check(domain):
    group, error, endpoint = probe(domain, MIXED_OFFER, f"{domain}:443")
    if error:
        return "Inconclusive", error, "—"
    if group in HYBRIDS:
        return "Hybrid negotiated", group, "—"
    hybrid, error, _ = probe(domain, ":".join(HYBRIDS), endpoint)
    if hybrid:
        return "Hybrid supported on retry", group, hybrid
    if error == "Server rejected handshake":
        return "Hybrid-only offer rejected", group, error
    return "Hybrid support inconclusive", group, error


def main(path):
    domains = [line.partition("#")[0].strip() for line in path.read_text().splitlines()]
    domains = list(dict.fromkeys(domain.lower() for domain in domains if domain))
    if not domains:
        sys.exit(f"No domains in {path}")
    # Fail once on an incompatible runner, before reporting endpoint results.
    available = subprocess.check_output(["openssl", "list", "-tls1_3", "-tls-groups"], text=True)
    if not set(HYBRIDS).issubset(available.strip().split(":")):
        sys.exit("OpenSSL must support all configured hybrid groups")

    print("| Domain | Result | Mixed offer | Hybrid-only retry |")
    print("| --- | --- | --- | --- |")
    results = []
    for domain in domains:
        if len(domain) > 253 or not re.fullmatch(rf"{LABEL}(?:\.{LABEL})*", domain):
            print(f"Invalid hostname in {path}: {domain!r}", file=sys.stderr)
            verdict, mixed, retry = "Invalid hostname", "—", "—"
            display_domain = "See log"
        else:
            verdict, mixed, retry = check(domain)
            display_domain = domain
        print(f"| {display_domain} | {verdict} | {mixed} | {retry} |", flush=True)
        results.append({
            "domain": domain, "result": verdict,
            "mixed_offer": None if mixed == "—" else mixed,
            "hybrid_only_retry": None if retry == "—" else retry,
        })

    if "GITHUB_OUTPUT" in os.environ:
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            print("results=" + json.dumps(results, separators=(",", ":")), file=output)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
