# PQC Check Action

Check which TLS 1.3 key-exchange group each HTTPS endpoint negotiates from a GitHub Actions runner. The action writes a table to the job summary and exposes the same observations as JSON for later steps.

## Use in a workflow

Add a domain list to the repository that will run the check. Use one hostname per line. Blank lines and comments beginning with `#` are ignored. The action connects on port 443, verifies the certificate for the requested hostname, and checks each distinct hostname once.

```text
# domains.txt
example.com
www.example.com
```

```yaml
name: Check domain PQC
on: workflow_dispatch

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: cds-snc/pqc-check-action@v1
        id: pqc
        with:
          domains-file: domains.txt
```

`domains-file` defaults to `domains.txt` in the caller's repository root. The composite action uses Bash, Python 3, and OpenSSL 3.5 or newer with the three hybrid groups below. The Ubuntu 26.04 GitHub-hosted runner includes these tools.

## Results

The first handshake offers classical and hybrid groups together. If the endpoint chooses a classical group, the action retries with only `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. Each handshake has a ten-second timeout. Results describe the endpoint reached by the runner at the time of the check.

| Result | Meaning |
| --- | --- |
| Hybrid negotiated | The endpoint selected a hybrid group on the first handshake. |
| Hybrid supported on retry | It selected a classical group first and accepted a hybrid group on retry. |
| Hybrid-only offer rejected | It completed the first handshake and explicitly rejected the retry. |
| Inconclusive | The first probe could not establish a verified TLS 1.3 connection or identify its group. |
| Hybrid support inconclusive | The first handshake selected a classical group. The retry could not confirm hybrid support. |
| Invalid hostname | The entry could not be used as a hostname. |

Individual domain results are informational. A missing or empty domain list, or an incompatible OpenSSL installation, fails the step.

Use `steps.pqc.outputs.results` in a subsequent step. For example, this prints the domains that negotiated a hybrid group on the first handshake:

```yaml
      - name: List domains that negotiated hybrid key exchange
        env:
          RESULTS: ${{ steps.pqc.outputs.results }}
        run: jq -r '.[] | select(.result == "Hybrid negotiated") | .domain' <<< "$RESULTS"
        shell: bash
```

Each entry contains `domain`, `result`, `mixed_offer`, and `hybrid_only_retry`. The two probe fields contain the observed group or a diagnostic message. A skipped probe has the value `null`.

## Example result
| Domain | Result | Mixed offer | Hybrid-only retry |
| --- | --- | --- | --- |
| digital.canada.ca | Hybrid negotiated | X25519MLKEM768 | — |

## Run from this repository

The included **Check domain PQC** workflow uses the local action and the sample `domains.txt`. You can also run the checker and its tests locally:

```sh
python3 check_pqc.py domains.txt
python3 -m unittest discover -s tests
```
