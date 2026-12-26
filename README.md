# Certificate Roots

The root certificates needed to connect to HTTPS servers on the public web.

## Survey common root coverage

Run the survey from the repository root with Python 3.10+ and OpenSSL 3+.

```sh
python3 tools/evaluate_common_roots.py \
  --capture build/root-survey/live.json \
  --report build/root-survey/live.md \
  --results build/root-survey/live.csv
```

The default survey caches the top 1,000 domains from the pinned Tranco list
and probes the hosts in [the API list](tools/root-survey-apis.txt). Use
`--top` to change the sample size, `--tranco-id` to pin a different snapshot,
`--websites` to supply a local `rank,domain` CSV, or `--apis-only` for a
shorter run. To include account-specific hosts such as AWS IoT data endpoints,
copy the API list and pass it with `--apis`. [Pinned Tranco list](https://tranco-list.eu/list/ZZ79G)

The Markdown report gives current coverage, the status and verifying roots for
four additional public API endpoints (`api.stripe.com`, `api.met.no`,
`opendata.dwd.de`, and `api.energidataservice.dk`) with 25 and 30 KiB
comparison columns, and budget recommendations for 20, 25, 30, and 40 KiB
(with candidate root lists for 25 and 30 KiB). It includes a greedy
coverage-per-byte ranking and a Pareto curve over the selections evaluated.
The CSV gives all verifying roots and the result for each target.

Use the saved capture to rerun verification and reporting offline. After
refreshing `tools/certdata.new`, regenerate `src/certificate-roots.toit`
before analyzing a capture against the updated store.

```sh
python3 tools/evaluate_common_roots.py \
  --replay build/root-survey/live.json \
  --report build/root-survey/replay.md \
  --results build/root-survey/replay.csv
```

The survey opens direct TLS 1.2 or 1.3 connections with SNI. It checks each
candidate root independently against the chain the server sent, with no
intermediate downloads. Each probe stops at the TLS handshake. The report
separates DNS and connection failures from certificates that fail validation.
Servers can offer different chains across networks, TLS clients, and dates.
The flash estimate uses aligned DER sizes plus allowances for per-root and
shared installation overhead, calibrated using `toit tool snapshot-to-image -m32`.
The resulting image size depends on the application and SDK.
