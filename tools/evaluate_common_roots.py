#!/usr/bin/env python3
# Copyright (C) 2026 Toit contributors.
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

"""Survey the TLS coverage and flash cost of the Toit root store."""

import argparse
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from hashlib import sha256
import io
from itertools import islice
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
from urllib.request import urlopen


TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent
TRANCO_ID = "ZZ79G"
CACHE = REPO / "build" / "root-survey"
COMMON = "COMMON-TRUSTED-ROOTS"
GENERATOR_COMMON = "COMMON-ROOTS"
Q12 = ("api.stripe.com", "api.met.no", "opendata.dwd.de", "api.energidataservice.dk")
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+(.*?)\s+-----END CERTIFICATE-----", re.S)
BYTE_LITERAL = re.compile(r"\s*('[ -~]'|0x[0-9a-fA-F]+|[0-9]+)\s*,")
TLS_VERSION = re.compile(rb"^New, (TLSv1\.[23]), Cipher is (?!\(NONE\))", re.M)
DATASETS = ("Websites", "APIs")
KIB = 1024
BUDGETS = (20, 25, 30, 40)
INSTALL_OVERHEAD = 3968
ROOT_OVERHEAD = 128
MAX_PATHS = 128


@dataclass(frozen=True)
class Root:
    name: str
    pem: Path
    subject_hash: str
    expiry: datetime
    der_size: int
    fingerprint: str

    @property
    def flash(self):
        return (self.der_size + 3) // 4 * 4 + ROOT_OVERHEAD


def openssl(*args, data=b"", timeout=10):
    return subprocess.run(
        ["openssl", *args], input=data, capture_output=True, timeout=timeout,
    )


def certificate_metadata(pem):
    result = openssl("x509", "-noout", "-subject_hash", "-issuer_hash", "-enddate", data=pem)
    result.check_returncode()
    subject, issuer, expiry = result.stdout.decode("ascii").splitlines()
    seconds = ssl.cert_time_to_seconds(expiry.removeprefix("notAfter="))
    expiry = datetime.fromtimestamp(seconds, timezone.utc)
    return subject, issuer, expiry


def root_list(source, name, *, quoted=False):
    match = re.search(rf"^ *{name} ::= \[\n(.*?)^ *\]", source, re.M | re.S)
    if not match:
        raise ValueError(f"Missing {name} list")
    entries = []
    for line in match[1].splitlines():
        entry = line.strip().rstrip(",")
        if quoted:
            if not (entry.startswith('"') and entry.endswith('"') and len(entry) >= 2):
                raise ValueError(f"Expected quoted root name in {name}: {entry!r}")
            entry = entry[1:-1]
        entries.append(entry)
    names = tuple(entries)
    if not names or len(set(names)) != len(names):
        raise ValueError(f"Empty or duplicate entries in {name}")
    return names


def decode_toit_bytes(body):
    literals = []
    end = 0
    for match in BYTE_LITERAL.finditer(body):
        if match.start() != end:
            raise ValueError("Malformed Toit root byte array")
        literal = match[1]
        literals.append(ord(literal[1]) if literal.startswith("'") else int(literal, 0))
        end = match.end()
    if body[end:].strip() or not literals:
        raise ValueError("Malformed Toit root byte array")
    return bytes(literals)


def load_roots(directory):
    source = (REPO / "src" / "certificate-roots.toit").read_text(encoding="utf-8")
    generator = (TOOLS / "to_toit_source.toit").read_text(encoding="utf-8")
    common = root_list(generator, GENERATOR_COMMON, quoted=True)
    if common != root_list(source, COMMON):
        raise ValueError(
            f"{GENERATOR_COMMON} in the generator differs from {COMMON} in the generated source"
        )
    all_names = root_list(source, "ALL")
    if set(common) - set(all_names):
        raise ValueError(f"{COMMON} contains roots outside ALL")
    arrays = re.findall(r"^([A-Z0-9_-]+)-BYTES_ ::= #\[\n(.*?)^\]", source, re.M | re.S)
    der = {name: decode_toit_bytes(body) for name, body in arrays}
    certdata = {
        base64.b64decode(match[1]) for match in PEM.finditer((TOOLS / "certdata.new").read_bytes())
    }
    if set(der.values()) != certdata:
        raise ValueError("certdata.new differs from the generated source. Regenerate the Toit source first.")
    roots = {}
    for name in all_names:
        cert = der[name]
        pem = ssl.DER_cert_to_PEM_cert(cert).encode("ascii")
        subject, _, expiry = certificate_metadata(pem)
        path = directory / f"{name}.pem"
        path.write_bytes(pem)
        roots[name] = Root(name, path, subject, expiry, len(cert), sha256(cert).hexdigest())
    return roots, common


def endpoint(value):
    hostname, separator, port = value.strip().rpartition(":")
    if not separator:
        hostname, port = port, "443"
    hostname = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", hostname) or not 1 <= int(port) <= 65535:
        raise ValueError(f"Invalid endpoint {value!r}. Expected hostname[:port].")
    return hostname, int(port)


def endpoint_name(hostname, port):
    return hostname if port == 443 else f"{hostname}:{port}"


def website_rows(data, limit):
    rows = list(islice(csv.reader(io.StringIO(data.decode("utf-8-sig"))), limit))
    if len(rows) < limit:
        raise ValueError(f"Expected {limit} ranked domains, found {len(rows)}")
    seen = set()
    for rank, (value, domain) in enumerate(rows, 1):
        host, port = endpoint(domain)
        if int(value) != rank or port != 443 or host in seen:
            raise ValueError(f"Invalid or repeated domain at rank {rank}: {domain!r}")
        seen.add(host)
        yield {"dataset": "Websites", "host": host, "port": port, "rank": rank}


def target_lists(args):
    targets = []
    sources = {}
    if not args.apis_only:
        if args.websites:
            data = args.websites.read_bytes()
            source = str(args.websites)
        else:
            source = f"https://tranco-list.eu/download/{args.tranco_id}/{args.top}"
            cached = args.cache_dir / f"tranco-{args.tranco_id}-{args.top}.csv"
            if cached.exists():
                data = cached.read_bytes()
            else:
                print(f"Downloading {source}", file=sys.stderr)
                with urlopen(source, timeout=30) as response:
                    data = response.read(4 * 1024 * 1024)
                list(website_rows(data, args.top))
                cached.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(dir=cached.parent) as directory:
                    download = Path(directory) / cached.name
                    download.write_bytes(data)
                    download.replace(cached)
        targets.extend(website_rows(data, args.top))
        sources["Websites"] = {"source": source, "sha256": sha256(data).hexdigest()}
    data = args.apis.read_bytes()
    hosts = dict.fromkeys(
        endpoint(entry)
        for line in data.decode("utf-8-sig").splitlines()
        if (entry := line.partition("#")[0].strip())
    )
    if not hosts:
        raise ValueError("The API host list is empty")
    targets.extend({"dataset": "APIs", "host": host, "port": port} for host, port in hosts)
    sources["APIs"] = {"source": str(args.apis), "sha256": sha256(data).hexdigest()}
    return targets, sources


def probe(host, port, args):
    command = [
        "s_client", "-connect", f"{host}:{port}", "-servername", host,
        "-min_protocol", "TLSv1.2", "-max_protocol", "TLSv1.3", "-showcerts",
        "-no-CAfile", "-no-CApath", "-no-CAstore",
    ]
    if port == 443:
        command += ["-alpn", "h2,http/1.1"]
    failures = []
    for _ in range(1 + args.retries):
        try:
            result = openssl(*command, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            failures.append(["timeout", f"Exceeded {args.timeout:g} s"])
            continue
        version = TLS_VERSION.search(result.stdout)
        chain = [match[0].decode("ascii") + "\n" for match in PEM.finditer(result.stdout)]
        if version and chain:
            return {
                "host": host, "tls": version[1].decode("ascii"), "chain": chain,
                "time": int(datetime.now(timezone.utc).timestamp()), "failures": failures,
            }
        errors = result.stderr.decode("utf-8", errors="replace").strip().splitlines()
        errors = [re.sub(r"^[A-Fa-f0-9]+:error:", "error:", line) for line in errors]
        if any("BIO_lookup" in line for line in errors):
            category = "DNS"
        elif any("BIO_connect" in line or "SO_ERROR" in line for line in errors):
            category = "TCP"
        else:
            category = "TLS handshake"
        failures.append([category, " / ".join(errors[-2:]) or "No peer certificate"])
    return {"host": host, "failures": failures}


def capture(args, version, pool):
    targets, sources = target_lists(args)
    endpoints = list(dict.fromkeys((target["host"], target["port"]) for target in targets))

    def probe_endpoint(pair):
        return probe(*pair, args)

    print(f"Probing {len(endpoints)} distinct endpoints", file=sys.stderr)
    results = dict(zip(endpoints, pool.map(probe_endpoint, endpoints)))
    fallbacks = [
        (f"www.{target['host']}", 443)
        for target in targets
        if target["dataset"] == "Websites" and not target["host"].startswith("www.")
        and "chain" not in results[target["host"], 443]
    ]
    missing = list(dict.fromkeys(pair for pair in fallbacks if pair not in results))
    if missing:
        print(f"Probing {len(missing)} www fallbacks", file=sys.stderr)
        results.update(zip(missing, pool.map(probe_endpoint, missing)))
    for target in targets:
        host, port = target["host"], target["port"]
        first = results[host, port]
        attempts = [first]
        if target["dataset"] == "Websites" and "chain" not in first:
            fallback = results.get((f"www.{host}", port))
            if fallback:
                attempts.append(fallback)
        target["attempts"] = attempts
    return {
        "format": 1, "captured_at": datetime.now(timezone.utc).isoformat(),
        "probe_openssl": version, "sources": sources, "targets": targets,
    }


def verifying_roots(observation, roots_by_subject):
    chain = list(dict.fromkeys(pem.encode("ascii") for pem in observation["chain"]))
    metadata = {pem: certificate_metadata(pem) for pem in chain}
    leaf, *rest = chain
    peers_by_subject = defaultdict(list)
    for pem in rest:
        peers_by_subject[metadata[pem][0]].append(pem)

    # OpenSSL can stop at the first matching intermediate. Test presented
    # paths separately, with only one trusted root each time.
    candidates = defaultdict(list)
    pending = [(leaf, ())]
    for _ in range(MAX_PATHS):
        if not pending:
            break
        cert, path = pending.pop()
        subject, issuer, _ = metadata[cert]
        for root in roots_by_subject[issuer]:
            candidates[root].append(path)
        # A trust anchor can also match the leaf directly.
        if not path and subject != issuer:
            for root in roots_by_subject[subject]:
                candidates[root].append(path)
        for peer in peers_by_subject[issuer]:
            if peer not in path:
                pending.append((peer, (*path, peer)))
    if pending:
        return [], f"Verification stopped after {MAX_PATHS} presented paths"
    verified = []
    failures = []
    if not candidates:
        return verified, "No presented path reaches a subject in ALL"
    with tempfile.TemporaryDirectory(prefix="toit-root-chain-") as directory:
        untrusted = Path(directory) / "intermediates.pem"
        for root, paths in sorted(candidates.items(), key=lambda entry: entry[0].name):
            for path in dict.fromkeys(paths):
                command = [
                    "verify", "-trusted", root.pem, "-partial_chain", "-purpose", "sslserver",
                    "-auth_level", "1", "-verify_hostname", observation["host"],
                    "-attime", str(observation["time"]),
                ]
                if path:
                    untrusted.write_bytes(b"".join(path))
                    command += ["-untrusted", untrusted]
                result = openssl(*command, data=leaf)
                if result.returncode == 0:
                    verified.append(root.name)
                    break
                error = re.search(rb"^error \d+ at .*?: (.+)$", result.stderr, re.M)
                if error is None:
                    raise RuntimeError(result.stderr.decode("utf-8", errors="replace").strip())
                failures.append(error[1].decode("utf-8", errors="replace"))
    return verified, ", ".join(sorted(set(failures))) if not verified else ""


def analyze(record, roots, pool):
    roots_by_subject = defaultdict(list)
    for root in roots.values():
        roots_by_subject[root.subject_hash].append(root)

    def verify(item):
        observation = item["attempts"][-1]
        if "chain" not in observation:
            reason = "; ".join(
                f"{attempt['host']}: {attempt['failures'][-1][0]} ({attempt['failures'][-1][1]})"
                for attempt in item["attempts"]
            )
            return [], "No chain", reason
        names, reason = verifying_roots(observation, roots_by_subject)
        return names, "Verified" if names else "Unverified", reason

    return [
        dict(target, roots=names, status=status, reason=reason)
        for target, (names, status, reason) in zip(record["targets"], pool.map(verify, record["targets"]))
    ]


def greedy(coverage, costs, budget, seed=()):
    names = list(seed)
    covered = set().union(*(coverage[name] for name in seed))
    spent = INSTALL_OVERHEAD + sum(costs[name] for name in seed) if seed else 0
    while True:
        overhead = 0 if names else INSTALL_OVERHEAD
        candidates = [
            (name, len(targets - covered), overhead + costs[name]) for name, targets in coverage.items()
            if overhead + costs[name] <= budget - spent and targets - covered
        ]
        if not candidates:
            return names
        name, _, marginal_cost = min(candidates, key=lambda entry: (
            -Fraction(entry[1], entry[2]), -entry[1], entry[2], entry[0],
        ))
        names.append(name)
        spent += marginal_cost
        covered.update(coverage[name])


def report(record, rows, roots, common, version, output):
    coverage = {name: set() for name in roots}
    costs = {name: root.flash for name, root in roots.items()}
    for index, row in enumerate(rows):
        for name in row["roots"]:
            coverage[name].add(index)

    def covered(names):
        return set().union(*(coverage[name] for name in names))

    def flash(names):
        return INSTALL_OVERHEAD + sum(costs[name] for name in names) if names else 0

    def pct(count, total):
        return f"{100 * count / total:.1f}%" if total else "n/a"

    def write(*lines):
        print(*lines, sep="\n", file=output)

    def cell(text):
        return str(text).replace("|", "&#124;").replace("\n", " ")

    def table(headers, data):
        write("| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |")
        for line in data:
            write("| " + " | ".join(map(cell, line)) + " |")
        write("")

    totals = Counter(row["dataset"] for row in rows)
    common_covered = covered(common)
    store_covered = covered(roots)
    with_chain = {i for i, row in enumerate(rows) if row["status"] != "No chain"}
    ranked = greedy(coverage, costs, flash(roots))
    selections = {(), tuple(sorted(common)), tuple(sorted(roots))}
    for length in range(1, len(ranked) + 1):
        selections.add(tuple(sorted(ranked[:length])))
    for budget in BUDGETS:
        limit = budget * KIB
        seeds = [()]
        seeds.extend((name,) for name in sorted(roots) if coverage[name] and flash((name,)) <= limit)
        if flash(common) <= limit:
            seeds.append(common)
        for seed in seeds:
            names = tuple(sorted(greedy(coverage, costs, limit, seed)))
            selections.add(names)
    recommendations = {
        budget: min(
            (names for names in selections if flash(names) <= budget * KIB),
            key=lambda names: (-len(covered(names)), flash(names), names),
        )
        for budget in BUDGETS
    }

    write("# TLS root coverage survey", "", f"Capture time (UTC) **{record['captured_at']}**  ",
          f"Probe **{record['probe_openssl']}**  ", f"Verifier **{version}**", "")
    for dataset, source in record["sources"].items():
        write(f"- **{dataset}** {source['source']} (SHA-256 `{source['sha256']}`)")
    write("", f"Estimates use 4-byte-aligned DER plus {ROOT_OVERHEAD} bytes per root and",
          f"{INSTALL_OVERHEAD:,} shared bytes for a nonempty Toit 32-bit image installation.",
          "KiB = 1,024 bytes. Each dataset row has equal weight in the",
          "combined results. Website rows try `www.` only when the ranked host sends no chain.",
          "Verification uses the presented certificates at capture time and OpenSSL server",
          "purpose, hostname, signatures and validity checks.", "", "## Current coverage", "",
          f"The current {len(common)} roots use {flash(common):,} estimated bytes "
          f"({flash(common) / KIB:.2f} KiB). ALL has {len(roots)} roots and uses "
          f"{flash(roots):,} estimated bytes ({flash(roots) / KIB:.2f} KiB).", "")

    def coverage_rows():
        for dataset in DATASETS:
            indices = {i for i, row in enumerate(rows) if row["dataset"] == dataset}
            if not indices:
                continue
            presented = len(indices & with_chain)
            current = len(indices & common_covered)
            full = len(indices & store_covered)
            yield (dataset, len(indices), len(indices) - presented, presented - full, full - current,
                   f"{current}/{presented} ({pct(current, presented)})",
                   f"{current}/{len(indices)} ({pct(current, len(indices))})", full)

    table(["Dataset", "Targets", "No chain", "Unverified by ALL", "Missing from common",
           "Common / with chain", "Common / all targets", "Verified by ALL"], coverage_rows())
    reasons = Counter(
        attempt["failures"][-1][0] for row in rows if row["status"] == "No chain"
        for attempt in row["attempts"]
    )
    if reasons:
        write("Final probe failures for targets without a chain", "")
        table(["Reason", "Host attempts"], sorted(reasons.items()))

    write("## Q12 endpoints", "")
    api_rows = {row["host"]: row for row in rows if row["dataset"] == "APIs" and row["port"] == 443}

    def q12_rows():
        for host in Q12:
            row = api_rows.get(host)
            if row is None:
                yield (host, "Not surveyed", "", "", "")
                continue
            names = set(row["roots"])
            status = ("Covered" if names.intersection(common) else "Missing from common") if names else row["status"]
            yield (host, status, ", ".join(row["roots"]) or row["reason"],
                   *("Yes" if names.intersection(recommendations[budget]) else "No" for budget in (25, 30)))

    table(["Endpoint", "Current status", "Verifying roots or failure", "25 KiB", "30 KiB"], q12_rows())

    write("## Greedy coverage per flash byte", "",
          "Ranks use newly covered targets per estimated byte. Percentages use all targets.", "")
    cumulative = set()
    spent = 0
    ranking = []
    for name in ranked:
        new = coverage[name] - cumulative
        cumulative.update(new)
        extra = costs[name] if spent else INSTALL_OVERHEAD + costs[name]
        spent += extra
        ranking.append((name, len(new), len(cumulative), pct(len(cumulative), len(rows)),
                        extra, f"{spent / KIB:.2f}"))
    table(["Added root", "+Targets", "Cumulative targets", "Cumulative coverage", "+Bytes",
           "Cumulative KiB"], ranking)

    write("## Coverage versus flash", "",
          "The table gives the nondominated points among the greedy selections, the current list",
          "and ALL. It is an empirical Pareto curve over the selections evaluated.", "")
    points = sorted({(flash(names), -len(covered(names))) for names in selections})
    frontier = []
    for size, negative_count in points:
        count = -negative_count
        if not frontier or count > frontier[-1][2]:
            frontier.append((size, f"{size / KIB:.2f}", count, pct(count, len(rows))))
    table(["Estimated bytes", "Estimated KiB", "Covered targets", "Coverage"], frontier)

    write("## Budget recommendations", "",
          "Each budget considers greedy selections from an empty set, each single-root seed,",
          "and the current list when it fits. Selections maximize combined coverage and break",
          "ties by estimated flash size.", "")
    budget_rows = []
    for budget, names in recommendations.items():
        selection = covered(names)
        counts = Counter(rows[i]["dataset"] for i in selection)
        budget_rows.append((budget, len(names), f"{flash(names) / KIB:.2f}",
                            *(f"{counts[dataset]}/{totals[dataset]}" for dataset in DATASETS),
                            len(selection - common_covered), len(common_covered - selection)))
    table(["Budget (KiB)", "Roots", "Estimated KiB", "Websites", "APIs",
           "Newly covered", "Previously covered misses"], budget_rows)
    for budget in (25, 30):
        write(f"### {budget} KiB", "", "```toit", f"{COMMON} ::= [",
              *(f"  {name}," for name in recommendations[budget]), "]", "```", "")
        lost = common_covered - covered(recommendations[budget])
        if lost:
            write("Previously covered targets missed by this list", "")
            table(["Dataset", "Target", "Current verifying roots"], (
                (rows[i]["dataset"], endpoint_name(rows[i]["host"], rows[i]["port"]),
                 ", ".join(sorted(set(rows[i]["roots"]) & set(common)))) for i in sorted(lost)
            ))

    write("## Current roots and expiry", "",
          "Unused roots match no surveyed targets. A redundant root can be removed individually",
          "with zero observed coverage loss from the current set. Soon means within 365 days",
          "of capture.", "")
    scanned_at = datetime.fromisoformat(record["captured_at"])

    def current_roots():
        for name in common:
            root = roots[name]
            unique = len(common_covered - covered(set(common) - {name}))
            flags = []
            if not coverage[name]:
                flags.append("unused")
            elif not unique:
                flags.append("redundant")
            if root.expiry <= scanned_at:
                flags.append("expired")
            elif root.expiry <= scanned_at + timedelta(days=365):
                flags.append("expires soon")
            yield name, len(coverage[name]), unique, root.expiry.date(), ", ".join(flags)

    table(["Root", "Matching targets", "Lost if removed", "Expiry (UTC)", "Flags"], current_roots())

    write("## Targets outside current coverage", "")
    table(["Dataset", "Rank", "Target", "TLS hostname", "Outcome", "Verifying roots or failure"], (
        (row["dataset"], row.get("rank", ""), endpoint_name(row["host"], row["port"]),
         row["attempts"][-1]["host"], "Missing from common" if row["roots"] else row["status"],
         ", ".join(row["roots"]) or row["reason"])
        for i, row in enumerate(rows) if i not in common_covered
    ))

    write("## ALL root inventory", "")
    table(["Root", "DER bytes", "Estimated bytes", "Expiry (UTC)", "Matching targets", "SHA-256"], (
        (name, root.der_size, root.flash, root.expiry.date(), len(coverage[name]), root.fingerprint)
        for name, root in sorted(roots.items())
    ))


def write_results(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["dataset", "rank", "target", "tls_hostname", "tls_version", "status",
                         "verifying_roots", "detail"])
        for row in rows:
            observation = row["attempts"][-1]
            writer.writerow([
                row["dataset"], row.get("rank", ""), endpoint_name(row["host"], row["port"]),
                observation["host"], observation.get("tls", ""), row["status"],
                " ".join(row["roots"]), row["reason"],
            ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tranco-id", default=TRANCO_ID, help="Pinned Tranco list ID (default: %(default)s)")
    parser.add_argument("--top", type=int, default=1000, help="Number of ranked websites (default: %(default)s)")
    parser.add_argument("--cache-dir", type=Path, default=CACHE, help="Directory for ranked list downloads")
    web = parser.add_mutually_exclusive_group()
    web.add_argument("--websites", type=Path, help="Use a local rank,domain CSV in place of Tranco")
    web.add_argument("--apis-only", action="store_true", help="Skip the website dataset")
    parser.add_argument("--apis", type=Path, default=TOOLS / "root-survey-apis.txt", help="API endpoint list")
    parser.add_argument("--workers", type=int, default=32, help="Max concurrent probes (default: %(default)s)")
    parser.add_argument("--timeout", type=float, default=5, help="Seconds per network attempt (default: %(default)s)")
    parser.add_argument("--retries", type=int, default=1, help="Retries per hostname (default: %(default)s)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--capture", type=Path, help="Save presented chains and failures as JSON")
    mode.add_argument("--replay", type=Path, help="Analyze a saved capture offline")
    parser.add_argument("--report", type=Path, help="Write the Markdown report to a file (default: stdout)")
    parser.add_argument("--results", type=Path, help="Write a CSV of all targets and their verifying roots")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9]+", args.tranco_id):
        parser.error("--tranco-id must be alphanumeric")
    if not 1 <= args.top <= 10000 or not 1 <= args.workers <= 128:
        parser.error("--top must be 1–10000 and --workers must be 1–128")
    if not 0 < args.timeout <= 60 or not 0 <= args.retries <= 5:
        parser.error("--timeout must be in (0, 60] and --retries must be 0–5")

    try:
        version = openssl("version").stdout.decode("ascii").strip()
        if not re.match(r"OpenSSL [3-9]\.", version):
            raise ValueError("OpenSSL 3 or newer is required")
        with tempfile.TemporaryDirectory(prefix="toit-root-store-") as temporary:
            roots, common = load_roots(Path(temporary))
            with ThreadPoolExecutor(max_workers=args.workers) as pool:
                if args.replay:
                    record = json.loads(args.replay.read_text(encoding="utf-8"))
                    if record.get("format") != 1:
                        raise ValueError("Unsupported capture format")
                else:
                    record = capture(args, version, pool)
                if args.capture:
                    args.capture.parent.mkdir(parents=True, exist_ok=True)
                    args.capture.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
                print(f"Verifying {len(record['targets'])} captured targets", file=sys.stderr)
                rows = analyze(record, roots, pool)
            if args.results:
                write_results(args.results, rows)
            if args.report:
                args.report.parent.mkdir(parents=True, exist_ok=True)
                with args.report.open("w", encoding="utf-8") as output:
                    report(record, rows, roots, common, version, output)
            else:
                report(record, rows, roots, common, version, sys.stdout)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Survey failed: {error}\n")


if __name__ == "__main__":
    main()
