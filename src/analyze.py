"""
Analyse a vendor's published CSAF advisory corpus.

Points at Siemens ProductCERT by default because they are a CSAF trusted
provider with a public TLP:WHITE ROLIE feed, but the only vendor-specific thing
here is the feed URL — any CSAF provider works.

What it does:
  1. reads the ROLIE feed and derives corpus-level statistics from the entry
     metadata alone (no extra requests)
  2. draws a stratified sample of advisories and fetches those documents
  3. aggregates the CSAF fields that say how a vendor actually practises
     disclosure: product_status, remediation categories, CWE distribution,
     CVSS versions, document status

It stores counts, never advisory text. Siemens grants redistribution rights for
their advisories only for the purpose of informing your own organisation or
customers, so republishing the corpus would be out of scope; aggregate
statistics about public data are not.

Usage:
    python src/analyze.py                 # sample 22 advisories per year
    python src/analyze.py --per-year 40
    python src/analyze.py --feed <url>    # any CSAF ROLIE feed
"""

import argparse
import json
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

SIEMENS_FEED = "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"
UA = "csaf-corpus-analysis/1.0 (portfolio research; aggregate statistics only)"

# Be a good citizen: a vendor's advisory portal is not a load test target.
CONCURRENCY_DELAY = 0.08


def get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Corpus level — derived from feed metadata, costs one request
# ---------------------------------------------------------------------------
def corpus_stats(entries):
    published, updated, lags = Counter(), Counter(), []
    revised = 0
    for e in entries:
        published[e["published"][:4]] += 1
        updated[e["updated"][:4]] += 1
        if e["updated"] != e["published"]:
            revised += 1
            d0 = datetime.fromisoformat(e["published"].replace("Z", "+00:00"))
            d1 = datetime.fromisoformat(e["updated"].replace("Z", "+00:00"))
            lags.append((d1 - d0).days)
    lags.sort()

    def pct(p):
        return lags[int(len(lags) * p)] if lags else None

    return {
        "total_advisories": len(entries),
        "published_by_year": dict(sorted(published.items())),
        "last_updated_by_year": dict(sorted(updated.items())),
        "revised_at_least_once": revised,
        "revised_pct": round(revised / len(entries) * 100, 1) if entries else 0,
        "revision_lag_days": {
            "min": lags[0] if lags else None, "p25": pct(0.25), "median": pct(0.5),
            "p75": pct(0.75), "p90": pct(0.9), "max": lags[-1] if lags else None,
            "mean": round(sum(lags) / len(lags), 1) if lags else None,
        },
    }


def stratified_sample(entries, per_year):
    by_year = defaultdict(list)
    for e in entries:
        by_year[e["published"][:4]].append(e)
    picked = []
    for year in sorted(by_year):
        arr = by_year[year]
        step = max(1, len(arr) // per_year)
        picked.extend(arr[::step][:per_year])
    return picked


# ---------------------------------------------------------------------------
# Document level
# ---------------------------------------------------------------------------
def count_products(branches):
    n = 0
    for b in branches or []:
        if "product" in b:
            n += 1
        n += count_products(b.get("branches"))
    return n


def document_stats(docs):
    cwe, remediations, status_keys = Counter(), Counter(), Counter()
    doc_status, doc_category, tlp, cvss_versions = Counter(), Counter(), Counter(), Counter()
    buckets = Counter()
    scores, cve_counts, product_counts = [], [], []
    using_not_affected = using_flags = no_vendor_fix = 0
    largest = {"id": None, "cve_count": 0, "subject": None}

    for d in docs:
        doc = d["document"]
        doc_status[doc["tracking"]["status"]] += 1
        doc_category[doc["category"]] += 1
        tlp[(doc.get("distribution") or {}).get("tlp", {}).get("label")] += 1

        vulns = d.get("vulnerabilities") or []
        cve_counts.append(len(vulns))
        product_counts.append(count_products((d.get("product_tree") or {}).get("branches")))

        if len(vulns) > largest["cve_count"]:
            largest = {"id": doc["tracking"]["id"], "cve_count": len(vulns),
                       "subject": doc.get("title")}

        has_not_affected = has_flags = has_fix = False
        for v in vulns:
            if v.get("cwe"):
                cwe[f"{v['cwe']['id']} {v['cwe']['name']}"] += 1
            for r in v.get("remediations") or []:
                remediations[r.get("category")] += 1
                if r.get("category") == "vendor_fix":
                    has_fix = True
            for k in (v.get("product_status") or {}):
                status_keys[k] += 1
            if (v.get("product_status") or {}).get("known_not_affected"):
                has_not_affected = True
            if v.get("flags"):
                has_flags = True
            for s in v.get("scores") or []:
                for key, val in s.items():
                    if key.startswith("cvss_v") and isinstance(val, dict):
                        cvss_versions[val.get("version", "?")] += 1
                        base = val.get("baseScore")
                        if isinstance(base, (int, float)):
                            scores.append(base)
                            buckets[int(base)] += 1

        using_not_affected += 1 if has_not_affected else 0
        using_flags += 1 if has_flags else 0
        no_vendor_fix += 0 if (has_fix or not vulns) else 1

    scores.sort()
    n = len(docs)
    return {
        "advisories": n,
        "total_cve_entries": sum(cve_counts),
        "cves_per_advisory_mean": round(sum(cve_counts) / n, 2) if n else 0,
        "cves_per_advisory_max": max(cve_counts) if cve_counts else 0,
        "total_product_entries": sum(product_counts),
        "products_per_advisory_mean": round(sum(product_counts) / n, 1) if n else 0,
        "products_per_advisory_max": max(product_counts) if product_counts else 0,
        "product_status_statements": dict(status_keys),
        "advisories_using_known_not_affected": using_not_affected,
        "advisories_using_flags": using_flags,
        "document_status": dict(doc_status),
        "document_category": dict(doc_category),
        "tlp_labels": {k: v for k, v in tlp.items() if k},
        "cvss_versions": dict(cvss_versions),
        "cvss_base_score_median": scores[len(scores) // 2] if scores else None,
        "cvss_score_buckets": {str(k): v for k, v in sorted(buckets.items())},
        "remediation_categories": dict(remediations.most_common()),
        "advisories_with_no_vendor_fix": no_vendor_fix,
        "top_cwes": cwe.most_common(10),
        "largest_advisory": largest,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--feed", default=SIEMENS_FEED)
    ap.add_argument("--per-year", type=int, default=22,
                    help="advisories sampled per publication year")
    ap.add_argument("--out", default=str(RESULTS / "findings.json"))
    args = ap.parse_args()

    print(f"Reading feed: {args.feed}")
    feed = get_json(args.feed)["feed"]
    entries = feed.get("entry", [])
    print(f"  {len(entries)} advisories in the feed\n")

    corpus = corpus_stats(entries)
    print(f"Corpus: {corpus['revised_pct']}% revised at least once; "
          f"median revision lag {corpus['revision_lag_days']['median']} days\n")

    sample = stratified_sample(entries, args.per_year)
    print(f"Fetching {len(sample)} advisories (stratified, {args.per_year}/year)...")
    docs = []
    for i, e in enumerate(sample, 1):
        url = next(l["href"] for l in e["link"] if l["rel"] == "self")
        try:
            docs.append(get_json(url))
        except Exception as exc:                                   # noqa: BLE001
            print(f"  skip {e['id']}: {exc}")
        if i % 25 == 0:
            print(f"  {i}/{len(sample)}")
        time.sleep(CONCURRENCY_DELAY)
    print(f"  fetched {len(docs)}\n")

    stats = document_stats(docs)
    out = {
        "meta": {
            "source": feed.get("title"),
            "feed_url": args.feed,
            "feed_id": feed.get("id"),
            "feed_last_updated": feed.get("updated"),
            "collected": datetime.utcnow().date().isoformat(),
            "corpus_size": len(entries),
            "sample_size": len(docs),
            "sampling": f"Stratified by publication year, up to {args.per_year} per year.",
            "note": "Aggregate counts only. No advisory text is stored or redistributed.",
        },
        "corpus": corpus,
        "sample": stats,
    }

    Path(args.out).write_text(json.dumps(out, indent=2))
    (ROOT / "dashboard").mkdir(exist_ok=True)
    (ROOT / "dashboard" / "data.js").write_text(
        "window.FINDINGS = " + json.dumps(out) + ";\n")

    ps = stats["product_status_statements"]
    print("Headline numbers")
    print(f"  known_affected statements ....... {ps.get('known_affected', 0)}")
    print(f"  known_not_affected statements ... {ps.get('known_not_affected', 0)}")
    print(f"  advisories using known_not_affected: "
          f"{stats['advisories_using_known_not_affected']} of {stats['advisories']}")
    print(f"  CVEs per advisory: mean {stats['cves_per_advisory_mean']}, "
          f"max {stats['cves_per_advisory_max']}")
    print(f"  products per advisory: mean {stats['products_per_advisory_mean']}, "
          f"max {stats['products_per_advisory_max']}")
    print(f"\nWrote {args.out} and dashboard/data.js")


if __name__ == "__main__":
    main()
