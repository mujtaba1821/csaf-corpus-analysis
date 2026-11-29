# CSAF Corpus Analysis

What a vendor's published advisories reveal about how they actually practise product
security — measured from their machine-readable CSAF feed rather than inferred.

Points at **Siemens ProductCERT** by default: a CSAF trusted provider with a public
TLP:WHITE ROLIE feed of 879 advisories. The only vendor-specific thing in the code is the
feed URL.

## The finding

CSAF lets a vendor state, per product, that a CVE does **not** apply — the machine-readable
negative that stops every customer re-investigating the same question. It is the entire
premise of VEX, and the field most SBOM tooling assumes nobody fills in.

Across 245 advisories scanned in feed order:

| | |
| --- | --- |
| `known_affected` statements | 2,265 |
| `known_not_affected` statements | 667 |
| Ratio | **3.4 : 1** |
| `known_affected` product references | 16,288 |
| `known_not_affected` product references | 1,642 |
| Ratio | **9.9 : 1** |
| Advisories using `known_not_affected` at all | 16 of 245 (6.5%) |

**The practice is real, rare, and new.** Not one sampled advisory published before 2024 uses
the field. Every one that does was published in 2024 or later:

| Publication year | Advisories sampled | Using `known_not_affected` | Rate |
| --- | --- | --- | --- |
| 2012–2023 | 35 | 0 | 0% |
| 2024 | 22 | 2 | 9.1% |
| 2025 | 108 | 7 | 6.5% |
| 2026 | 80 | 7 | 8.8% |

Where vendors do reason explicitly, the justification is almost always "it isn't there"
rather than "it's there but unreachable" — `component_not_present` (9) and
`vulnerable_code_not_present` (5) outnumber `vulnerable_code_not_in_execute_path` (5) and
`vulnerable_code_cannot_be_controlled_by_adversary` (1). Presence is cheap to establish from
an SBOM. Reachability needs someone to read the code. The distribution shows which analyses
are actually affordable at scale.

### A correction worth reading

The first version of this analysis used a year-stratified sample and found **5**
`known_not_affected` statements, which suggested the field was essentially unused. That was
wrong — a sampling artifact. The stratified design deliberately caps each year at 22
advisories, which under-weights 2024–2026, and that is precisely where the practice lives.

Re-scanning in feed order found 667. The headline moved from "nobody does this" to "a small
and growing number of recent advisories do."

Both samples are kept in `results/findings.json`, labelled, along with the correction. A
sampling strategy chosen for one question can be actively misleading for another.

## What else the corpus says

**An advisory is not a one-time publication.** 388 of 879 advisories (44.1%) have been
revised since publication — median 245 days later, p90 1,344 days, longest 5,240 days. Over
fourteen years. Industrial products outlive the advisory that first described them, and
tooling that treats an advisory as immutable is built on a false assumption.

**Advisories are component rollups, not single bugs.** Mean 11.1 CVEs per advisory, mean 28.5
product references. The largest in the sample, SSA-398330, carries **544 CVEs** — the
GNU/Linux subsystem of a SIMATIC S7-1500 CPU. One document, 544 vulnerabilities, because the
product embeds a distribution. That advisory is the SBOM rollup problem in a single artifact,
and the case where per-product negatives would save customers the most work.

**Most advisories are never marked done.** 111 of 197 sampled are still `interim` rather than
`final`.

**Remediation is not always a patch.** 5,013 `vendor_fix`, 2,412 `mitigation`, 959
`none_available`, 128 `no_fix_planned`, 50 `workaround`. 16 of 197 advisories offer no vendor
fix at all.

**Weaknesses are input validation and memory safety**, in that order: CWE-20 (512), CWE-787
(128), CWE-476 (119), CWE-416 (113), CWE-125 (94). Median CVSS base score 7.3, essentially
all CVSS v3.1.

## Method

Two samples, because one shape does not answer both questions:

- **Corpus-level** (counts by year, revision rates and lag) uses all 879 feed entries. The
  ROLIE feed carries `published` and `updated` per entry, so this costs one HTTP request.
- **VEX usage** uses 245 advisories taken in feed order. Feed order is recency-weighted,
  which is the right shape for a question about current practice and the wrong shape for
  a historical average. Stated as such everywhere it is used.
- **Disclosure shape** (CWE, remediation, CVSS, status) uses 197 advisories stratified at up
  to 22 per publication year, so no single year dominates.

Fetching is throttled and low-concurrency. A vendor's advisory portal is not a load test
target — and when it started returning errors under load, the right response was to slow
down, not to retry harder.

## On redistribution

This repo stores **aggregate counts only**. No advisory text is copied or republished.

Siemens grants rights to use, redistribute and modify their advisories *for the purpose of
informing your own organisation, affiliates or customers about specific advisories* — which a
public portfolio repo is not. Statistics computed about public data are a different thing
from redistributing it, so the tool fetches live and keeps nothing.

If you fork this for another vendor, check their terms before you vendor their corpus.

## Run it

```bash
python src/analyze.py                  # Siemens, 22 advisories per year
python src/analyze.py --per-year 40    # larger stratified sample
python src/analyze.py --feed <url>     # any CSAF ROLIE feed
```

No third-party packages. Python 3.9+. Writes `results/findings.json` and
`dashboard/data.js`; open `dashboard/index.html` for the interactive view.

Numbers drift as the vendor publishes and revises.

## Repo layout

```
src/analyze.py          feed reader, stratified sampler, CSAF aggregator
results/findings.json   the run this README describes (2026-11-28)
dashboard/              index.html, data.js
```

## Limitations

- **One vendor.** The year trend is strong for this corpus; calling it an industry pattern
  needs several vendors analysed identically. The code already takes `--feed`.
- **245 and 197 of 879 analysed in depth**, by two different sampling strategies. Corpus-level
  numbers cover everything; the rest carry sampling error and the recency weighting described
  above.
- **TLP:WHITE only.** The public feed is not the vendor's complete advisory output.
- **`known_not_affected` statements and product references are counted separately** because
  one statement can list many product IDs — the two ratios (3.4:1 and 9.9:1) measure
  different things and neither alone is "the" answer.
- The analysis describes *documented* practice. An advisory is a disclosure artifact, not a
  complete picture of what a security team does.

---

Built by Mujtaba Ali — Cybersecurity Analytics & Operations, Penn State.
Independent analysis of public data. Not affiliated with or endorsed by any vendor.
