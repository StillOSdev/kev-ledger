# kev-ledger

**A signed, hash-chained record of every change CISA makes to its Known Exploited Vulnerabilities (KEV) catalog, including the ones nobody is told about.**

The KEV catalog is the list every US federal agency must patch on a deadline, and the list most security teams use to decide what to patch first. CISA edits entries after they are published. The most important edit is the `knownRansomwareCampaignUse` flag flipping from `Unknown` to `Known`, which means ransomware crews are now using that hole. CISA sends no alert when that happens ([The Register, 2026-02-03](https://www.theregister.com/2026/02/03/greynoise_cisa_ransomware_gripe/)).

This repo rebuilds every change from the public git history of [cisagov/kev-data](https://github.com/cisagov/kev-data), signs each one, chains them so none can be removed or reordered, and keeps going every hour.

## What the record shows (2025-01-29 to 2026-12-04)

Every number below is recomputed from `record/ledger.jsonl` by `node index.cjs findings`, and CI fails if the committed `record/findings.json` disagrees.

| | |
|---|---|
| changes recorded | **2,653** |
| entries added | 566 |
| ransomware flag flipped `Unknown` -> `Known` | **115** (59 in 2025, 56 in 2026) |
| median time from listing to the ransomware flip | **360 days** (90th percentile: 1,601 days) |
| entries removed from the catalog | 4 (3 stayed removed, 1 re-added the same day) |
| federal deadlines changed after publication | 23 (6 moved *earlier*, by up to 28 days) |
| other silent edits to names, descriptions, required actions | 276 |

**The 2025 count matches independent work.** GreyNoise counted 59 ransomware flips in 2025 ([The Register](https://www.theregister.com/2026/02/03/greynoise_cisa_ransomware_gripe/)). This ledger, built a different way from CISA's own git history, also gets 59. The 56 flips in 2026 so far are not in that count.

**Why the median matters.** If you triaged an entry the week it was listed, you saw `Unknown`. Half of the entries that later became ransomware-linked did so about a year later, with no notification. A patch queue ranked on the flag at listing time is ranked on stale data.

**Deadlines move.** Six federal due dates were pulled *earlier* after publication, for example CVE-2025-0108 from 2025-04-08 to 2025-03-11, and CVE-2025-55182 from 2025-12-26 to 2025-12-12. A team that copied the date on day one was planning around the wrong one.

## Use it

```
git clone https://github.com/cisagov/kev-data
node index.cjs verify              # every signature + the chain
node index.cjs findings            # the table above, recomputed
node index.cjs selftest            # proves an edited, deleted or foreign-signed row is rejected
```

**Alerts:** subscribe to [`record/feed.xml`](record/feed.xml) (Atom) for ransomware flips, removals and deadline changes. Each entry links to the exact CISA commit.

**Every row** carries the CISA commit (`source_commit`) it came from, so any line can be checked with `git -C kev-data show <commit>:known_exploited_vulnerabilities.json`.

## How it works

- `changes()` walks each commit that touched `known_exploited_vulnerabilities.json`, parses it, and diffs it entry by entry against the previous version. An unparseable upstream file is skipped, never read as "everything was removed".
- Each change becomes a row whose digest covers its content and the previous row's digest, signed with ed25519. The public key is `record/signing-key.pub`.
- `verify` on an empty ledger returns `NO_INPUT`, not a pass. The self-test includes the cases that must fail: a one-field edit, a deleted row, and a row signed by another key.
- Standard library only. No dependencies to audit.

## Limits

- The source is CISA's GitHub mirror, which begins 2025-01-27. Changes before that date are not in this record.
- A change is dated by the CISA commit that contains it, not by when CISA made the decision internally.
- On 2026-09-01 CISA added a new `forensicTriage` field to every entry (1,687 rows: 1,649 `No`, 38 `Yes`). That schema addition, and the handful of later changes to the field, are recorded but kept out of the "silent edits" count above.

## License

MIT. Built by [Marcus Still](https://github.com/StillOSdev), info@stillosdigitalholdings.com.
