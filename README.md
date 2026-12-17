# sigma-rule-robustness

How many public Sigma detection rules stop firing when an attacker rewrites the
command line without changing what the program receives?

`sigrob` takes the Windows process-creation rules of [SigmaHQ](https://github.com/SigmaHQ/sigma),
rewrites the command lines that trigger them (quotes, spacing, cmd.exe carets and variables),
proves with the real Windows parsers that each rewrite delivers the same arguments, and counts
the rules that go silent. It is a detection engineering tool: the output is a list of fragile
rules, the reason each one is fragile, and a measured mitigation.

It is a command-line tool. There is nothing to deploy, no service, no lab.

![Demo: fetch, variants of one command line, full evaluation, one rule](docs/demo.gif)

The recording is generated from a real run by `scripts/record_demo.py`
([text transcript](docs/demo-transcript.txt)).

## Result in one paragraph

On SigmaHQ release `r2026-07-01` there are 1414 Windows process-creation rules. SigmaHQ publishes
real sample events for 134 of them. For 76 of those 134 rules at least one parser-verified rewrite
applies, and **62 of the 76 (81.6%) stop firing** under at least one of them. Inserting empty
quote pairs inside arguments is the strongest class (62 of 72 applicable rules). Adding a second
space between arguments is the weakest (2 of 76). The same measurement on events built from each
rule's own strings covers many more rules (947 of 962 applicable evaded) but is a biased input and
is reported separately. Re-serialising the command line from its parsed arguments before matching
removes all four argument-level classes by construction and costs 1 of 140 sample detections.

These numbers have narrow denominators on purpose. Read the [denominators](#denominators) before
quoting any of them: 62 rules is 4.4% of the 1414 rules in scope, because most rules have no
published sample and many samples belong to programs where the rewrite cannot be claimed.

## The problem

A Sigma rule for process creation usually matches substrings of the logged command line, for
example `CommandLine|contains: ' /transfer '`. Windows does not hand a program a list of
arguments. It hands it one string, and the program splits it. The splitting rules ignore things
a substring match does not ignore: `/transfer`, `"/transfer"` and `/tr""ansfer` are the same
argument to the program and three different strings to the rule.

This is known. What was missing is a measurement on the current corpus in which every counted
evasion is backed by evidence that the variant is still the same command, instead of by the
judgement that it looks equivalent.

## How it works

```mermaid
flowchart LR
    A[SigmaHQ r2026-07-01<br/>pinned by commit and digest] --> B[1414 Windows<br/>process_creation rules]
    B --> C[pySigma parser]
    C --> D[Evaluator]
    A --> E[SigmaHQ regression<br/>sample events]
    C --> F[Events derived from<br/>the rule itself]
    E --> G[Trigger events]
    F --> G
    G --> H[8 transformation<br/>classes]
    H --> I{Same arguments?<br/>parser models}
    I -- yes --> D
    I -- no --> X[discarded]
    I -. Windows only .-> J[Real parsers:<br/>shell32, UCRT, cmd.exe]
    D --> K[results/summary.json<br/>results/rules.csv]
```

1. **Corpus.** `sigrob fetch` downloads SigmaHQ at one commit and checks a SHA-256 digest of the
   rule and regression files. Rules are not vendored in this repository.
2. **Evaluator.** [pySigma](https://github.com/SigmaHQ/pySigma), the reference implementation,
   parses each rule, expands modifiers (`contains`, `all`, `windash`, ...) and parses the
   condition. This project only interprets the resulting tree against one event.
3. **Trigger events.** Two inputs, never mixed: SigmaHQ's own regression samples, and events
   built from the strings of the rule.
4. **Transformations.** Eight classes in three tiers (below). One variant per event and class,
   applied at every position the class allows, so a class is tested at full strength.
5. **Equivalence.** A variant is kept only if two parser models agree that the arguments are
   unchanged. On Windows every kept variant is then replayed through the real parsers.
6. **Verdict.** A rule is evaded by a class if it fired on the original event and does not fire
   on the variant.

## What is verified, and how

| Tier | Classes | Claim | How it is checked |
|---|---|---|---|
| argv-verified | `quote-insert`, `quote-wrap`, `space-pad`, `tab-separator` | The program receives exactly the same argument vector | Two pure-Python parser models for every variant. On Windows, the real `CommandLineToArgvW` (in process) and the real UCRT startup code (a probe process) for every variant |
| cmd-verified | `cmd-caret`, `cmd-envvar` | `cmd.exe /c` passes on exactly the same text | A model of a small cmd.exe fragment. On Windows, the real `cmd.exe` for every variant |
| unverified | `option-char`, `case-swap` | None. Whether `/x` equals `-x`, or `-H` equals `-h`, depends on the program | Not checked. Reported apart and excluded from every verified number |

In the reference run **10387 of 10387** argv variants and **14 of 14** cmd.exe variants were
confirmed by the real parsers (`results/live_verification.json`).

What the verification does and does not establish:

- **Established:** the two standard Windows argument parsers produce the same `argv[1:]` for the
  original and the variant. Any program that reads its arguments through `main`/`wmain` or
  `CommandLineToArgvW` therefore cannot tell them apart.
- **Not established:** that a given program uses one of those parsers. Programs that read the raw
  command line can behave differently. `cmd.exe` is excluded from the argument-level classes for
  that reason, and so are nine programs for which a published per-binary test found that quote
  insertion did not work (`wmic.exe`, `curl.exe`, `msiexec.exe` and others, from the results
  table of [Beukema 2021](https://www.wietzebeukema.nl/blog/windows-command-line-obfuscation)).
  For 31 programs the same table reports that quote insertion works; results restricted to those
  are given as a separate row set. All other programs are "unlisted": parser-verified, with no
  per-binary evidence either way.
- **No attack is ever executed.** The only process the tool starts is the Python interpreter
  running a probe that prints its arguments. The probe is not even given the text of the command
  line: it receives a skeleton in which every character that is not a quote, backslash, space or
  tab is replaced by a counter symbol (`reg.exe save "HKLM\SAM" out` becomes
  `abcdefg hijk "lmno\pqr" stu`). A test checks on the real parsers that only those four
  characters are syntax, which is what makes the skeleton a faithful stand-in.
- **Argument reordering is not included.** Whether two arguments can be swapped is a property of
  each program's option grammar. No parsing mechanism can verify it, so it is left out instead of
  being reported with an asterisk.

The cmd.exe tier is small for a reason worth knowing: cmd.exe removes carets and expands
variables before it starts the child, so this kind of obfuscation never reaches the child's own
command line (a test checks this on the real cmd.exe). It only affects rules that look at the
`cmd.exe` event itself.

## Results

Reference run: 2026-12-17, Windows 11 Enterprise 10.0.26100, Python 3.12.10, pySigma 2.5.0,
SigmaHQ `r2026-07-01` at commit `552f3fee420ef232a8e5790c4fae591847e32347`. Wall time about 45
seconds including live verification. Reproduce with:

```
sigrob fetch
sigrob evaluate --verify live --out out --expect results     # Windows
sigrob evaluate --out out --expect results                   # any platform, models only
```

`--expect results` fails unless the output is byte-identical to the committed files. The Linux
run reproduces `summary.json` and `rules.csv` exactly; only `live_verification.json` needs
Windows.

### Denominators

| Quantity | Rules |
|---|---|
| Rule files in `rules/`, `rules-emerging-threats/`, `rules-threat-hunting/` | 3749 |
| In scope: Windows `process_creation` rules | 1414 |
| Parsed by pySigma and supported by the evaluator | 1414 |
| With SigmaHQ regression samples (149 events, 140 of which fire their rule, as SigmaHQ's expected match counts say) | 134 |
| With at least one event derived from the rule itself | 1346 |
| With no trigger event of either kind (regular expressions and other values the event builder does not handle) | 63 |

Out of scope and not measured: the 2335 rule files for other log sources, and the `deprecated/`,
`unsupported/` and `rules-placeholder/` directories.

A rule is counted as *applicable* for a class when the class produces a verified variant for at
least one of its trigger events. "All triggers" means the rule goes silent on every applicable
trigger event, "some" on at least one but not all.

### Input 1: SigmaHQ regression samples (independent of this tool)

134 rules, 140 trigger events. These are logs of real executions recorded by SigmaHQ
contributors. 58 of the 134 rules have no applicable argument-level variant: the sample has no
arguments (18 events), the program is `cmd.exe` (8), or a published test found the program
rejects quote insertion (32).

| Class | Tier | Applicable rules | Evaded (all triggers) | Evaded (some) | % of applicable | % of 1414 in scope |
|---|---|---|---|---|---|---|
| quote-insert | argv-verified | 72 | 61 | 1 | 86.1% | 4.4% |
| quote-wrap | argv-verified | 72 | 35 | 0 | 48.6% | 2.5% |
| space-pad | argv-verified | 76 | 2 | 0 | 2.6% | 0.1% |
| tab-separator | argv-verified | 76 | 35 | 0 | 46.1% | 2.5% |
| cmd-caret | cmd-verified | 7 | 6 | 0 | 85.7% | 0.4% |
| cmd-envvar | cmd-verified | 1 | 0 | 0 | 0.0% | 0.0% |
| option-char | unverified | 70 | 21 | 0 | 30.0% | 1.5% |
| case-swap | unverified | 106 | 1 | 0 | 0.9% | 0.1% |

Any argv-verified class: 62 of 76 applicable rules (81.6%). 14 rules survive all four.

Restricted to programs with published per-binary evidence that quote insertion is accepted:

| Class | Applicable rules | Evaded (all triggers) | % of applicable |
|---|---|---|---|
| quote-insert | 37 | 35 | 94.6% |
| quote-wrap | 37 | 24 | 64.9% |
| space-pad | 38 | 1 | 2.6% |
| tab-separator | 38 | 24 | 63.2% |

### Input 2: events derived from the rule itself (biased)

For rules without samples the tool builds the smallest event that satisfies the rule from the
rule's own strings (up to four per rule, one per alternative). **This input is biased and the
bias runs toward evasion**: the command line consists of exactly the substrings the rule looks
for, so there is nothing else in it that could keep the rule firing, and the "command" is not
something anyone ran. It answers "what happens when the rule's own keywords are rewritten", on
1346 rules instead of 134.

| Class | Tier | Applicable rules | Evaded (all triggers) | Evaded (some) | % of applicable | % of 1414 in scope |
|---|---|---|---|---|---|---|
| quote-insert | argv-verified | 947 | 944 | 1 | 99.8% | 66.8% |
| quote-wrap | argv-verified | 941 | 457 | 75 | 56.5% | 37.6% |
| space-pad | argv-verified | 962 | 129 | 59 | 19.5% | 13.3% |
| tab-separator | argv-verified | 962 | 415 | 69 | 50.3% | 34.2% |
| cmd-caret | cmd-verified | 8 | 8 | 0 | 100.0% | 0.6% |
| cmd-envvar | cmd-verified | 0 | 0 | 0 | n/a | 0.0% |
| option-char | unverified | 429 | 341 | 1 | 79.7% | 24.2% |
| case-swap | unverified | 964 | 0 | 0 | 0.0% | 0.0% |

Any argv-verified class: 947 of 962 applicable rules (98.4%). 384 of the 1346 rules are not
applicable, mostly because the first way to trigger them does not involve a command line at all
(image name, parent image, file metadata): those rules cannot be affected by these classes.

How far the bias goes can be measured on the rules that have both inputs:

| Class | Rules compared | Same verdict on both inputs |
|---|---|---|
| quote-insert | 69 | 62 |
| quote-wrap | 69 | 64 |
| space-pad | 73 | 68 |
| tab-separator | 73 | 65 |
| option-char | 35 | 33 |
| case-swap | 101 | 100 |

### Reading the results

- **Quote insertion is close to a universal bypass of keyword matching** wherever the program
  uses standard argument parsing. The 10 applicable rules that survive it on real samples do so
  because they also anchor on `Image`, `OriginalFileName` or parent process, or because their
  keywords sit inside an already quoted argument, which this tool deliberately does not rewrite.
  The figure is therefore a lower bound for this class.
- **Doubling spaces does almost nothing** on real samples (2 of 76). Most SigmaHQ rules already
  avoid values that span two arguments. This is the unfavourable result for the "rules are
  fragile" story and it is the one with the largest denominator.
- **Tabs and wrapping quotes break about half**, because many values include a leading or
  trailing space (`' /transfer '`) as a cheap word boundary.
- **Case does not matter**, as it should not: Sigma compares case-insensitively. The single rule
  evaded by `case-swap` uses a deliberately case-sensitive regular expression to tell curl's `-H`
  from `-h`, which is also a good illustration of why that class is unverified: the two options
  mean different things.
- **`cmd-envvar` has one applicable sample** and it was not evaded. That is not evidence of
  robustness, only of a class that rarely applies under the conservative conditions used here.

### Mitigation, measured

Rewriting the logged command line from its parsed arguments (one space between arguments, quotes
only where needed) maps every argv-verified variant back to the same string as the original. If
the rule still fires on that normalised original, all four classes are neutralised for it.

- Regression samples: 139 of 140 rule/event pairs still fire after normalisation. The one lost
  detection is a rule that looks for a literal `"Everyone"` including the quotes.
- Derived events: 2544 of 3027 pairs still fire. The 483 losses are inflated by the input:
  derived command lines end exactly where the rule's last keyword ends, so values with a trailing
  space lose their match. Do not read this as the cost on real telemetry.

**False-positive cost is not measured.** There is no benign telemetry in this project, so nothing
here says how normalisation or looser values would change alert volume. Normalisation is also
only correct for programs that use standard argument parsing.

Per rule, `sigrob report --rule <id>` prints the outcome for each class and a short hardening
note. `results/rules.csv` has one row per rule and input, with title, author and link.

## Is the evaluator right?

A wrong evaluator would invalidate everything above, so it is checked three ways:

1. Rule parsing, modifiers and conditions are pySigma's, not this project's.
2. SigmaHQ states how many times each regression sample must fire its rule. The evaluator
   reproduces that count for all 134 rules.
3. Every verdict used in the evaluation, plus every rule against every regression event, is
   recomputed through an independent path: pySigma's SQLite backend turns the rule into SQL and
   SQLite decides. `sigrob crosscheck`: 1412 rules compared (2 cannot be converted or run by the
   backend), 228397 verdicts, 7 disagreements. All 7 are non-ASCII letters under `case-swap`,
   where SQLite's `LIKE` folds case for ASCII only. None involves a verified tier.

## How this relates to prior work

Short version: the phenomenon and the techniques are not new. The combination of machine-checked
equivalence, the current corpus and a per-class breakdown is. Details and sources in
[docs/prior-work.md](docs/prior-work.md).

| Work | What it did | What this project adds or does not |
|---|---|---|
| Uetz et al., "You Cannot Escape Me", USENIX Security 2024 | Manually analysed the 292 Sigma process-creation rules of February 2021: 110 fully and 19 partially evadable, with 512 hand-written evasions tried on a Windows 10 system | Same question, automated, on 1414 rules of 2026, per class. Does not cover their substitution, omission, reordering and recoding types, which need knowledge of each program |
| Beukema, "Windows Command-Line Obfuscation" (2021) and ArgFuscator (2025) | Established per program which obfuscations work by running the programs (68 executables in ArgFuscator) | Uses the same techniques but measures the detection side. Verifies the parser, not each program, and uses the 2021 table as per-program evidence |
| Bohannon, Invoke-DOSfuscation (2018) | cmd.exe obfuscation generator and detection harness | Only the two simplest cmd.exe techniques, limited to payloads without metacharacters |
| SigmaMutant (2026) | Mutation testing of Sigma rules, plus a `gap` mode that varies events (whitespace, image case) and states that it does not establish equivalence | Overlaps on whitespace. Adds verified equivalence and corpus-wide rates |
| Detection Under Load (2026) | 80 Sigma rules against seven recorded LSASS dumping implementations, with renamed and relocated artefacts | Different axis: artefact renaming on one technique, not command-line syntax on the whole category |

## Running it

Requires Python 3.11 or newer.

```
python -m venv .venv
.venv\Scripts\activate            # Windows.  Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

sigrob fetch                      # download and verify the pinned corpus (about 10 MB)
sigrob evaluate --out out         # full evaluation, parser models
sigrob evaluate --verify live --out out      # Windows: also the real parsers
sigrob report --results results   # tables of the committed reference run
sigrob report --results results --rule 7dbbcac2-57a0-45ac-b306-ff30a8bd2981
sigrob variants "tool.exe export /format:csv C:\Temp\out.csv" --image C:\Tools\tool.exe
sigrob crosscheck --out out       # evaluator against the SQLite backend
pytest                            # 75 tests on Windows, 65 on Linux (10 need Windows)
```

With Docker (Linux, parser models only):

```
docker build -t sigrob .
docker run --rm sigrob
```

## CI

`.github/workflows/ci.yml` defines two jobs. The Linux job (Python 3.11 and 3.12) runs lint,
types, tests and the evaluation with `--expect results`. The Windows job runs the same tests
including those that query the real parsers, and the evaluation with `--verify live`.

This repository has not been pushed, so **the workflow has never run on GitHub and no green
badge is claimed**. What was verified locally:

- Windows 11: lint, types, 75 tests, live evaluation.
- Linux: the steps of the Linux job in clean `python:3.12-slim` and `python:3.11-slim`
  containers via `scripts/ci-linux.sh` (fresh download of the corpus, 65 tests passed, 10
  Windows-only tests skipped, results reproduced byte for byte).
- Not verified: the workflow file itself on GitHub runners, and the Windows job on
  `windows-latest`.

## Limits

- Windows process-creation rules only. Linux and macOS rules need their own parsers.
- One variant per class at full strength. A rule that survives may still fall to a different
  placement, and combinations of classes are not explored.
- Equivalence is about argument parsing. Program-specific synonyms (option characters,
  abbreviations, alternative encodings, reordering) are where much real evasion happens and are
  outside what this method can verify.
- `argv[0]` is never rewritten.
- Sysmon field names, as in the SigmaHQ samples. Rules are evaluated in memory, not in a SIEM,
  so backend-specific behaviour (tokenisation, field normalisation) is not modelled.
- A rule that stops firing here is fragile to this class. It may still be the right rule to
  ship: looser values cost false positives, which this project cannot measure.

More in [docs/design.md](docs/design.md).

## Scope and safe use

This is a defensive measurement tool. It does not execute, download or generate working attack
tooling: it rewrites strings and asks Windows how it would split them, using inert placeholder
text. The rewrites it applies are the publicly documented ones cited above. Use the per-rule
output to harden detections.

## License and attribution

Code: [MIT](LICENSE), Jaime Villar Rasero.

SigmaHQ rules are licensed under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License). This
repository does not redistribute them: they are downloaded from
[SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) at the pinned commit. `results/rules.csv` lists
rule identifiers and titles together with each rule's author and a link to the rule at that
commit.
