# Prior work

Every source below was read at the linked location in December 2026. Numbers are quoted from
the source, not from memory.

## Evasion of Sigma rules

**Uetz, Herzog, Hackländer, Schwarz, Henze. "You Cannot Escape Me: Detecting Evasions of SIEM
Rules in Enterprise Networks." USENIX Security 2024.**
<https://www.usenix.org/conference/usenixsecurity24/presentation/uetz>,
arXiv [2311.10197](https://arxiv.org/abs/2311.10197).

Section 3 analyses all Sigma process-creation rules in the repository on 4 February 2021
(commit `12054544`). Of 292 rules, 110 (38%) could be fully evaded and 19 (7%) partially; for
another 51 an evasion seemed possible but was not confirmed; 12 rules were broken. The authors
re-enacted each rule on a Windows 10 system and searched by hand for command lines that "perform
the exact same action" without matching, ending with 461 matches and 512 evasions. They name
five evasion types: insertion (quotes, spaces), substitution (synonymous characters or
arguments), omission, reordering and recoding. The paper's contribution is AMIDES, a machine
learning system that detects such evasions; the matches and a subset of the evasions are in
<https://github.com/fkie-cad/amides>.

Relation: this is the closest academic work and it asked the same question first. Their method
is manual and executes the commands, which gives stronger per-case evidence and covers evasion
types that need knowledge of the program. This project automates the two types that can be
verified from the parsing mechanism alone (their "insertion" of quotes and spaces), runs them on
the 2026 corpus, which is almost five times larger, and reports per class. It does not reproduce
their substitution, omission, reordering or recoding results. Their headline (almost half of the
rules evadable in 2021) and this project's are not directly comparable: different corpus,
different evasion types, different denominators.

## Command-line obfuscation

**Wietze Beukema. "Windows Command-Line Obfuscation." 2021.**
<https://www.wietzebeukema.nl/blog/windows-command-line-obfuscation>

Defines five ways a program can accept different command lines as the same: option character
substitution, character substitution, character insertion, quote insertion and shorthands. Tests
more than 40 built-in Windows executables by running one command per executable with each
variation and comparing output (Windows 10 2004). The results table is the source of this
project's per-program evidence: quote insertion worked for 31 of the listed executables and did
not for 9 (`cmstp`, `csc`, `curl`, `msiexec`, `robocopy`, `vbc`, `winrm`, `winrs`, `wmic`).
The post also shows a Sigma rule evaded by these techniques and recommends normalising command
lines in the pipeline.

**Wietze Beukema. "Bypassing Detections with Command-Line Obfuscation" and ArgFuscator. 2025.**
<https://www.wietzebeukema.nl/blog/bypassing-detections-with-command-line-obfuscation>,
<https://github.com/wietze/ArgFuscator.net> (GPL-3.0).

Extends the 2021 work to 68 executables with per-executable model files validated on Windows 11
23H2 by generating and executing obfuscated command lines (n=1000 per model). Points out that,
unlike DOSfuscation, this obfuscation reaches the EDR fully obfuscated, and recommends
normalising command lines before detection.

Relation: these are the techniques this project applies. Beukema's work answers "which programs
accept which obfuscation" by execution. This project answers "which rules break" and replaces
per-program execution with a check of the argument parser, which is weaker per program (it does
not prove the program uses the parser) and broader (it applies to any program that does). No
ArgFuscator data is included here because of its license; only facts from the 2021 table are
used, with attribution. The normalisation measurement in the README quantifies Beukema's
recommendation on SigmaHQ samples.

**Daniel Bohannon. Invoke-DOSfuscation. 2018.**
<https://github.com/danielbohannon/Invoke-DOSfuscation> (Apache-2.0).

"Cmd.exe Command Obfuscation Generator & Detection Test Harness." Far broader than the two
cmd.exe classes here (carets and default-valued variables), which were chosen because they can be
verified on the real cmd.exe without running anything but a probe.

## Rule robustness and testing

**MITRE Center for Threat-Informed Defense. Summiting the Pyramid.**
<https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/>

"A research project focused on engineering cyber analytics to make adversary evasion more
difficult", with published material on scoring the robustness of detections. This project is
complementary: an empirical test of one narrow kind of fragility, not a scoring framework.

**SigmaMutant. 2026.** <https://github.com/sneerx/sigmamutant>

Mutation testing for Sigma rules (do the fixtures notice a broken rule?) plus a `gap` mode that
keeps the rule fixed and varies positive events with four operators, including command-line
whitespace and image-path case. Its README is explicit that "the operators do not establish
semantic equivalence" and that its SigmaHQ scan counts mutation sites, not evasion rates.

Relation: overlaps on the whitespace operator and on the idea of varying events. Does not verify
equivalence and does not report corpus-wide rates, which are the two things this project is
about.

**Yasin Dehfouli. Detection Under Load. 2026.**
<https://github.com/YaCnDehfuli/detection-under-load> (MIT).

Runs 80 published Sigma rules against seven recorded LSASS dumping implementations and removes
attacker-controlled artefacts step by step (35 baseline detections, 23 after renaming, 15 after
relocation). A different axis of robustness (names and paths, one technique, recorded telemetry)
from command-line syntax across a whole rule category.

## Specifications used

- Microsoft, "Parsing C command-line arguments":
  <https://learn.microsoft.com/cpp/c-language/parsing-c-command-line-arguments>. The six examples
  of that page are test cases of the UCRT model.
- Microsoft, `CommandLineToArgvW`:
  <https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-commandlinetoargvw>.
- Sigma specification, modifiers appendix (version 2.1.0), for case-insensitive default matching,
  `cased`, `re` and `windash`:
  <https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md>.
- SigmaHQ regression data format:
  <https://github.com/SigmaHQ/sigma/blob/master/regression_data/README.md>.
- Detection Rule License 1.1: <https://github.com/SigmaHQ/Detection-Rule-License>.

## Honest summary

Not new: that Sigma command-line rules can be evaded with quotes and whitespace; the techniques
themselves; the recommendation to normalise.

New here, as far as the search above found: every counted evasion is checked against the real
argument parsers; the measurement covers the current SigmaHQ process-creation rules with
explicit denominators; results are split by transformation class and by kind of evidence; and
the cost of normalisation in lost detections is measured on SigmaHQ's own samples.

Not attempted: program-specific evasions, which earlier work shows are a large part of the
problem, and any claim about false positives.
