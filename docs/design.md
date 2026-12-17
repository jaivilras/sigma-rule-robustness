# Design decisions and limits

## Why equivalence is defined on the argument vector

A process on Windows receives one command-line string. If two strings are split into the same
arguments by the parser the program uses, the program has no way to distinguish them, so its
behaviour is the same by construction. That turns "this variant is still the same attack", which
is a claim about every program, into "these two strings parse to the same list", which is a
claim about two documented parsers and can be tested without running any attack.

The price is scope. Synonyms that only the program knows (`/x` and `-x`, abbreviations, argument
order) change the argument vector and are outside what this definition can certify. They are
either reported in a separate unverified tier or left out.

## Two parsers, two models, one oracle each

The UCRT startup code and `CommandLineToArgvW` are different functions with different handling of
`argv[0]` and of runs of quotes. A variant is accepted only if both give the original's
`argv[1:]`. Each parser has a pure-Python model (`winargs.py`) so that the evaluation runs
anywhere, and a live oracle (`oracle.py`) so that the models are checked instead of trusted:

- `CommandLineToArgvW` is called in process through ctypes.
- The UCRT parser cannot be called directly. A probe process is started with `CreateProcess`
  and reports the `argv` its startup code produced.
- `cmd.exe` is started with a probe as its payload, and the probe reports the raw command line
  it was given.

The Windows tests compare model and oracle on generated inputs. `sigrob evaluate --verify live`
compares them on every variant that enters the results.

## Why the probe only sees skeletons

The first implementation passed the literal command lines to the probe. They are inert there
(arguments of a script that prints them), but a command line full of attack keywords looks like
an attack to endpoint security software, which may block the process or raise an alert. A
measurement tool should not do that to the machine it runs on.

The probe now receives a skeleton: quotes, backslashes, spaces and tabs in place, every other
character replaced by a counter symbol. Three facts together give the same guarantee as before:

1. original and variant are identical once quotes, spaces and tabs are removed (exact string
   comparison);
2. real `CommandLineToArgvW` returns the same arguments for the literal strings (a function
   call, nothing is executed);
3. a real process started with the two skeletons receives the same arguments.

Step 3 relies on the parsers treating all other characters alike. The documentation says so and
`test_real_parsers_treat_all_content_characters_alike` checks it.

## Why the corpus is downloaded, not vendored

SigmaHQ rules are under the Detection Rule License 1.1, which allows redistribution with
attribution. Vendoring 1414 rules and their samples would still mean carrying third-party
content, including sample logs with host and account names, in a repository whose own license
is MIT. Downloading at a pinned commit keeps the licenses separate and the input exact. The
digest covers the content of the files that are read, not the zip container, so it does not
depend on how GitHub packages the archive.

## Why the evaluator sits on pySigma

Writing a Sigma parser is where a home-made evaluator goes wrong (modifier chains, `1 of`,
`windash`, escaping). pySigma does all of it. What remains here is about 200 lines that walk the
condition tree. Its semantics are pinned by unit tests and checked against two independent
references: SigmaHQ's expected match counts and pySigma's SQLite backend.

Known difference with the SQLite backend: its `LIKE` is case-insensitive for ASCII only. This
project folds case for all letters, as a SIEM normally does. The 7 disagreements in the
cross-check are all of this kind.

## Why two inputs

Independent samples exist for 134 of 1414 rules. Reporting only those would leave nine tenths of
the category unmeasured; reporting only rule-derived events would measure the tool against
itself. Both are reported, never added together, and the agreement table shows how far they
diverge where both exist.

Rule-derived events use the first alternatives of a rule, in the order the rule lists them, and
contain nothing but the rule's strings. Regular expressions are not synthesised.

## Why one variant per class

Each class is applied everywhere it can be: every argument, every gap. That makes the class
deterministic and answers "can this class defeat the rule at all" for the common case. It is not
a search: for rules with negated filters a partial rewrite could in principle do better, and
combinations of classes are not tried.

## Conservative choices that lower the evasion numbers

- Arguments that already contain a quote are not rewritten by `quote-insert` or `quote-wrap`.
- No empty quote pair is placed after a backslash.
- `argv[0]` is never touched, although whoever creates a process controls it.
- `cmd.exe` payloads with any metacharacter, inner quotes or variables are skipped.
- `cmd-envvar` only substitutes paths that equal the documented default value of a variable,
  with matching letter case.
- Programs with published evidence against quote insertion are excluded from all four
  argument-level classes, including the whitespace ones.

## What would make the results wrong

- A program that reads its raw command line and is not in the exclusion list. The published
  table used for the list covers about 40 programs and one command each.
- A logging pipeline that already normalises command lines. Then the logged string differs from
  the one assumed here and the fragility does not materialise.
- A backend that matches differently from Sigma's reference semantics (tokenised search, for
  example).
