# permspolicy 1.0.0 certification report

Reviewed revision: `aee0f5f23acee9f02797816252ace535322f55cb`. This report is not shipped in either distribution.

## Final scorecard

| Item | Result | Evidence |
| --- | --- | --- |
| 1 | PASS | Compared the installed 0.2.0 API with 1.0.0: 16 exports and 11 inspected signatures are unchanged. Release notes record diagnostic and CLI changes. |
| 2 | PASS | The public export list and API table agree. All names resolve from `permspolicy`. |
| 3 | PASS | Verified eleven object doctests, the README examples, and the guide's catalogue and syntax examples. |
| 4 | PASS | Strict mypy passed on 30 source and test files; the wheel ships `py.typed`. |
| 5 | PASS | Typed, bounded validation diagnostics. Output and diagnostics are not redirected if a stream fails; the command does not echo invalid arguments. |
| 6 | PASS | Contracts cover typed header and attribute representations, conversion, unknown names, CLI statuses and caller-owned streams. |
| 7 | PASS | Verified 20 upstream files by hash and size. The four W3C catalogue categories matched; 360 independent synthetic conversions checked syntax without evaluating effective browser policy. |
| 8 | PASS | Separate external clean installation and upgrade from the actual PyPI 0.2.0, using the exact wheel and both CLI entry points. Also checked the upgrade on Windows 3.13.17. |
| 9 | PASS | Seeded model and parser properties, bounded diagnostics, Windows and Ubuntu closed streams, and Ubuntu unavailable descriptors and full output. |
| 10 | PASS | Eight native Windows interpreters and Ubuntu 3.14.4 verified; optional installation and POSIX checks accounted for separately. |
| 11 | PASS | Both archives passed strict Twine. README examples, transcript and project links were checked. |
| 12 | PASS | Dated 1.0.0 changelog documents bounded errors, the pinned catalogue and CLI exit status. |
| 13 | PASS | Stable classifier, supported Python classifiers, MIT license, project URLs, and no runtime dependencies. |
| 14 | PASS | Verified all 19 wheel entries and 45 sdist members, both metadata records, RECORD, the license and the typing marker. Windows line endings were the only Git comparison differences. |
| 15 | PASS | Ruff format and lint, strict mypy and pytest passed. |
| 16 | PASS | A separate reviewer confirmed the archive hashes, official pins, exact suite records, both mutation rounds and all five final verdicts. |
| 17 | Ready | The release branch derives from main. The merge and official registry check are recorded separately. |
| 18 | PASS | All 18 author mutations and all 17 independent mutations were detected. |
| 19 | PASS | Five independent reviewers converged on the final candidate. |

## Full-suite results

| CPython | Passed | Skipped |
| --- | ---: | ---: |
| Windows 3.10.19 | 331 | 27 |
| Windows 3.11.9 | 331 | 27 |
| Windows 3.11.11 (Blender) | 331 | 27 |
| Windows 3.12.12 | 331 | 27 |
| Windows 3.13.2 | 331 | 27 |
| Windows 3.13.17 | 331 | 27 |
| Windows 3.14.2 | 331 | 27 |
| Windows 3.14.2t (GIL disabled) | 331 | 27 |
| Ubuntu 3.14.4 (WSL) | 358 | 0 |

Windows omitted 26 POSIX cases and one opt-in installation test. With the installation test enabled, 332 tests passed on Windows with 26 POSIX skips. The full Ubuntu suite included all 26 and the installation test.

## Distribution

- Wheel SHA-256: `170608f8e9e2c65bfe0b04835413f98d53e37151c2eeacd3d6c33bdcc17e1f48`.
- Sdist SHA-256: `cd0599130c7cf0347f57d919a915759639a1b4caad0c23ec3fd4b57367ebe234`.

## Independent reviews

- A, Public API and docs: 16 exports, 11 inspected signatures, examples, compatibility with 0.2.0 and fixed help and usage statuses.
- B, References: all 20 pins, four catalogue groups and 360 fictional syntax round trips, without applying policies.
- C, Robustness: bounded diagnostics, retained caller streams, both buffering modes and real stream failures on Windows and Ubuntu.
- D, Distribution: archive inventory, Git and RECORD checks, genuine PyPI upgrade, fresh install and both entry points.
- E, Mutation: seventeen explicit failing assertions. The same 24 nominal tests passed before and after the mutations.

## Independent mutation evidence

| Isolated change | First failing check |
| --- | --- |
| a comma loses its canonical following space | `tests/test_build.py::test_features_are_joined_in_order` |
| independent labels are emitted in reverse order | `tests/test_build.py::test_features_are_joined_in_order` |
| inner-list columns use two spaces instead of one | `tests/test_build.py::test_self_and_an_origin` |
| mapping iteration sorts labels instead of preserving insertion | `tests/test_model.py::test_a_policy_converts_entries_and_keeps_order` |
| syntax offset is one character ahead | `tests/test_contract.py::test_the_error_is_a_value_error_with_an_offset` |
| a synthetic label is added to the JSON diagnostic list | `tests/test_cli.py::test_check_exits_one_on_unknown_features` |
| a successful conversion exits with failure | `tests/test_cli.py::test_conversions` |
| invalid local text returns the usage status | `tests/test_cli.py::test_invalid_values_exit_one_with_a_message[args0]` |
| a usage error returns the invalid-text status | `tests/test_cli.py::test_conflicting_options_are_a_usage_error[args0]` |
| the fixed usage diagnostic label changes | `tests/test_cli_streams.py::test_bad_argument_is_not_copied_into_diagnostics[False]` |
| the fixed lint diagnostic label changes | `tests/test_cli.py::test_check_exits_one_on_unknown_features` |
| only the failed-output diagnostic wording changes | `tests/test_cli_streams.py::test_help_on_closed_caller_stdout_is_an_io_error` |
| header conversion drops its terminal newline | `tests/test_cli.py::test_conversions` |
| attribute conversion drops its terminal newline | `tests/test_cli.py::test_value_from_standard_input` |
| lint metadata disappears from the export list | `tests/test_contract.py::test_all_lists_exactly_the_public_api` |
| package metadata loses the patch component | `tests/test_contract.py::test_version_is_a_three_part_string` |
| unknown diagnostic labels are alphabetized instead of retaining order | `tests/test_model.py::test_unknown_lists_names_outside_the_features_list` |