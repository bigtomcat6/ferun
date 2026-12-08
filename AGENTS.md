# Ferun agent notes

## Landing pull requests

`main` is squash-only and requires a pull request. The queue accepts only
same-repository pull requests. Once the `main` ruleset requires the `mergespan`
check, land changes through the MergeSpan merge queue:

1. Open the pull request against `main` and wait for its own `verify` workflow
   (all filesystem jobs) to pass.
2. Finish every push, then add the `queue` label (or comment `@mergespan queue`).
   `urgent` moves the pull request to the front; use it only when asked.
3. Wait until MergeSpan squash-merges the pull request.

Never run `gh pr merge` or enable auto-merge on a same-repository pull request.
MergeSpan verifies the latest `main` plus the pull request on a
`mergespan/queue/<n>` branch. The required candidate check is the one in the
active `main` ruleset (`verify-linux-xfs` at onboarding). This repository has no
`.github/mergespan.toml`; the queue infers that check, so keep the ruleset and
the verification workflow in sync.

A push to a queued pull request takes it out of the queue. If MergeSpan removes
the label, read its newest `mergespan[bot]` comment, fix the named failure, wait
for green, and add the label again. Fork pull requests are not queued.

The `mergespan-pr` and `mergespan-usage` skills are authoritative when the
harness provides them; this section is the fallback.

## Hosted command-output parsers

Every parser that consumes stdout, stderr, or another external command artifact
(production code or shared test support) must have a test fed by a **genuine sample** captured from the real host or hosted runner that produced it. Store
the capture under `tests/fixtures/hosted-output/` with provenance (exact
command, runner, run/artifact, and content hash). Do not hand-write, normalize,
or edit the sample bytes; select sections in test code instead. A parser
comparison failure must print the **observed output** (or the observed
line/value) and the expected value. If a required platform sample is missing,
add or extend a read-only hosted sample collector; never fabricate output and
never run `ferun install`, `ferun seed`, `ferun maintain`, `--apply`, or a
scheduler to obtain a sample. Never redistribute a captured stream that
contains host-inherited environment, credentials, or a live launchd print
environment; withhold the stream and record its ID and reason in the manifest.
The `static-output-fixtures` and `static-output-parsers-macos` verify jobs,
`.github/scripts/run-hosted-output-parser-tests.sh`, and
`cargo test --locked --test hosted_output_contract` enforce this contract.
Fixtures are pinned as non-text in `.gitattributes`.

For the PR #5 experiment harness the equivalent sample root is
`tools/experiment/tests/fixtures/hosted-raw/` and the replay suite is
`tools/experiment/tests/test_scenario_one_hosted_replay.py`; its
`HOSTED-REPLAY.md` is the parser/gap inventory for that slice.
