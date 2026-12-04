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