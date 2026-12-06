# Testing access rules with positive and negative controls

Can the test suite catch access failures while also allowing legitimate requests?

## Run the check

Use the repository's setup instructions to install its dependencies, then run from the repository root.

```sh
python -m authz_tests.runner --check --json > authorization.json
```

## Read the result

The command exits with status 1 if the fixed API fails, the deny-all API passes, or the vulnerable API stops exposing every seeded flaw. Inspect results by route and role to locate regressions. Run this command in CI when changing access policies.

## Record the experiment

Keep the commit ID, Python version, dependency versions, command, input data source, and output together. Record failed runs too. Report measured results with their test conditions.

## Explain the work

Be ready to explain the research question, the implementation you worked on, one failure caught by a test, and what the evidence cannot establish.

## Limits

The checks cover sample routes and known flaws. A passing result does not prove that an unrelated API is secure.
