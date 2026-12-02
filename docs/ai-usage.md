# AI usage
## Tools used
- Claude

## What the AI did
- Generated the first draft of the whole project: log generator, parser, window features, rule baseline, Isolation Forest model, report, CLI, tests and documentation.
- Explained how to set up the environment, run the project and push it to GitHub.

## What I did myself
- Set up the Python virtual environment and installed the dependencies.
- Ran the test suite locally (17 passed).
- Ran the analysis and opened report.html to look at the metrics and the ranked alerts.
- Read the code of the modules.
- Changed fail_threshold in securelog/rules.py from 10 to 5 and re-ran the analysis. The rule's precision dropped from 1.0 to 0.8 (one new false positive, FP 0 to 1) while recall stayed at 0.111 (TP stayed 4 of 36). I understood that a lower threshold only adds false alarms here, because 30 of the 36 attack windows are password spraying with a single failure per account, which no per-account failure threshold can catch. Then I restored the original value of 10.
- Created the GitHub repository, pushed the project in several commits, and confirmed that GitHub Actions is green.

## How I checked the output
- Ran the automated tests locally and in GitHub Actions.
- Compared the metrics in my own run with docs/03-data-and-model.md.
- Experimented with the rule threshold and checked that the results changed the way I expected.

## Limits of my understanding
- I am still studying the Isolation Forest internals and the feature code, and I will be able
