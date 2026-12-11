# Submission verification

Recorded from the operator's terminal output on December 11, 2026.

| Check | Result |
|---|---|
| Fedora backend suite | 556 passed, 1 skipped, 2 warnings (236.44 s) |
| Previously skipped browser test, separate run with Chromium on PATH | 1 passed, 2 warnings (1.88 s) |
| Distinct tests across these runs | 557 passed, no failures |
| Unified release targeted rerun | 5 passed, including native upload-to-graph (6.23 s) |
| Docker service | Running and healthy; 127.0.0.1:8000 published |
| Featured endpoint | Returned five guided examples, graph digest, project ID and seven-file source snapshot metadata |
| Docker targeted tests | 9 passed, 3 warnings (12.42 s) |

The targeted test sets overlap with the full suite. The Docker health check requires featured demo status READY. Warnings were dependency deprecations and the non-root test runner's inability to write pytest cache. The browser test uses substituted persistence and a test provider. The operator subsequently confirmed the same featured project ID and graph digest after restart, and retrieved the earlier imported project successfully. These results refer to the full working checkout. The cleaned public snapshot requires its own focused Docker verification and fresh-checkout test. Final live AI remains unverified.

## Selected Python MVC regression

On a previously exposed source-reviewed 35-case regression, the unified release recovered 12 true positives, 15 true negatives, 8 false negatives and 0 false positives. Classification accuracy: 27/35 (77.14%); recall: 12/20 (60%); precision: 12/12 (100% within this sample only); F1: 75%. The set includes static and possible scopes; these results are not a universal accuracy estimate. The guided authored demo is a functional example, not independent accuracy evidence. Test pass counts measure expected behavior in the test suite, not real-world dependency discovery accuracy.
