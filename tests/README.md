# Tests

Implement tests after issue approval with the strategy in docs/quality/testing.md. The `detection`, `correlation`, `statistical` and `samples` folders come from the imported SIEM. They have not been run in AEGIS yet, so no passing application tests are claimed. The `integration` folder is the AEGIS suite that runs against a disposable stack; start it with `scripts/ci/integration.sh`. Synthetic AEGIS fixtures are in lab/fixtures. Verify JSON schema with a standards-compliant validator once dependency is approved.
