# OSV namespace compatibility reproduction

This fixture exercises GUAC's actual `EvaluateOSVResponse` and inspects the vulnerability result in the emitted attestation. Its in-memory HTTP transport supplies synthetic batch and hydration responses. It opens no sockets and contacts no live OSV service.

The reviewed proposal is https://github.com/guacsec/guac/pull/3329 at `dff9e0e20cfc825e107893efbf5642047d46f614`. The comparison base is `af8abdb5e1a4823f7c2afa1b5fddcbba7fc2e98f`. Production files were unchanged during these runs.

Copy `namespace_review_test.go` into `pkg/certifier/osv/` in a checkout of either revision and run:

```sh
go test -json ./pkg/certifier/osv -run '^TestReviewEvaluateOSVNamespace$' -count=1
```

With Go 1.27.4 on Windows, all 14 cases pass on the base. On the proposal, the scoped npm and Go-module cases without an advisory PURL fail in both metadata modes: four failures and ten passing controls. The failures show empty scanner results despite a returned advisory with an exact affected-version match. Providing the matching advisory PURL restores the hit. Unscoped npm, Maven and Alpine controls pass.

`results.json` summarizes the observed leaf-test results and records the source revisions and SHA-256 hashes of the fixture and original test logs. Parent-test events are excluded from case counts. The existing proposal test `TestFilterVulnsAffectingPurl` also passes. These synthetic cases do not measure the prevalence of omitted PURLs in live OSV data.
