package osv

import (
	"context"
	stdjson "encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	attestation_vuln "github.com/guacsec/guac/pkg/certifier/attestation/vuln"
	"github.com/guacsec/guac/pkg/logging"
	"github.com/stretchr/testify/require"
)

type namespaceReviewTransport func(*http.Request) (*http.Response, error)

func (f namespaceReviewTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestReviewEvaluateOSVNamespace(t *testing.T) {
	tests := []struct {
		name, query, ecosystem, packageName, advisoryPURL, version string
	}{
		{"scoped npm without advisory purl", "pkg:npm/%40review/example@1.2.3", "npm", "@review/example", "", "1.2.3"},
		{"Go module without advisory purl", "pkg:golang/example.com/review/module@v1.2.3", "Go", "example.com/review/module", "", "v1.2.3"},
		{"scoped npm with advisory purl", "pkg:npm/%40review/example@1.2.3", "npm", "@review/example", "pkg:npm/%40review/example", "1.2.3"},
		{"Go module with advisory purl", "pkg:golang/example.com/review/module@v1.2.3", "Go", "example.com/review/module", "pkg:golang/example.com/review/module", "v1.2.3"},
		{"unscoped npm", "pkg:npm/example@1.2.3", "npm", "example", "", "1.2.3"},
		{"Maven namespace", "pkg:maven/com.example/module@1.2.3", "Maven", "com.example:module", "", "1.2.3"},
		{"Alpine distro", "pkg:apk/alpine/busybox@1.36.1-r19?distro=alpine-3.19", "Alpine:v3.19", "busybox", "", "1.36.1-r19"},
	}
	for _, tt := range tests {
		for _, metadata := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/metadata=%v", tt.name, metadata), func(t *testing.T) {
				const id = "x_REVIEW-001"
				pkg := map[string]any{"ecosystem": tt.ecosystem, "name": tt.packageName}
				if tt.advisoryPURL != "" {
					pkg["purl"] = tt.advisoryPURL
				}
				advisory, err := stdjson.Marshal(map[string]any{
					"schema_version": "1.6.0", "id": id, "modified": "2026-12-01T00:00:00Z",
					"affected": []any{map[string]any{"package": pkg, "versions": []string{tt.version}}},
				})
				require.NoError(t, err)
				var batchCalls, advisoryCalls atomic.Int32
				client := &http.Client{Transport: namespaceReviewTransport(func(r *http.Request) (*http.Response, error) {
					var body string
					switch r.URL.Path {
					case "/v1/querybatch":
						batchCalls.Add(1)
						body = `{"results":[{"vulns":[{"id":"x_REVIEW-001","modified":"2026-12-01T00:00:00Z"}]}]}`
					case "/v1/vulns/" + id:
						advisoryCalls.Add(1)
						body = string(advisory)
					default:
						return nil, fmt.Errorf("unexpected synthetic request: %s", r.URL.Path)
					}
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				})}
				ctx := logging.WithLogger(context.Background())
				docs, err := EvaluateOSVResponse(ctx, client, []string{tt.query}, nil, metadata)
				require.NoError(t, err)
				require.EqualValues(t, 1, batchCalls.Load())
				require.Len(t, docs, 1)
				var statement attestation_vuln.VulnerabilityStatement
				require.NoError(t, stdjson.Unmarshal(docs[0].Blob, &statement))
				t.Logf("metadata=%v batch_calls=%d advisory_calls=%d results=%v", metadata, batchCalls.Load(), advisoryCalls.Load(), statement.Predicate.Scanner.Result)
				require.Len(t, statement.Predicate.Scanner.Result, 1, "matching advisory must survive in the emitted attestation")
				require.Equal(t, id, statement.Predicate.Scanner.Result[0].Id)
			})
		}
	}
}
