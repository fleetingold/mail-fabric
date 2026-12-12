// Node<->Go evaluator parity: replay the shared vector file that the Node
// reference produced (packages/core/conformance/policy-parity/vectors.json).
// Both implementations run the same file, so a semantic drift fails on both
// sides instead of only in prose.

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

type parityVector struct {
	Name     string         `json:"name"`
	Envelope map[string]any `json:"envelope"`
	Context  map[string]any `json:"context"`
	Expected struct {
		Decision   string         `json:"decision"`
		Allowed    bool           `json:"allowed"`
		Code       any            `json:"code"`
		Retryable  bool           `json:"retryable"`
		Reason     any            `json:"reason"`
		Checks     map[string]any `json:"checks"`
		AuditKinds []string       `json:"audit_kinds"`
	} `json:"expected"`
}

type parityFile struct {
	Format  string         `json:"format"`
	Vectors []parityVector `json:"vectors"`
}

func parityPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test source file")
	}
	// .../packages/core/impl/go/internal/policy/parity_test.go -> repo root.
	root := filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "..", "..")
	return filepath.Join(root, "packages", "core", "conformance", "policy-parity", "vectors.json")
}

func TestNodeGoPolicyParityVectors(t *testing.T) {
	raw, err := os.ReadFile(parityPath(t))
	if err != nil {
		t.Fatalf("read parity vectors: %v", err)
	}
	var file parityFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse parity vectors: %v", err)
	}
	if file.Format != "mf-policy-parity/1" || len(file.Vectors) < 20 {
		t.Fatalf("unexpected parity file format/coverage: %q %d vectors", file.Format, len(file.Vectors))
	}
	for _, vector := range file.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]any{
				"envelope": vector.Envelope,
				"context":  vector.Context,
			})
			if err != nil {
				t.Fatalf("marshal payload: %v", err)
			}
			result, err := Evaluate(payload)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			decision, ok := result.(map[string]any)
			if !ok {
				t.Fatalf("decision is not an object: %T", result)
			}
			actual := struct {
				Decision   string
				Allowed    bool
				Code       any
				Retryable  bool
				Reason     any
				Checks     map[string]any
				AuditKinds []string
			}{
				Decision:   valueString(decision["decision"]),
				Allowed:    valueBool(decision["allowed"]),
				Code:       decision["code"],
				Retryable:  valueBool(decision["retryable"]),
				Reason:     detailReason(decision),
				Checks:     valueMap(decision["checks"]),
				AuditKinds: auditKinds(decision["audit"]),
			}
			expected := struct {
				Decision   string
				Allowed    bool
				Code       any
				Retryable  bool
				Reason     any
				Checks     map[string]any
				AuditKinds []string
			}{
				Decision:   vector.Expected.Decision,
				Allowed:    vector.Expected.Allowed,
				Code:       vector.Expected.Code,
				Retryable:  vector.Expected.Retryable,
				Reason:     vector.Expected.Reason,
				Checks:     vector.Expected.Checks,
				AuditKinds: vector.Expected.AuditKinds,
			}
			if !reflect.DeepEqual(actual, expected) {
				t.Fatalf("Go decision differs from the Node reference\n actual: %#v\nexpected: %#v", actual, expected)
			}
		})
	}
}

func valueString(value any) string {
	text, _ := value.(string)
	return text
}

func valueBool(value any) bool {
	flag, _ := value.(bool)
	return flag
}

func valueMap(value any) map[string]any {
	object, _ := value.(map[string]any)
	return object
}

func detailReason(decision map[string]any) any {
	detail, ok := decision["detail"].(map[string]any)
	if !ok {
		return nil
	}
	return detail["reason"]
}

func auditKinds(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	kinds := make([]string, 0, len(items))
	for _, item := range items {
		record, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if kind, ok := record["kind"].(string); ok {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}
