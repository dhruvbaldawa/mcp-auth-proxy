// ABOUTME: Keeps the README's "Errors, logs and limits" section in step with the
// ABOUTME: code: every logged decision value and every request/response limit.

package proxy

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// readmePath is the repository README, relative to this package.
const readmePath = "../../README.md"

// TestReadmeListsEveryDecision: each decision value this package can log
// appears, backticked, in the README.
func TestReadmeListsEveryDecision(t *testing.T) {
	readme := readFile(t, readmePath)
	decisions := loggedDecisions(t, ".")
	if len(decisions) < 20 {
		t.Fatalf("found only %d decisions (%v); the source scan is broken", len(decisions), decisions)
	}
	t.Logf("%d decisions: %v", len(decisions), decisions)
	for _, d := range decisions {
		if !strings.Contains(readme, "`"+d+"`") {
			t.Errorf("README does not document decision %q", d)
		}
	}
}

// TestReadmeStatesLimits: the README states the limits the code enforces and
// the rule that a running proxy must be stopped before re-consent.
func TestReadmeStatesLimits(t *testing.T) {
	readme := readFile(t, readmePath)
	for _, want := range []string{
		fmt.Sprintf("request bodies up to %d MiB", MaxBody>>20),
		fmt.Sprintf("%d concurrent requests", DefaultMaxConcurrent),
		fmt.Sprintf("SSE events up to %d MiB", MaxResponse>>20),
		fmt.Sprintf("sends nothing for %d minutes", int(DefaultStreamIdle.Minutes())),
		"stop the proxy **before** re-consenting",
	} {
		if !strings.Contains(strings.Join(strings.Fields(readme), " "), want) {
			t.Errorf("README does not say %q", want)
		}
	}
}

// loggedDecisions returns the sorted decision values set in dir's non-test Go
// files: the second field of failure{} literals, decision* string constants
// and string literals assigned to a .decision field.
func loggedDecisions(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	add := func(e ast.Expr) {
		if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if v, err := strconv.Unquote(lit.Value); err == nil && v != "" {
				seen[v] = true
			}
		}
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "failure" && len(n.Elts) >= 2 {
					add(n.Elts[1])
				}
			case *ast.ValueSpec:
				for i, id := range n.Names {
					if strings.HasPrefix(id.Name, "decision") && i < len(n.Values) {
						add(n.Values[i])
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "decision" && i < len(n.Rhs) {
						add(n.Rhs[i])
					}
				}
			}
			return true
		})
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// readFile returns the file at path as a string.
func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
