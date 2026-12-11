package collectors

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoActiveNetworkPrimitives is a tripwire for the passive-only rule: no
// non-test source file may use raw sockets or DNS resolution APIs.
func TestNoActiveNetworkPrimitives(t *testing.T) {
	forbidden := []string{"net.Dial", "net.Lookup", "net.Resolver", "net.Listen", "DialContext", "net.ResolveIPAddr", "\"syscall\"", "x/net/"}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for _, f := range forbidden {
			if strings.Contains(string(b), f) {
				t.Errorf("%s uses forbidden active-network primitive %q", path, f)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
