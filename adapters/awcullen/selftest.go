// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
)

// selfTest is the offline `test` command: every fixture below dir is built into an
// address space of a server that is not started, and its values are compared.
func selfTest(dir string) int {
	paths, _ := filepath.Glob(filepath.Join(dir, "*", "fixture.json"))
	failures := 0
	for _, path := range paths {
		if err := checkFixture(path); err != nil {
			fmt.Fprintf(os.Stderr, "self-test FAIL %s: %v\n", path, err)
			failures++
		}
	}
	if failures > 0 || len(paths) == 0 {
		fmt.Fprintf(os.Stderr, "self-test: %d of %d fixture(s) failed\n", failures, len(paths))
		return 1
	}
	fmt.Fprintf(os.Stderr, "self-test: OK (%d fixture(s))\n", len(paths))
	return exitOK
}

func checkFixture(path string) error {
	fx, err := loadFixture(path)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "opcua-interop-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	s, space, err := newServer(&serverFlags{advertisedHost: "localhost", bindPort: fx.Endpoint.Port, endpointPath: fx.Endpoint.Path}, fx, dir)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if err := space.build(); err != nil {
		return err
	}
	for i := range fx.Nodes {
		n := &fx.Nodes[i]
		id, err := space.nodeID(n.NodeID)
		if err != nil {
			return err
		}
		if _, ok := space.nm.FindNode(id); !ok {
			return fmt.Errorf("%s was not created", n.NodeID)
		}
		if n.NodeClass != "Variable" {
			continue
		}
		want, err := space.variableValue(n, key(id))
		if err != nil {
			return err
		}
		if node, ok := space.nm.FindVariable(id); !ok || !reflect.DeepEqual(node.Value().Value, want) {
			return fmt.Errorf("%s has another value than the fixture", n.NodeID)
		}
	}
	return nil
}
