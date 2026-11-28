package storage

import (
	"errors"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
)

// BundleParts validates the manifest and returns each content hash once.
func BundleParts(body []byte) (map[protocol.Hash]struct{}, error) {
	var root *protocol.Node
	if err := cbor.Unmarshal(body, &root); err != nil {
		return nil, err
	}
	parts := make(map[protocol.Hash]struct{})
	nodes := []*protocol.Node{root}
	for len(nodes) > 0 {
		n := nodes[len(nodes)-1]
		nodes = nodes[:len(nodes)-1]
		if n == nil {
			return nil, errors.New("null bundle node")
		}
		if n.Hash != nil {
			parts[*n.Hash] = struct{}{}
		}
		for _, child := range n.Children {
			nodes = append(nodes, child)
		}
	}
	return parts, nil
}
