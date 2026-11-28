package main

import (
	"testing"

	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/model"
)

func TestPreviewOwnership(t *testing.T) {
	domain := model.Domain{SiteID: 37, Bundle: new(protocol.Hash)}
	name := model.PreviewDomain(37, 9)
	for _, tc := range []struct {
		name string
		d    model.Domain
		want bool
	}{
		{name, domain, true},
		{"0" + name, domain, false},
		{model.PreviewDomain(1, 9), domain, false},
		{name + ".other", domain, false},
		{name, model.Domain{SiteID: 37}, false},
	} {
		id, ok := previewUpload(model.DomainKey(tc.name), tc.d)
		if ok != tc.want || (ok && id != 9) {
			t.Errorf("previewUpload(%s) = %d, %t", tc.name, id, ok)
		}
	}
}
