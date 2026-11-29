package dns

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestPoolLookupPTRNoHealthyMember covers #466: when every pool member has
// been flagged, a PTR lookup fails with that reason instead of sending
// anything.
func TestPoolLookupPTRNoHealthyMember(t *testing.T) {
	p := NewPool([]string{"127.0.0.1:1", "127.0.0.1:2"}, time.Second)
	for _, m := range p.members {
		m.stats.Flagged = true
	}
	names, err := p.LookupPTR(context.Background(), Lookup{Timeout: time.Second}, "192.0.2.10")
	if err == nil || !strings.Contains(err.Error(), "no healthy resolver in the pool") || names != nil {
		t.Errorf("names %v, err %v; want the no-healthy-resolver error", names, err)
	}
}
