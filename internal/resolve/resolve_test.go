package resolve

import (
	"context"
	"testing"

	"github.com/haad/proxychains/internal/config"
)

func TestInvalidServer(t *testing.T) {
	for _, server := range []string{"localhost", "8.8.8.8:0", "8.8.8.8:53junk", "8.8.8.8:65536", "::1"} {
		if _, err := Lookup(context.Background(), config.Defaults(), "foo.invalid", server); err == nil {
			t.Errorf("accepted %s", server)
		}
	}
}
