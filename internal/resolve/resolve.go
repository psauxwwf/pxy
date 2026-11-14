// Package resolve implements the standalone proxyresolv DNS-over-TCP helper.
package resolve

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/haad/proxychains/internal/chain"
	"github.com/haad/proxychains/internal/config"
)

// Lookup returns real A records, unlike the broker's synthetic DNS addresses.
// Every DNS transport connection goes through the configured proxy chain.
func Lookup(ctx context.Context, c config.Config, name, server string) ([]net.IP, error) {
	if server == "" {
		server = "208.67.222.222"
	}
	host, port := server, 53
	if strings.Contains(server, ":") {
		var ps string
		var err error
		host, ps, err = net.SplitHostPort(server)
		if err != nil {
			return nil, err
		}
		port, err = strconv.Atoi(ps)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid DNS server port")
		}
	}
	if net.ParseIP(host).To4() == nil {
		return nil, fmt.Errorf("PROXY_DNS_SERVER must be numeric IPv4, optionally with :port")
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return chain.Dial(ctx, c, host, port)
	}}
	return resolver.LookupIP(ctx, "ip4", name)
}
