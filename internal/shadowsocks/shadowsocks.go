// Package shadowsocks wraps established connections in client-side
// Shadowsocks streams. Only AEAD and 2022 ciphers are accepted.
package shadowsocks

import (
	"fmt"
	"net"
	"slices"

	sshadows "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
)

// newMethod builds a client method for a cipher name and password. AEAD
// ciphers derive the key from any non-empty password; 2022 ciphers take a
// base64 PSK of at least the key length, several separated by ":".
func newMethod(method, password string) (sshadows.Method, error) {
	switch {
	case slices.Contains(shadowaead.List, method):
		return shadowaead.New(method, nil, password)
	case slices.Contains(shadowaead_2022.List, method):
		return shadowaead_2022.NewWithPassword(method, password, nil)
	default:
		return nil, fmt.Errorf("unsupported shadowsocks method %q", method)
	}
}

// Validate reports whether method is a supported cipher name and password is
// a usable key for it.
func Validate(method, password string) error {
	if _, err := newMethod(method, password); err != nil {
		return fmt.Errorf("shadowsocks %s: %w", method, err)
	}
	return nil
}

// Wrap writes the Shadowsocks request for host:port over conn and returns
// the encrypted stream under conn's current deadline. A wrong method or
// password is not detected here: the server never answers the request itself.
func Wrap(conn net.Conn, method, password, host string, port int) (net.Conn, error) {
	m, err := newMethod(method, password)
	if err != nil {
		return nil, err
	}
	return m.DialConn(conn, M.ParseSocksaddrHostPort(host, uint16(port)))
}
