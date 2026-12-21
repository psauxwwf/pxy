// Package config reads and validates the YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Filename is the default YAML configuration filename.
const Filename = "proxychains.yaml"

const maxConfigSize = 1 << 20 // 1 MiB, including YAML comments.

// Proxy is one proxy hop in a chain.
type Proxy struct {
	Type     string `yaml:"type"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`
}

// Address returns the proxy endpoint as host:port.
func (p Proxy) Address() string { return net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) }

// LocalNet is a direct-connection rule. Port zero matches every port.
type LocalNet struct {
	IP, Mask net.IP
	Port     int
}

// DNAT rewrites a destination address, optionally only for a source port.
// Zero ports preserve the original port or match every port.
type DNAT struct {
	From, To         string
	FromPort, ToPort int
}

// Config is the normalized runtime representation, also passed to the broker.
// YAML-specific types stay at the file boundary below.
type Config struct {
	Mode                        string
	ChainLen                    int
	Quiet, ProxyDNS             bool
	RemoteSubnet                byte
	ReadTimeout, ConnectTimeout time.Duration
	Proxies                     []Proxy
	LocalNets                   []LocalNet
	LocalNames                  []string
	DNATs                       []DNAT
}

type chainConfig struct {
	Mode   string `yaml:"mode"`
	Length int    `yaml:"length"`
}

type dnsConfig struct {
	Proxy        bool `yaml:"proxy"`
	RemoteSubnet int  `yaml:"remote_subnet"`
}

type timeoutConfig struct {
	Connect time.Duration `yaml:"connect"`
	Read    time.Duration `yaml:"read"`
}

type localNetConfig struct {
	Network string `yaml:"network"`
	Port    int    `yaml:"port,omitempty"`
}

type dnatConfig struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

type fileConfig struct {
	Chain     chainConfig      `yaml:"chain"`
	DNS       dnsConfig        `yaml:"dns"`
	Timeouts  timeoutConfig    `yaml:"timeouts"`
	Quiet     bool             `yaml:"quiet"`
	Proxies   []Proxy          `yaml:"proxies"`
	LocalNet  []localNetConfig `yaml:"localnet"`
	LocalName []string         `yaml:"localname"`
	DNAT      []dnatConfig     `yaml:"dnat"`
}

// defaultConfig defines the standard configuration emitted by --write-config.
// Defaults below separately defines fallback values for omitted YAML fields.
var defaultConfig = fileConfig{
	Chain:    chainConfig{Mode: "strict", Length: 1},
	DNS:      dnsConfig{Proxy: true, RemoteSubnet: 224},
	Timeouts: timeoutConfig{Connect: 8 * time.Second, Read: 15 * time.Second},
	Quiet:    false,
	Proxies:  []Proxy{{Type: "socks5", Host: "127.0.0.1", Port: 1080}},
	LocalNet: []localNetConfig{
		{Network: "10.0.0.0/8"},
		{Network: "100.76.0.0/16"},
		{Network: "127.0.0.0/8"},
		{Network: "172.16.0.0/12"},
		{Network: "192.168.0.0/16"},
	},
	LocalName: []string{"*.ru", "localhost"},
	DNAT:      []dnatConfig{},
}

// Defaults returns the normalized fallback configuration used when fields are
// omitted from a YAML document.
func Defaults() Config {
	return Config{Mode: "dynamic", ChainLen: 1, RemoteSubnet: 224,
		ReadTimeout: 4 * time.Second, ConnectTimeout: 10 * time.Second}
}

func port(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}

func endpoint(s string) (string, int, error) {
	host, ps, found := strings.Cut(s, ":")
	if net.ParseIP(host).To4() == nil {
		return "", 0, fmt.Errorf("expected IPv4 address, got %q", host)
	}
	if !found {
		return host, 0, nil
	}
	p, err := port(ps)
	return host, p, err
}

// Parse reads, validates and normalizes one YAML configuration document.
// Input is limited to 1 MiB; unknown fields and null values are rejected.
func Parse(r io.Reader) (Config, error) {
	c := Defaults()
	data, err := io.ReadAll(io.LimitReader(r, maxConfigSize+1))
	if err != nil {
		return c, fmt.Errorf("read YAML configuration: %w", err)
	}
	if len(data) > maxConfigSize {
		return c, fmt.Errorf("YAML configuration exceeds 1 MiB")
	}
	// yaml/v3 treats null scalar fields as omitted and can silently drop null
	// sequence entries. Reject them before typed decoding so no proxy/rule can
	// disappear from an otherwise valid configuration.
	var node yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&node); err != nil {
		return c, fmt.Errorf("invalid YAML configuration: %w", err)
	}
	if len(node.Content) != 1 || node.Content[0].Kind != yaml.MappingNode {
		return c, fmt.Errorf("YAML configuration must be a mapping")
	}
	if err := rejectNulls(&node, make(map[*yaml.Node]bool)); err != nil {
		return c, err
	}
	var doc fileConfig
	doc.Chain.Mode, doc.Chain.Length = c.Mode, c.ChainLen
	doc.DNS.RemoteSubnet = int(c.RemoteSubnet)
	doc.Timeouts.Connect, doc.Timeouts.Read = c.ConnectTimeout, c.ReadTimeout

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&doc); err != nil {
		return c, fmt.Errorf("invalid YAML configuration: %w", err)
	}
	// Never silently ignore a second YAML document or trailing invalid input.
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return c, fmt.Errorf("invalid trailing YAML: %w", err)
		}
		return c, fmt.Errorf("configuration must contain exactly one YAML document")
	}

	switch doc.Chain.Mode {
	case "dynamic", "strict", "random":
	default:
		return c, fmt.Errorf("chain.mode must be dynamic, strict or random")
	}
	if doc.Chain.Length < 1 {
		return c, fmt.Errorf("chain.length must be positive")
	}
	if doc.DNS.RemoteSubnet < 0 || doc.DNS.RemoteSubnet > 255 {
		return c, fmt.Errorf("dns.remote_subnet must be between 0 and 255")
	}
	for _, timeout := range []struct {
		name  string
		value time.Duration
	}{{"connect", doc.Timeouts.Connect}, {"read", doc.Timeouts.Read}} {
		if timeout.value <= 0 || timeout.value > time.Hour {
			return c, fmt.Errorf("timeouts.%s must be a duration greater than zero and at most 1h", timeout.name)
		}
	}
	if len(doc.Proxies) == 0 {
		return c, fmt.Errorf("proxies must contain at least one proxy")
	}
	for i, p := range doc.Proxies {
		switch p.Type {
		case "http", "socks4", "socks5", "raw":
		default:
			return c, fmt.Errorf("proxies[%d].type must be http, socks4, socks5 or raw", i)
		}
		if net.ParseIP(p.Host).To4() == nil {
			return c, fmt.Errorf("proxies[%d].host must be numeric IPv4", i)
		}
		if p.Port < 1 || p.Port > 65535 {
			return c, fmt.Errorf("proxies[%d].port must be between 1 and 65535", i)
		}
		if len(p.User) > 255 || len(p.Password) > 255 || strings.ContainsRune(p.User+p.Password, 0) {
			return c, fmt.Errorf("proxies[%d] credentials must not contain NUL or exceed 255 bytes each", i)
		}
		if p.Password != "" && p.User == "" {
			return c, fmt.Errorf("proxies[%d].password requires username", i)
		}
	}
	if doc.Chain.Mode == "random" && doc.Chain.Length > len(doc.Proxies) {
		return c, fmt.Errorf("chain.length exceeds proxy count")
	}
	c.Mode, c.ChainLen = doc.Chain.Mode, doc.Chain.Length
	c.ProxyDNS, c.RemoteSubnet = doc.DNS.Proxy, byte(doc.DNS.RemoteSubnet)
	c.ConnectTimeout, c.ReadTimeout = doc.Timeouts.Connect, doc.Timeouts.Read
	c.Quiet, c.Proxies = doc.Quiet, doc.Proxies
	for i, rule := range doc.LocalNet {
		host, mask, ok := strings.Cut(rule.Network, "/")
		ip := net.ParseIP(host).To4()
		if !ok || ip == nil {
			return c, fmt.Errorf("localnet[%d].network requires IPv4/netmask or IPv4/prefix", i)
		}
		ipmask := net.ParseIP(mask).To4()
		if ipmask == nil {
			bits, err := strconv.Atoi(mask)
			if err != nil || bits < 0 || bits > 32 {
				return c, fmt.Errorf("localnet[%d].network has an invalid netmask", i)
			}
			ipmask = net.IP(net.CIDRMask(bits, 32))
		}
		if rule.Port < 0 || rule.Port > 65535 {
			return c, fmt.Errorf("localnet[%d].port must be between 0 and 65535", i)
		}
		c.LocalNets = append(c.LocalNets, LocalNet{IP: ip, Mask: ipmask, Port: rule.Port})
	}
	for i, name := range doc.LocalName {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if name == "" || len(name) > 253 || strings.ContainsAny(name, " \t\r\n\x00/\\") ||
			strings.Contains(strings.TrimPrefix(name, "*."), "*") {
			return c, fmt.Errorf("localname[%d] requires a hostname or *.domain pattern", i)
		}
		c.LocalNames = append(c.LocalNames, name)
	}
	for i, rule := range doc.DNAT {
		from, fp, err := endpoint(rule.From)
		if err != nil {
			return c, fmt.Errorf("dnat[%d].from: %w", i, err)
		}
		to, tp, err := endpoint(rule.To)
		if err != nil {
			return c, fmt.Errorf("dnat[%d].to: %w", i, err)
		}
		c.DNATs = append(c.DNATs, DNAT{From: from, FromPort: fp, To: to, ToPort: tp})
	}
	return c, nil
}

func rejectNulls(node *yaml.Node, seen map[*yaml.Node]bool) error {
	if node == nil || seen[node] {
		return nil
	}
	seen[node] = true
	if node.Tag == "!!null" {
		return fmt.Errorf("null YAML value at line %d; omit optional fields instead", node.Line)
	}
	for _, child := range node.Content {
		if err := rejectNulls(child, seen); err != nil {
			return err
		}
	}
	return rejectNulls(node.Alias, seen)
}

// Load honors the SOCKS5 environment shortcut before searching YAML files.
// An explicitly specified missing file is an error, never a silent fallback.
func Load(explicit, prefix string) (Config, string, error) {
	if ps, ok := os.LookupEnv("PROXYCHAINS_SOCKS5_PORT"); ok {
		c := Defaults()
		p, err := port(ps)
		if err != nil {
			return c, "", err
		}
		host := os.Getenv("PROXYCHAINS_SOCKS5_HOST")
		if host == "" {
			host = "127.0.0.1"
		}
		if net.ParseIP(host).To4() == nil {
			return c, "", fmt.Errorf("PROXYCHAINS_SOCKS5_HOST must be numeric IPv4")
		}
		c.Proxies = []Proxy{{Type: "socks5", Host: host, Port: p}}
		_, c.ProxyDNS = os.LookupEnv("PROXYCHAINS_DNS")
		c.Quiet = os.Getenv("PROXYCHAINS_QUIET_MODE") == "1"
		return c, "environment", nil
	}
	if explicit == "" {
		explicit = os.Getenv("PROXYCHAINS_CONF_FILE")
	}
	paths := []string{explicit}
	if explicit == "" {
		home, _ := os.UserHomeDir()
		paths = configPaths(home, prefix)
	}
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			if explicit != "" || !os.IsNotExist(err) {
				return Config{}, "", err
			}
			continue
		}
		c, err := Parse(f)
		f.Close()
		if err != nil {
			return Config{}, "", fmt.Errorf("%s: %w", path, err)
		}
		if os.Getenv("PROXYCHAINS_QUIET_MODE") == "1" {
			c.Quiet = true
		}
		return c, path, nil
	}
	return Config{}, "", fmt.Errorf("no YAML configuration found (proxychains.yaml, proxychains.yml); create one with --write-config PATH or select one with --file PATH")
}

// Location takes priority over spelling: a project-local .yml is preferred
// over a home-directory .yaml. Legacy .conf files are not discovered.
func configPaths(home, prefix string) []string {
	dirs := []string{"."}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".proxychains"))
	}
	dirs = append(dirs, filepath.Join(prefix, "etc"), "/etc")
	var paths []string
	for _, dir := range dirs {
		for _, name := range []string{Filename, "proxychains.yml"} {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	return paths
}

// LocalName reports whether name matches a configured localname rule.
func (c Config) LocalName(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, pattern := range c.LocalNames {
		pattern = strings.TrimSuffix(pattern, ".")
		if name == pattern || (strings.HasPrefix(pattern, "*.") && strings.HasSuffix(name, pattern[1:])) {
			return true
		}
	}
	return false
}

// LocalIP reports whether ip and port match a configured localnet rule.
func (c Config) LocalIP(ip net.IP, port int) bool {
	ip = ip.To4()
	if ip == nil {
		return false
	}
	for _, n := range c.LocalNets {
		if n.Port != 0 && n.Port != port {
			continue
		}
		// JSON startup IPC decodes net.IP as 16-byte IPv4-mapped values,
		// even when the YAML parser produced 4 bytes. Compare IPv4 bytes,
		// not the zero prefix of that mapped representation.
		network, mask := n.IP.To4(), n.Mask.To4()
		if network == nil || mask == nil {
			continue
		}
		match := true
		for i := range ip {
			match = match && ip[i]&mask[i] == network[i]&mask[i]
		}
		if match {
			return true
		}
	}
	return false
}

// Rewrite applies the first matching DNAT rule. Port-specific rules take
// precedence over address-only rules.
func (c Config) Rewrite(host string, port int) (string, int) {
	// Port-specific rules take precedence regardless of declaration order.
	for _, specific := range []bool{true, false} {
		for _, d := range c.DNATs {
			if d.From == host && (d.FromPort != 0) == specific && (d.FromPort == 0 || d.FromPort == port) {
				if d.ToPort != 0 {
					port = d.ToPort
				}
				return d.To, port
			}
		}
	}
	return host, port
}
