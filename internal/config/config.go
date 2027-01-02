// Package config reads and validates the YAML configuration.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"pxy/internal/shadowsocks"

	"go.yaml.in/yaml/v3"
)

// Filename is the default YAML configuration filename.
const Filename = "pxy.yaml"

const maxConfigSize = 1 << 20 // 1 MiB, including YAML comments.

// defaultRemoteSubnet is the standard synthetic fake-IP range. It uses the
// IANA benchmarking range (RFC 2544), commonly used for fake-IP addressing.
var defaultRemoteSubnet = netip.MustParsePrefix("198.18.0.0/15")

// Proxy is one proxy hop in a chain.
type Proxy struct {
	Type     string `yaml:"type"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`
	Method   string `yaml:"method,omitempty"`
}

// Address returns the proxy endpoint as host:port.
func (p Proxy) Address() string { return net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) }

// validProxyHost accepts a numeric IPv4 address or a DNS hostname. IPv6 proxy
// endpoints are not supported yet because connections use tcp4.
func validProxyHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() != nil
	}
	if strings.ContainsAny(host, " \t\r\n\x00/\\:") {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

type proxyFields Proxy

// UnmarshalYAML accepts both the structured proxy mapping and a proxy URL
// string such as socks5://user:password@192.0.2.10:1080.
func (p *Proxy) UnmarshalYAML(node *yaml.Node) error {
	seen := make(map[*yaml.Node]bool)
	for node.Kind == yaml.AliasNode {
		if node.Alias == nil || seen[node] {
			return fmt.Errorf("invalid proxy YAML alias")
		}
		seen[node] = true
		node = node.Alias
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag != "!!str" {
			return fmt.Errorf("proxy at line %d must be a URL string or a mapping", node.Line)
		}
		proxy, err := parseProxyURL(node.Value)
		if err != nil {
			return fmt.Errorf("proxy at line %d: %w", node.Line, err)
		}
		*p = proxy
		return nil
	case yaml.MappingNode:
		keys := make(map[string]bool, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return fmt.Errorf("proxy key at line %d must be a string", key.Line)
			}
			switch key.Value {
			case "type", "host", "port", "username", "password", "method":
			default:
				return fmt.Errorf("unknown proxy field %q at line %d", key.Value, key.Line)
			}
			if keys[key.Value] {
				return fmt.Errorf("duplicate proxy field %q at line %d", key.Value, key.Line)
			}
			keys[key.Value] = true
		}
		var fields proxyFields
		if err := node.Decode(&fields); err != nil {
			return err
		}
		*p = Proxy(fields)
		return nil
	default:
		return fmt.Errorf("proxy at line %d must be a URL string or a mapping", node.Line)
	}
}

func parseProxyURL(text string) (Proxy, error) {
	if strings.HasPrefix(strings.ToLower(text), "ss://") {
		return parseSSURL(text)
	}
	u, err := url.Parse(text)
	if err != nil {
		return Proxy{}, fmt.Errorf("invalid proxy URL: %w", err)
	}
	if u.Scheme == "" || u.Opaque != "" || u.Host == "" || !strings.Contains(text, "://") {
		return Proxy{}, fmt.Errorf("proxy URL must have the form scheme://[user:password@]host:port")
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return Proxy{}, fmt.Errorf("proxy URL must not contain a path, query or fragment")
	}
	if u.Port() == "" {
		return Proxy{}, fmt.Errorf("proxy URL requires an explicit port")
	}
	p, err := port(u.Port())
	if err != nil {
		return Proxy{}, fmt.Errorf("proxy URL: %w", err)
	}
	proxy := Proxy{Type: strings.ToLower(u.Scheme), Host: u.Hostname(), Port: p}
	if u.User != nil {
		proxy.User = u.User.Username()
		if password, ok := u.User.Password(); ok {
			proxy.Password = password
		}
	}
	return proxy, nil
}

// parseSSURL parses SIP002 ss:// URLs, both the base64url and plain
// percent-encoded userinfo forms, and the legacy whole-URL base64 form.
func parseSSURL(text string) (Proxy, error) {
	if len(text) < len("ss://") || !strings.EqualFold(text[:len("ss://")], "ss://") {
		return Proxy{}, fmt.Errorf("invalid Shadowsocks URL")
	}
	rest := text[len("ss://"):]
	if label, _, found := strings.Cut(rest, "#"); found {
		rest = label
	}
	legacy := !strings.Contains(rest, "@")
	if legacy {
		decoded, err := decodeBase64(rest)
		if err != nil {
			return Proxy{}, fmt.Errorf("invalid legacy Shadowsocks URL: %w", err)
		}
		rest = string(decoded)
	}
	var userinfo, after string
	if legacy {
		i := strings.LastIndexByte(rest, '@')
		if i < 0 {
			return Proxy{}, fmt.Errorf("Shadowsocks URL requires userinfo@host:port")
		}
		userinfo, after = rest[:i], rest[i+1:]
	} else {
		userinfo, after, _ = strings.Cut(rest, "@")
	}
	if i := strings.IndexAny(after, "/?"); i >= 0 {
		if strings.Contains(after[i:], "?") {
			return Proxy{}, fmt.Errorf("Shadowsocks URL must not contain a query; plugins are not supported")
		}
		after = after[:i]
	}
	u, err := url.Parse("ss://x@" + after)
	if err != nil {
		return Proxy{}, fmt.Errorf("invalid Shadowsocks URL: %w", err)
	}
	if u.Host == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery {
		return Proxy{}, fmt.Errorf("invalid Shadowsocks URL")
	}
	if u.Port() == "" {
		return Proxy{}, fmt.Errorf("Shadowsocks URL requires an explicit port")
	}
	p, err := port(u.Port())
	if err != nil {
		return Proxy{}, fmt.Errorf("Shadowsocks URL: %w", err)
	}
	var method, password string
	if legacy {
		var ok bool
		method, password, ok = strings.Cut(userinfo, ":")
		if !ok {
			return Proxy{}, fmt.Errorf("Shadowsocks userinfo must be method:password")
		}
	} else {
		method, password, err = parseSSUserInfo(userinfo)
		if err != nil {
			return Proxy{}, err
		}
	}
	return Proxy{Type: "ss", Host: u.Hostname(), Port: p, Method: method, Password: password}, nil
}

// parseSSUserInfo splits SIP002 userinfo into method and password. The
// plain form is recognized by a colon or percent-encoding; anything else
// is base64 userinfo, which some encoders pad or emit with the standard alphabet.
func parseSSUserInfo(userinfo string) (method, password string, err error) {
	if strings.ContainsAny(userinfo, ":%") {
		unescaped, err := url.PathUnescape(userinfo)
		if err != nil {
			return "", "", fmt.Errorf("invalid Shadowsocks userinfo: %w", err)
		}
		m, p, ok := strings.Cut(unescaped, ":")
		if !ok {
			return "", "", fmt.Errorf("Shadowsocks userinfo must be method:password")
		}
		return m, p, nil
	}
	decoded, err := decodeBase64(userinfo)
	if err != nil {
		return "", "", fmt.Errorf("invalid Shadowsocks userinfo: %w", err)
	}
	m, p, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", fmt.Errorf("Shadowsocks userinfo must be method:password")
	}
	return m, p, nil
}

// decodeBase64 decodes unpadded or padded base64url, falling back to the
// standard alphabet as produced by some encoders.
func decodeBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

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
	RemoteSubnet                netip.Prefix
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

// remoteSubnetValue is the YAML boundary for dns.remote_subnet. It accepts an
// IPv4 CIDR network such as 198.18.0.0/15 and, for backward compatibility, an
// integer 0..255 meaning the legacy /8 network N.0.0.0/8.
type remoteSubnetValue struct {
	prefix netip.Prefix
}

func legacyRemoteSubnet(octet int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(octet)}), 8)
}

func parseRemoteSubnetText(text string) (netip.Prefix, bool) {
	if text == "" {
		return netip.Prefix{}, false
	}
	octet := true
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			octet = false
			break
		}
	}
	if octet {
		if len(text) > 3 {
			return netip.Prefix{}, false
		}
		n, err := strconv.Atoi(text)
		if err != nil || n < 0 || n > 255 {
			return netip.Prefix{}, false
		}
		return legacyRemoteSubnet(n), true
	}
	prefix, err := netip.ParsePrefix(text)
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return prefix.Masked(), true
}

func (r *remoteSubnetValue) UnmarshalYAML(node *yaml.Node) error {
	const message = "dns.remote_subnet must be an IPv4 CIDR network such as 198.18.0.0/15 or a legacy integer from 0 to 255"
	if node.Kind != yaml.ScalarNode {
		return errors.New(message)
	}
	if node.Tag == "!!int" {
		var n int
		if err := node.Decode(&n); err != nil || n < 0 || n > 255 {
			return errors.New(message)
		}
		r.prefix = legacyRemoteSubnet(n)
		return nil
	}
	if node.Tag == "!!str" {
		prefix, ok := parseRemoteSubnetText(node.Value)
		if !ok {
			return errors.New(message)
		}
		r.prefix = prefix
		return nil
	}
	return errors.New(message)
}

func (r remoteSubnetValue) MarshalYAML() (any, error) {
	if !r.prefix.IsValid() {
		return nil, errors.New("dns.remote_subnet is not configured")
	}
	return r.prefix.String(), nil
}

type dnsConfig struct {
	Proxy        bool              `yaml:"proxy"`
	RemoteSubnet remoteSubnetValue `yaml:"remote_subnet"`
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
	Chain:    chainConfig{Mode: "strict", Length: 0},
	DNS:      dnsConfig{Proxy: true, RemoteSubnet: remoteSubnetValue{prefix: defaultRemoteSubnet}},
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
	return Config{
		Mode: "dynamic", ChainLen: 1, RemoteSubnet: defaultRemoteSubnet,
		ReadTimeout: 4 * time.Second, ConnectTimeout: 10 * time.Second,
	}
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
	doc.DNS.RemoteSubnet = remoteSubnetValue{prefix: c.RemoteSubnet}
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
	if doc.Chain.Length < 0 {
		return c, fmt.Errorf("chain.length must be non-negative")
	}
	if !doc.DNS.RemoteSubnet.prefix.IsValid() {
		return c, fmt.Errorf("dns.remote_subnet must be an IPv4 CIDR network such as 198.18.0.0/15 or a legacy integer from 0 to 255")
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
		case "http", "socks4", "socks5", "raw", "ss":
		default:
			return c, fmt.Errorf("proxies[%d].type must be http, socks4, socks5, raw or ss", i)
		}
		if !validProxyHost(p.Host) {
			return c, fmt.Errorf("proxies[%d].host must be an IPv4 address or hostname", i)
		}
		if p.Port < 1 || p.Port > 65535 {
			return c, fmt.Errorf("proxies[%d].port must be between 1 and 65535", i)
		}
		if p.Type == "ss" {
			if p.User != "" {
				return c, fmt.Errorf("proxies[%d].username is not supported by ss", i)
			}
			if p.Method == "" {
				return c, fmt.Errorf("proxies[%d].method is required for ss", i)
			}
			if p.Password == "" {
				return c, fmt.Errorf("proxies[%d].password is required by ss", i)
			}
			if err := shadowsocks.Validate(p.Method, p.Password); err != nil {
				return c, fmt.Errorf("proxies[%d]: %w", i, err)
			}
			continue
		}
		if p.Method != "" {
			return c, fmt.Errorf("proxies[%d].method requires type ss", i)
		}
		if len(p.User) > 255 || len(p.Password) > 255 || strings.ContainsRune(p.User+p.Password, 0) {
			return c, fmt.Errorf("proxies[%d] credentials must not contain NUL or exceed 255 bytes each", i)
		}
		if p.Password != "" && p.User == "" {
			return c, fmt.Errorf("proxies[%d].password requires username", i)
		}
	}
	if doc.Chain.Length > len(doc.Proxies) {
		return c, fmt.Errorf("chain.length exceeds proxy count")
	}
	chainLen := doc.Chain.Length
	if chainLen == 0 {
		chainLen = len(doc.Proxies)
	}
	c.Mode, c.ChainLen = doc.Chain.Mode, chainLen
	c.ProxyDNS = doc.DNS.Proxy
	c.RemoteSubnet = doc.DNS.RemoteSubnet.prefix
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
	if ps, ok := os.LookupEnv("PXY_SOCKS5_PORT"); ok {
		c := Defaults()
		p, err := port(ps)
		if err != nil {
			return c, "", err
		}
		host := os.Getenv("PXY_SOCKS5_HOST")
		if host == "" {
			host = "127.0.0.1"
		}
		if !validProxyHost(host) {
			return c, "", fmt.Errorf("PXY_SOCKS5_HOST must be an IPv4 address or hostname")
		}
		c.Proxies = []Proxy{{Type: "socks5", Host: host, Port: p}}
		_, c.ProxyDNS = os.LookupEnv("PXY_DNS")
		c.Quiet = os.Getenv("PXY_QUIET_MODE") == "1"
		return c, "environment", nil
	}
	if explicit == "" {
		explicit = os.Getenv("PXY_CONF_FILE")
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
		if os.Getenv("PXY_QUIET_MODE") == "1" {
			c.Quiet = true
		}
		return c, path, nil
	}
	return Config{}, "", fmt.Errorf("no YAML configuration found (pxy.yaml, pxy.yml); create one with --write-config PATH or select one with --file PATH")
}

// Location takes priority over spelling: a project-local .yml is preferred
// over a home-directory .yaml. Legacy .conf files are not discovered.
func configPaths(home, prefix string) []string {
	dirs := []string{"."}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".pxy"))
	}
	dirs = append(dirs, filepath.Join(prefix, "etc"), "/etc")
	var paths []string
	for _, dir := range dirs {
		for _, name := range []string{Filename, "pxy.yml"} {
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

// IsSyntheticIPv4 reports whether ip lies in the configured synthetic DNS
// subnet. With ProxyDNS enabled, an unmapped address in this subnet is an
// unknown synthetic address rather than a literal destination.
func (c Config) IsSyntheticIPv4(ip [4]byte) bool {
	return c.RemoteSubnet.IsValid() && c.RemoteSubnet.Contains(netip.AddrFrom4(ip))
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
