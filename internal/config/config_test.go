package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimalYAML = "proxies:\n  - type: socks5\n    host: 127.0.0.1\n    port: 1080\n"

func TestParse(t *testing.T) {
	c, err := Parse(strings.NewReader(`
chain:
  mode: strict
  length: 2
dns:
  proxy: true
  remote_subnet: 198.18.0.0/15
quiet: true
timeouts:
  connect: 1234ms
  read: 4.567s
localnet:
  - network: 10.0.0.0/255.0.0.0
    port: 443
  - network: 192.168.0.0/16
localname:
  - "*.EXAMPLE.com"
dnat:
  - from: 1.1.1.1
    to: 2.2.2.2
  - from: 1.1.1.1:80
    to: 3.3.3.3:443
proxies:
  - type: socks5
    host: 127.0.0.1
    port: 1080
    username: user
    password: "p# : word" # YAML preserves characters inside quotes
  - {type: http, host: 127.0.0.1, port: 8080}
  - {type: raw, host: 127.0.0.1, port: 9000}
  - {type: socks4, host: 127.0.0.1, port: 9050}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "strict" || c.ChainLen != 2 || !c.ProxyDNS || !c.Quiet ||
		c.RemoteSubnet != netip.MustParsePrefix("198.18.0.0/15") ||
		c.ConnectTimeout != 1234*time.Millisecond || c.ReadTimeout != 4567*time.Millisecond ||
		len(c.Proxies) != 4 || c.Proxies[0].Password != "p# : word" {
		t.Fatalf("unexpected config: %+v", c)
	}
	if !c.LocalName("FOO.example.com.") || c.LocalName("example.com") || c.LocalName("notexample.com") {
		t.Fatal("localname suffix matching")
	}
	if !c.LocalIP(net.ParseIP("10.2.3.4"), 443) || c.LocalIP(net.ParseIP("10.2.3.4"), 80) ||
		!c.LocalIP(net.ParseIP("192.168.12.34"), 80) {
		t.Fatal("localnet matching")
	}
	if host, port := c.Rewrite("1.1.1.1", 80); host != "3.3.3.3" || port != 443 {
		t.Fatal(host, port)
	}
	if host, port := c.Rewrite("1.1.1.1", 25); host != "2.2.2.2" || port != 25 {
		t.Fatal(host, port)
	}
}

func TestProxyURLs(t *testing.T) {
	c, err := Parse(strings.NewReader(`
proxies:
  - socks5://user:pass@192.0.2.10:1080
  - http://192.0.2.20:3128
  - socks4://user@192.0.2.30:9050
  - raw://192.0.2.40:9000
  - "socks5://p%40ss%3Aword:name%20with%20space@192.0.2.50:1081"
  - type: socks5
    host: 192.0.2.60
    port: 1082
  - socks5://user:pass@proxy.example.com:1080
  - {type: http, host: proxy2.example.com, port: 8080}
  - ss://YWVzLTI1Ni1nY206cGFzcw@192.0.2.70:8388
  - ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.73:8388/
  - ss://2022-blake3-aes-128-gcm:5mOQSa20Kt6ay2LXruBoHQ%3D%3D@192.0.2.71:443/#name
  - ss://YWVzLTI1Ni1nY206cGFzc0AxOTIuMC4yLjcyOjgzODg=
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Proxy{
		{Type: "socks5", Host: "192.0.2.10", Port: 1080, User: "user", Password: "pass"},
		{Type: "http", Host: "192.0.2.20", Port: 3128},
		{Type: "socks4", Host: "192.0.2.30", Port: 9050, User: "user"},
		{Type: "raw", Host: "192.0.2.40", Port: 9000},
		{Type: "socks5", Host: "192.0.2.50", Port: 1081, User: "p@ss:word", Password: "name with space"},
		{Type: "socks5", Host: "192.0.2.60", Port: 1082},
		{Type: "socks5", Host: "proxy.example.com", Port: 1080, User: "user", Password: "pass"},
		{Type: "http", Host: "proxy2.example.com", Port: 8080},
		{Type: "ss", Host: "192.0.2.70", Port: 8388, Method: "aes-256-gcm", Password: "pass"},
		{Type: "ss", Host: "192.0.2.73", Port: 8388, Method: "aes-256-gcm", Password: "pass"},
		{Type: "ss", Host: "192.0.2.71", Port: 443, Method: "2022-blake3-aes-128-gcm", Password: "5mOQSa20Kt6ay2LXruBoHQ=="},
		{Type: "ss", Host: "192.0.2.72", Port: 8388, Method: "aes-256-gcm", Password: "pass"},
	}
	if len(c.Proxies) != len(want) {
		t.Fatalf("got %d proxies, want %d: %+v", len(c.Proxies), len(want), c.Proxies)
	}
	for i := range want {
		if c.Proxies[i] != want[i] {
			t.Fatalf("proxies[%d] = %+v, want %+v", i, c.Proxies[i], want[i])
		}
	}
}

func TestShadowsocksURLCredentials(t *testing.T) {
	legacy := func(password string) string {
		return base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:" + password + "@192.0.2.10:8388"))
	}
	tests := []struct {
		name, url, password string
	}{
		{"legacy ordinary", "ss://" + legacy("secret"), "secret"},
		{"legacy at signs", "ss://" + legacy("one@two@three"), "one@two@three"},
		{"legacy literal escape", "ss://" + legacy("a%20b"), "a%20b"},
		{"legacy invalid escape", "ss://" + legacy("a%2Zb%"), "a%2Zb%"},
		{"legacy combined", "ss://" + legacy("one@two%20%ZZ"), "one@two%20%ZZ"},
		{"uppercase legacy", "SS://" + legacy("secret"), "secret"},
		{"uppercase SIP002", "SS://aes-256-gcm:one%40two%20three@192.0.2.10:8388", "one@two three"},
		{"SIP002 encoded userinfo", "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@192.0.2.10:8388", "secret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse(strings.NewReader("proxies:\n  - " + tt.url + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			want := Proxy{Type: "ss", Host: "192.0.2.10", Port: 8388, Method: "aes-256-gcm", Password: tt.password}
			if len(c.Proxies) != 1 || c.Proxies[0] != want {
				t.Fatalf("proxies = %+v, want [%+v]", c.Proxies, want)
			}
		})
	}
}

func TestInvalidProxyURLs(t *testing.T) {
	for _, proxy := range []string{
		`"socks5://user:pass@192.0.2.10"`,
		`"socks5://user:pass@[::1]:1080"`,
		`"socks5://user:pass@192.0.2.10:0"`,
		`"socks5://user:pass@192.0.2.10:70000"`,
		`"socks5://user:pass@192.0.2.10:abc"`,
		`"socks5://user:pass@192.0.2.10:1080/path"`,
		`"socks5://user:pass@192.0.2.10:1080?q=1"`,
		`"socks5://user:pass@192.0.2.10:1080#frag"`,
		`"socks5:user:pass@192.0.2.10:1080"`,
		`"socks5://:pass@192.0.2.10:1080"`,
		`"socks5://user:pass@192.0.2.10:1080/"`,
		`"unknown://192.0.2.10:1080"`,
		`"192.0.2.10:1080"`,
		`"socks5://user:pass@192.0.2.10%3A1080"`,
		`"socks5://user:pa%00ss@192.0.2.10:1080"`,
		`123`,
		`"ss://192.0.2.10:8388"`,
		`"ss://YWVz@192.0.2.10:8388"`,
		`"ss://aes-256-gcm:pass@192.0.2.10:8388?plugin=obfs-local"`,
		`"ss://aes-256-gcm:bad%2Z@192.0.2.10:8388"`,
		`"ss://aes-256-gcm:pass@192.0.2.10:8388/?plugin=v2ray-plugin"`,
		`"ss://aes-256-gcm:pass@192.0.2.10"`,
		`"ss://rc4-md5:pass@192.0.2.10:8388"`,
		`"ss://none:x@192.0.2.10:8388"`,
		`"ss://AES-256-GCM:pass@192.0.2.10:8388"`,
		`"ss://2022-blake3-aes-128-gcm:c2hvcnQ@192.0.2.10:8388"`,
		`"ss://2022-blake3-aes-128-gcm:not-base64!@192.0.2.10:8388"`,
		`"ss://[::1]:8388"`,
	} {
		t.Run(proxy, func(t *testing.T) {
			if _, err := Parse(strings.NewReader("proxies:\n  - " + proxy + "\n")); err == nil {
				t.Fatal("accepted invalid proxy URL")
			}
		})
	}
}

func TestChainLengthZeroUsesAllProxies(t *testing.T) {
	for _, mode := range []string{"strict", "dynamic", "random"} {
		t.Run(mode, func(t *testing.T) {
			c, err := Parse(strings.NewReader("chain: {mode: " + mode + ", length: 0}\n" +
				"proxies:\n" +
				"  - {type: socks5, host: 127.0.0.1, port: 1080}\n" +
				"  - {type: http, host: 127.0.0.1, port: 8080}\n" +
				"  - {type: socks5, host: 127.0.0.1, port: 1081}\n"))
			if err != nil {
				t.Fatal(err)
			}
			if c.Mode != mode || c.ChainLen != 3 {
				t.Fatalf("chain = %s/%d, want %s/3", c.Mode, c.ChainLen, mode)
			}
		})
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader(minimalYAML))
	if err != nil {
		t.Fatal(err)
	}
	d := Defaults()
	if c.Mode != d.Mode || c.ChainLen != d.ChainLen || c.RemoteSubnet != d.RemoteSubnet ||
		c.ReadTimeout != d.ReadTimeout || c.ConnectTimeout != d.ConnectTimeout || c.ProxyDNS || c.Quiet {
		t.Fatalf("defaults were not preserved: %+v", c)
	}
	if c.RemoteSubnet != netip.MustParsePrefix("198.18.0.0/15") {
		t.Fatalf("default remote subnet = %v, want 198.18.0.0/15", c.RemoteSubnet)
	}
}

func TestRemoteSubnet(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"default", "", "198.18.0.0/15"},
		{"standard CIDR", "dns: {remote_subnet: 198.18.0.0/15}", "198.18.0.0/15"},
		{"host bits masked", "dns: {remote_subnet: 198.19.255.255/15}", "198.18.0.0/15"},
		{"custom CIDR", "dns: {remote_subnet: 203.0.113.0/24}", "203.0.113.0/24"},
		{"legacy octet", "dns: {remote_subnet: 224}", "224.0.0.0/8"},
		{"legacy octet zero", "dns: {remote_subnet: 0}", "0.0.0.0/8"},
		{"legacy quoted octet", "dns: {remote_subnet: '224'}", "224.0.0.0/8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse(strings.NewReader(tc.yaml + "\n" + minimalYAML))
			if err != nil {
				t.Fatal(err)
			}
			if c.RemoteSubnet.String() != tc.want {
				t.Fatalf("remote subnet = %q, want %q", c.RemoteSubnet, tc.want)
			}
		})
	}
	legacy, err := Parse(strings.NewReader("dns: {remote_subnet: 224}\n" + minimalYAML))
	if err != nil || !legacy.IsSyntheticIPv4([4]byte{224, 1, 2, 3}) ||
		legacy.IsSyntheticIPv4([4]byte{225, 1, 2, 3}) {
		t.Fatalf("legacy subnet membership: %v, %v", legacy.RemoteSubnet, err)
	}
}

func TestDNSOverTCPConfigRemoved(t *testing.T) {
	c, err := Parse(strings.NewReader(minimalYAML))
	if err != nil {
		t.Fatalf("default config = %+v, %v", c, err)
	}
	if _, err := Parse(strings.NewReader("dns: {proxy: true, tcp: false}\n" + minimalYAML)); err == nil {
		t.Fatal("accepted removed dns.tcp field")
	}
	if _, err := Parse(strings.NewReader("dns: {tcp: true}\n" + minimalYAML)); err == nil {
		t.Fatal("accepted removed dns.tcp field")
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "DNSOverTCP") {
		t.Fatalf("DNSOverTCP leaked into serialized config: %s", data)
	}
	var brokerConfig Config
	if err := json.Unmarshal(data, &brokerConfig); err != nil || brokerConfig.ProxyDNS != c.ProxyDNS {
		t.Fatalf("config serialization: got %+v, want %+v: %v", brokerConfig, c, err)
	}
}

func TestRemoteSubnetAfterBrokerSerialization(t *testing.T) {
	c, err := Parse(strings.NewReader("dns: {remote_subnet: 203.0.113.0/24}\n" + minimalYAML))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var brokerConfig Config
	if err := json.Unmarshal(data, &brokerConfig); err != nil {
		t.Fatal(err)
	}
	if brokerConfig.RemoteSubnet != c.RemoteSubnet ||
		!brokerConfig.IsSyntheticIPv4([4]byte{203, 0, 113, 42}) ||
		brokerConfig.IsSyntheticIPv4([4]byte{203, 0, 114, 42}) {
		t.Fatalf("remote subnet lost during broker serialization: %v", brokerConfig.RemoteSubnet)
	}
}

func TestLocalNetAfterBrokerSerialization(t *testing.T) {
	for _, network := range []string{"192.0.2.0/24", "192.0.2.0/255.255.255.0"} {
		t.Run(network, func(t *testing.T) {
			c, err := Parse(strings.NewReader("localnet: [{network: " + network + ", port: 80}]\n" + minimalYAML))
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			var brokerConfig Config
			if err := json.Unmarshal(data, &brokerConfig); err != nil {
				t.Fatal(err)
			}
			if !brokerConfig.LocalIP(net.ParseIP("192.0.2.42"), 80) {
				t.Fatal("matching subnet was lost during broker serialization")
			}
			if brokerConfig.LocalIP(net.ParseIP("127.0.0.1"), 80) {
				t.Fatal("unrelated address bypassed the proxy after broker serialization")
			}
			if brokerConfig.LocalIP(net.ParseIP("192.0.2.42"), 443) {
				t.Fatal("port-specific exclusion ignored port after broker serialization")
			}
		})
	}
}

func TestInvalidFields(t *testing.T) {
	for _, text := range []string{
		"unknown: true", "chain: {mode: other}", "chain: {length: -1}",
		"chain: {lenght: 1}", "chain: {mode: [strict]}",
		"dns: {remote_subnet: 256}", "dns: {remote_subnet: -1}",
		"dns: {remote_subnet: bad}", "dns: {remote_subnet: 198.18.0.0/33}",
		"dns: {remote_subnet: '::1/128'}", "dns: {remote_subnet: 198.18.0.0}",
		"dns: {remote_subnet: [198.18.0.0/15]}",
		"dns: {proxy: not-a-bool}", "dns: {proxxy: true}",
		"timeouts: {read: -1s}", "timeouts: {read: 0s}",
		"timeouts: {connect: 2h}", "timeouts: {connect: 1234}",
		"timeouts: {connect: invalid}", "timeouts: {connect: 99999999999999999999h}",
		"timeouts: {reed: 1s}", "quiet: [true]", "quiet: true\nquiet: false",
		"quiet: null", "chain: {mode: null}", "dns: {proxy: null}",
		"localnet: [{network: bad}]", "localnet: [{network: 10.0.0.0/33}]",
		"localnet: [{network: '10.0.0.0:80/8'}]", "localnet: [{network: '::1/128'}]",
		"localnet: [{network: 10.0.0.0/8, port: 65536}]",
		"localnet: [{network: 10.0.0.0/8, port: -1}]",
		"localnet: [{network: 10.0.0.0/8, typo: 1}]",
		"localname: ['']", "localname: ['bad name']", "localname: ['bad*pattern']",
		"localname: [null]", "localname: wrong-type",
		"dnat: [{from: 1.1.1.1}]", "dnat: [{from: invalid, to: 2.2.2.2}]",
		"dnat: [{from: '1.1.1.1:0', to: 2.2.2.2}]",
		"dnat: [{from: 1.1.1.1, to: '2.2.2.2:65536'}]",
		"dnat: [{from: 1.1.1.1, to: 2.2.2.2, typo: 1}]",
		"chain: {mode: random, length: 2}",
		"chain: {mode: strict, length: 2}",
		"chain: {mode: dynamic, length: 2}",
	} {
		t.Run(text, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(text + "\n" + minimalYAML)); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func TestInvalidDocumentsAndProxies(t *testing.T) {
	for _, text := range []string{
		"", "null", "{}", "[]", "strict_chain\n[ProxyList]\nsocks5 127.0.0.1 1080\n",
		"proxies: []", "proxies: null", "proxies: [null]",
		"proxies: [{type: socks5, host: '', port: 1080}]",
		"proxies: [{type: socks5, host: 'bad host', port: 1080}]",
		"proxies: [{type: socks5, host: '::1', port: 1080}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 70000}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 0}]",
		"proxies: [{type: unknown, host: 127.0.0.1, port: 1080}]",
		"proxies: [{type: socks5, host: 127.0.0.1}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, user: typo}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, password: secret}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, username: \"a\\0b\"}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, username: '" + strings.Repeat("a", 256) + "'}]",
		"proxies: [{type: ss, host: 127.0.0.1, port: 8388}]",
		"proxies: [{type: ss, host: 127.0.0.1, port: 8388, method: aes-256-gcm}]",
		"proxies: [{type: ss, host: 127.0.0.1, port: 8388, method: aes-256-gcm, password: pass, username: user}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, method: aes-256-gcm}]",
		"proxies: [{type: ss, host: 127.0.0.1, port: 8388, method: rc4-md5, password: pass}]",
		"proxies: [{type: ss, host: 127.0.0.1, port: 8388, method: 2022-blake3-aes-128-gcm, password: c2hvcnQ}]",
		"proxies: [{type: ss, host: 127.0.0.1, port: 8388, method: 2022-blake3-aes-128-gcm, password: not-base64!}]",
		"proxies: [{type: ss, host: 127.0.0.1, port: 8388, method: AES-256-GCM, password: pass}]",
		"proxies: [{type: shadowsocks, host: 127.0.0.1, port: 8388, method: aes-256-gcm, password: pass}]",
		minimalYAML + "---\n" + minimalYAML,
		minimalYAML + "---\nnull\n",
		minimalYAML + "---\ninvalid: [\n",
	} {
		t.Run(text, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(text)); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func TestConfigSizeLimit(t *testing.T) {
	if _, err := Parse(strings.NewReader("#" + strings.Repeat("x", maxConfigSize) + "\n" + minimalYAML)); err == nil {
		t.Fatal("accepted oversized YAML")
	}
}

func TestYAMLAliases(t *testing.T) {
	text := "proxies:\n  - &proxy {type: socks5, host: 127.0.0.1, port: 1080}\n  - *proxy\n"
	c, err := Parse(strings.NewReader(text))
	if err != nil || len(c.Proxies) != 2 || c.Proxies[0] != c.Proxies[1] {
		t.Fatal(c, err)
	}
	if _, err := Parse(strings.NewReader("proxies: &loop [*loop]\n")); err == nil {
		t.Fatal("accepted recursive YAML alias")
	}
}

func TestEnvironment(t *testing.T) {
	t.Setenv("PXY_SOCKS5_PORT", "1088")
	t.Setenv("PXY_SOCKS5_HOST", "127.0.0.2")
	t.Setenv("PXY_DNS", "1")
	c, source, err := Load("missing.yaml", "/nonexistent")
	if err != nil || source != "environment" || !c.ProxyDNS || c.Proxies[0].Port != 1088 {
		t.Fatal(c, source, err)
	}
	t.Setenv("PXY_SOCKS5_HOST", "localhost")
	c, source, err = Load("missing.yaml", "/nonexistent")
	if err != nil || source != "environment" || c.Proxies[0].Host != "localhost" {
		t.Fatal(c, source, err)
	}
	t.Setenv("PXY_SOCKS5_PORT", "0")
	if _, _, err := Load("", ""); err == nil {
		t.Fatal("accepted port zero")
	}
}

func clearShortcut(t *testing.T) {
	t.Helper()
	t.Setenv("PXY_SOCKS5_PORT", "")
	if err := os.Unsetenv("PXY_SOCKS5_PORT"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PXY_CONF_FILE", "")
	t.Setenv("PXY_QUIET_MODE", "")
}

func TestMissingExplicitConfig(t *testing.T) {
	clearShortcut(t)
	if _, _, err := Load("/nonexistent/pxy.yaml", "/usr/local"); err == nil {
		t.Fatal("missing explicit config was silently ignored")
	}
}

func TestLoadPrecedence(t *testing.T) {
	clearShortcut(t)
	dir := t.TempDir()
	t.Chdir(dir)
	home, prefix := filepath.Join(dir, "home"), filepath.Join(dir, "prefix")
	t.Setenv("HOME", home)
	var paths []string
	for _, location := range []string{dir, filepath.Join(home, ".pxy"), filepath.Join(prefix, "etc")} {
		for _, name := range []string{Filename, "pxy.yml"} {
			paths = append(paths, filepath.Join(location, name))
		}
	}
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(minimalYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range paths {
		_, source, err := Load("", prefix)
		if err != nil {
			t.Fatal(err)
		}
		absolute, _ := filepath.Abs(source)
		if absolute != path {
			t.Fatalf("wanted %s, got %s", path, source)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInvalidDiscoveredConfigDoesNotFallback(t *testing.T) {
	clearShortcut(t)
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", filepath.Join(dir, "home"))
	if err := os.WriteFile(Filename, []byte("unknown: true\n"+minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("pxy.yml", []byte(minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load("", dir); err == nil || !strings.Contains(err.Error(), Filename) {
		t.Fatal("invalid first candidate must fail, not fall back:", err)
	}
}

func TestLegacyConfNotDiscovered(t *testing.T) {
	clearShortcut(t)
	dir := t.TempDir()
	t.Chdir(dir)
	home := filepath.Join(dir, "home")
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".pxy")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := "strict_chain\n[ProxyList]\nsocks5 127.0.0.1 1080\n"
	for _, path := range []string{"pxy.conf", filepath.Join(configDir, "pxy.conf")} {
		if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range configPaths(home, dir) {
		if filepath.Ext(path) == ".conf" {
			t.Fatalf("legacy candidate in discovery: %s", path)
		}
	}
	path := filepath.Join(configDir, Filename)
	if err := os.WriteFile(path, []byte(minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, source, err := Load("", dir); err != nil || source != path {
		t.Fatal("legacy files interfered with YAML discovery:", source, err)
	}
	// Explicit paths remain extension-agnostic, but never accept legacy syntax.
	if _, _, err := Load("pxy.conf", dir); err == nil {
		t.Fatal("explicit legacy text was accepted")
	}
}

func TestLoadExplicitAndEnvironment(t *testing.T) {
	clearShortcut(t)
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	if err := os.WriteFile(path, []byte(minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PXY_CONF_FILE", path)
	t.Setenv("PXY_QUIET_MODE", "1")
	c, source, err := Load("", dir)
	if err != nil || source != path || !c.Quiet {
		t.Fatal(c, source, err)
	}
	if _, _, err := Load(filepath.Join(dir, "missing.yaml"), dir); err == nil {
		t.Fatal("explicit missing file fell back to environment")
	}
	if err := os.WriteFile(path, []byte("unknown: true\n"+minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load("", dir); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatal("configuration error must identify its file:", err)
	}
}

func TestExampleConfiguration(t *testing.T) {
	f, err := os.Open("../../pxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Parse(f); err != nil {
		t.Fatal(err)
	}
}

func TestShadowsocksProxy(t *testing.T) {
	psk32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	c, err := Parse(strings.NewReader(`
proxies:
  - type: ss
    host: 127.0.0.1
    port: 8388
    method: chacha20-ietf-poly1305
    password: secret
  - type: ss
    host: 127.0.0.1
    port: 8389
    method: 2022-blake3-aes-256-gcm
    password: ` + psk32 + `
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Proxies) != 2 {
		t.Fatalf("want 2 proxies, got %d", len(c.Proxies))
	}
	if c.Proxies[0].Method != "chacha20-ietf-poly1305" || c.Proxies[0].Password != "secret" {
		t.Fatalf("proxy 0 = %+v", c.Proxies[0])
	}
	if c.Proxies[1].Method != "2022-blake3-aes-256-gcm" || c.Proxies[1].Password != psk32 {
		t.Fatalf("proxy 1 = %+v", c.Proxies[1])
	}
	// JSON round-trip as the broker does.
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var brokerConfig Config
	if err := json.Unmarshal(data, &brokerConfig); err != nil {
		t.Fatal(err)
	}
	if brokerConfig.Proxies[0].Method != c.Proxies[0].Method {
		t.Fatalf("Method lost in JSON round-trip: %v", brokerConfig.Proxies[0])
	}
	if brokerConfig.Proxies[1].Method != c.Proxies[1].Method {
		t.Fatalf("Method lost in JSON round-trip: %v", brokerConfig.Proxies[1])
	}
}
