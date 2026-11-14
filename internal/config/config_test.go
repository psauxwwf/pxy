package config

import (
	"encoding/json"
	"net"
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
  remote_subnet: 198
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
	if c.Mode != "strict" || !c.ProxyDNS || !c.Quiet || c.RemoteSubnet != 198 ||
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
		"unknown: true", "chain: {mode: other}", "chain: {length: 0}",
		"chain: {length: -1}", "chain: {lenght: 1}", "chain: {mode: [strict]}",
		"dns: {remote_subnet: 256}", "dns: {remote_subnet: -1}",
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
		"proxies: [{type: socks5, host: localhost, port: 1080}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 70000}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 0}]",
		"proxies: [{type: unknown, host: 127.0.0.1, port: 1080}]",
		"proxies: [{type: socks5, host: 127.0.0.1}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, user: typo}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, password: secret}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, username: \"a\\0b\"}]",
		"proxies: [{type: socks5, host: 127.0.0.1, port: 1080, username: '" + strings.Repeat("a", 256) + "'}]",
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
	t.Setenv("PROXYCHAINS_SOCKS5_PORT", "1088")
	t.Setenv("PROXYCHAINS_SOCKS5_HOST", "127.0.0.2")
	t.Setenv("PROXYCHAINS_DNS", "1")
	c, source, err := Load("missing.yaml", "/nonexistent")
	if err != nil || source != "environment" || !c.ProxyDNS || c.Proxies[0].Port != 1088 {
		t.Fatal(c, source, err)
	}
	t.Setenv("PROXYCHAINS_SOCKS5_PORT", "0")
	if _, _, err := Load("", ""); err == nil {
		t.Fatal("accepted port zero")
	}
}

func clearShortcut(t *testing.T) {
	t.Helper()
	t.Setenv("PROXYCHAINS_SOCKS5_PORT", "")
	if err := os.Unsetenv("PROXYCHAINS_SOCKS5_PORT"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROXYCHAINS_CONF_FILE", "")
	t.Setenv("PROXYCHAINS_QUIET_MODE", "")
}

func TestMissingExplicitConfig(t *testing.T) {
	clearShortcut(t)
	if _, _, err := Load("/nonexistent/proxychains.yaml", "/usr/local"); err == nil {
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
	for _, location := range []string{dir, filepath.Join(home, ".proxychains"), filepath.Join(prefix, "etc")} {
		for _, name := range []string{Filename, "proxychains.yml"} {
			paths = append(paths, filepath.Join(location, name))
		}
	}
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(minimalYAML), 0600); err != nil {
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
	if err := os.WriteFile(Filename, []byte("unknown: true\n"+minimalYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("proxychains.yml", []byte(minimalYAML), 0600); err != nil {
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
	configDir := filepath.Join(home, ".proxychains")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy := "strict_chain\n[ProxyList]\nsocks5 127.0.0.1 1080\n"
	for _, path := range []string{"proxychains.conf", filepath.Join(configDir, "proxychains.conf")} {
		if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range configPaths(home, dir) {
		if filepath.Ext(path) == ".conf" {
			t.Fatalf("legacy candidate in discovery: %s", path)
		}
	}
	path := filepath.Join(configDir, Filename)
	if err := os.WriteFile(path, []byte(minimalYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, source, err := Load("", dir); err != nil || source != path {
		t.Fatal("legacy files interfered with YAML discovery:", source, err)
	}
	// Explicit paths remain extension-agnostic, but never accept legacy syntax.
	if _, _, err := Load("proxychains.conf", dir); err == nil {
		t.Fatal("explicit legacy text was accepted")
	}
}

func TestLoadExplicitAndEnvironment(t *testing.T) {
	clearShortcut(t)
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	if err := os.WriteFile(path, []byte(minimalYAML), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROXYCHAINS_CONF_FILE", path)
	t.Setenv("PROXYCHAINS_QUIET_MODE", "1")
	c, source, err := Load("", dir)
	if err != nil || source != path || !c.Quiet {
		t.Fatal(c, source, err)
	}
	if _, _, err := Load(filepath.Join(dir, "missing.yaml"), dir); err == nil {
		t.Fatal("explicit missing file fell back to environment")
	}
	if err := os.WriteFile(path, []byte("unknown: true\n"+minimalYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load("", dir); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatal("configuration error must identify its file:", err)
	}
}

func TestExampleConfiguration(t *testing.T) {
	f, err := os.Open("../../proxychains.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Parse(f); err != nil {
		t.Fatal(err)
	}
}
