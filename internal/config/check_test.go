package config

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestCommentFailedProxiesBlock(t *testing.T) {
	original := "# top\r\nchain:\r\n  length: 2 # unchanged\r\nproxies:\r\n  # existing comment\r\n  - type: socks5 # first\r\n    host: 127.0.0.1\r\n    port: 1080\r\n  - \"http://127.0.0.2:8080\" # second\r\nquiet: true # tail\r\n"
	want := "# top\r\nchain:\r\n  length: 2 # unchanged\r\nproxies:\r\n  # existing comment\r\n  # - type: socks5 # first\r\n    # host: 127.0.0.1\r\n    # port: 1080\r\n  - \"http://127.0.0.2:8080\" # second\r\nquiet: true # tail\r\n"
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := CommentFailedProxies(context.Background(), path, []byte(original), []int{0}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("file = %q, want %q", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640", info.Mode().Perm())
	}
	// Runtime validation must not prevent writing the requested comments.
	if _, err := Parse(bytes.NewReader(got)); err == nil {
		t.Fatal("expected chain.length to exceed the remaining proxies")
	}
}

func TestCommentFailedProxiesSequences(t *testing.T) {
	tests := []struct {
		name, input string
		failed      []int
		wantHosts   []string
		wantText    []string
	}{
		{
			name:   "flow middle",
			input:  "# keep\nproxies: [socks5://127.0.0.1:1080, {type: http, host: 127.0.0.2, port: 8080}, socks5://127.0.0.3:1080] # tail\n",
			failed: []int{1}, wantHosts: []string{"127.0.0.1", "127.0.0.3"},
			wantText: []string{"# keep", "# {type: http, host: 127.0.0.2, port: 8080}", "# tail"},
		},
		{
			name:   "flow last with existing comment",
			input:  "proxies: [socks5://127.0.0.1:1080, # keep this\n  'http://127.0.0.2:8080']\n",
			failed: []int{1}, wantHosts: []string{"127.0.0.1"},
			wantText: []string{"# keep this", "# 'http://127.0.0.2:8080'"},
		},
		{
			name:   "all flow entries",
			input:  "chain: {length: 2}\nproxies: [socks5://127.0.0.1:1080, http://127.0.0.2:8080]\n",
			failed: []int{0, 1}, wantHosts: []string{},
			wantText: []string{"chain: {length: 2}", "# socks5://127.0.0.1:1080", "# http://127.0.0.2:8080"},
		},
		{
			name:   "all block entries",
			input:  "proxies:\n- socks5://127.0.0.1:1080\n- http://127.0.0.2:8080\nquiet: true\n",
			failed: []int{0, 1}, wantHosts: []string{},
			wantText: []string{"# - socks5://127.0.0.1:1080", "# - http://127.0.0.2:8080", "quiet: true"},
		},
		{
			name:   "alias entry",
			input:  "proxies:\n  - &first {type: socks5, host: 127.0.0.1, port: 1080}\n  - *first # alias\n  - http://127.0.0.2:8080\n",
			failed: []int{1}, wantHosts: []string{"127.0.0.1", "127.0.0.2"},
			wantText: []string{"&first", "# - *first # alias"},
		},
		{
			name:   "sequence alias",
			input:  "localname: &items [socks5://127.0.0.1:1080, http://127.0.0.2:8080]\nproxies: *items\n",
			failed: []int{0}, wantHosts: []string{"127.0.0.2"},
			wantText: []string{"localname: &items [socks5://127.0.0.1:1080, http://127.0.0.2:8080]", "# *items", "# socks5://127.0.0.1:1080"},
		},
		{
			name:   "merged mapping",
			input:  "<<: &defaults\n  proxies:\n    - socks5://127.0.0.1:1080\n    - http://127.0.0.2:8080\nquiet: true\n",
			failed: []int{0}, wantHosts: []string{"127.0.0.2"},
			wantText: []string{"<<: &defaults", "# - socks5://127.0.0.1:1080", "quiet: true"},
		},
		{
			name:   "multiline flow mapping",
			input:  "proxies: [{type: socks5,\n    host: 127.0.0.1, # existing\n    port: 1080}, http://127.0.0.2:8080]\n",
			failed: []int{0}, wantHosts: []string{"127.0.0.2"},
			wantText: []string{"# {type: socks5,", "# host: 127.0.0.1, # existing", "# port: 1080}"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tt.input), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := CommentFailedProxies(context.Background(), path, []byte(tt.input), tt.failed); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var parsed fileConfig
			if err := yaml.Unmarshal(got, &parsed); err != nil {
				t.Fatalf("invalid resulting YAML: %v", err)
			}
			hosts := make([]string, 0, len(parsed.Proxies))
			for _, proxy := range parsed.Proxies {
				hosts = append(hosts, proxy.Host)
			}
			if !reflect.DeepEqual(hosts, tt.wantHosts) {
				t.Fatalf("hosts = %v, want %v", hosts, tt.wantHosts)
			}
			for _, text := range tt.wantText {
				if !strings.Contains(string(got), text) {
					t.Fatalf("missing %q in %q", text, got)
				}
			}
		})
	}
}

func TestCommentFailedProxiesRejectsDanglingAlias(t *testing.T) {
	original := []byte("proxies:\n  - &first socks5://127.0.0.1:1080\n  - *first\n")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CommentFailedProxies(context.Background(), path, original, []int{0}); err == nil {
		t.Fatal("expected dangling alias to prevent writing")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("configuration changed after rejected update: %q, %v", got, err)
	}
}

func TestCommentFailedProxiesNoWrite(t *testing.T) {
	original := []byte(minimalYAML)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommentFailedProxies(context.Background(), path, original, nil); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
		t.Fatalf("no-failure check modified the file: %v", err)
	}
	changed := []byte(minimalYAML + "quiet: true\n")
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CommentFailedProxies(context.Background(), path, original, []int{0}); err == nil {
		t.Fatal("expected stale snapshot to be rejected")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, changed) {
		t.Fatalf("concurrent change was overwritten: %q, %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := CommentFailedProxies(ctx, path, changed, []int{0}); err != context.Canceled {
		t.Fatalf("cancelled check = %v", err)
	}
	got, err = os.ReadFile(path)
	if err != nil || !bytes.Equal(got, changed) {
		t.Fatalf("cancelled check changed the file: %q, %v", got, err)
	}
}

func TestLoadForCheckSymlinkAndEnvironment(t *testing.T) {
	t.Setenv("PXY_SOCKS5_PORT", "")
	if err := os.Unsetenv("PXY_SOCKS5_PORT"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PXY_QUIET_MODE", "1")
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yaml")
	other := filepath.Join(dir, "other.yaml")
	link := filepath.Join(dir, "config.yaml")
	original := []byte(minimalYAML)
	for _, path := range []string{target, other} {
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg, selected, snapshot, err := LoadForCheck(link, dir)
	if err != nil {
		t.Fatal(err)
	}
	if selected != target || !bytes.Equal(snapshot, original) || !cfg.Quiet {
		t.Fatalf("unexpected resolved path, snapshot or quiet setting: %q", selected)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if err := CommentFailedProxies(context.Background(), selected, snapshot, []int{0}); err != nil {
		t.Fatal(err)
	}
	untouched, err := os.ReadFile(other)
	if err != nil || !bytes.Equal(untouched, original) {
		t.Fatalf("replacement symlink target was modified: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || bytes.Equal(got, original) {
		t.Fatalf("original target was not updated: %v", err)
	}
	t.Setenv("PXY_SOCKS5_PORT", "1080")
	if _, _, _, err := LoadForCheck(link, dir); err == nil {
		t.Fatal("environment source should be rejected")
	}
}

func TestLoadForCheckDoesNotExposeSecrets(t *testing.T) {
	t.Setenv("PXY_SOCKS5_PORT", "")
	if err := os.Unsetenv("PXY_SOCKS5_PORT"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("proxies:\n  - type: secret-invalid-proxy-type\n    host: 127.0.0.1\n    port: 1080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := LoadForCheck(path, "")
	if err == nil || strings.Contains(err.Error(), "secret-invalid-proxy-type") {
		t.Fatalf("unsafe error: %v", err)
	}
}

func TestCommentFailedProxiesKeepsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yaml")
	link := filepath.Join(dir, "link.yaml")
	original := []byte(minimalYAML)
	if err := os.WriteFile(target, original, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target.yaml", link); err != nil {
		t.Fatal(err)
	}
	if err := CommentFailedProxies(context.Background(), link, original, []int{0}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || bytes.Equal(got, original) {
		t.Fatalf("target was not updated: %v", err)
	}
	targetInfo, err := os.Stat(target)
	if err != nil || targetInfo.Mode().Perm() != 0o640 {
		t.Fatalf("target permissions changed: %v", err)
	}
}
