package config

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// LoadForCheck loads the same file as Load and returns its resolved absolute
// path and exact bytes. The environment proxy shortcut cannot be edited.
func LoadForCheck(explicit, prefix string) (Config, string, []byte, error) {
	if _, ok := os.LookupEnv("PXY_SOCKS5_PORT"); ok {
		return Config{}, "", nil, fmt.Errorf("cannot check an environment proxy: unset PXY_SOCKS5_PORT to select a YAML configuration")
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
		absolute, err := filepath.Abs(path)
		if err != nil {
			return Config{}, "", nil, fmt.Errorf("resolve configuration path: %w", err)
		}
		target, err := filepath.EvalSymlinks(absolute)
		if err != nil {
			if explicit != "" || !os.IsNotExist(err) {
				return Config{}, "", nil, err
			}
			continue
		}
		f, err := os.Open(target)
		if err != nil {
			if explicit != "" || !os.IsNotExist(err) {
				return Config{}, "", nil, err
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
		closeErr := f.Close()
		if readErr != nil {
			return Config{}, "", nil, fmt.Errorf("read configuration: %w", readErr)
		}
		if closeErr != nil {
			return Config{}, "", nil, fmt.Errorf("close configuration: %w", closeErr)
		}
		c, err := Parse(bytes.NewReader(data))
		if err != nil {
			return Config{}, "", nil, fmt.Errorf("invalid YAML configuration (details omitted to protect secrets)")
		}
		if os.Getenv("PXY_QUIET_MODE") == "1" {
			c.Quiet = true
		}
		return c, target, data, nil
	}
	return Config{}, "", nil, fmt.Errorf("no YAML configuration found (pxy.yaml, pxy.yml); create one with --write-config PATH or select one with --file PATH")
}

type sourceEdit struct {
	start, end int
	text       string
}

// CommentFailedProxies comments out the indexed proxy entries without rewriting
// other YAML. It refuses a stale snapshot or a change that would invalidate YAML
// aliases, and atomically replaces the resolved file, not a symlink to it.
// Concurrent changes and cancellation are checked immediately before rename.
func CommentFailedProxies(ctx context.Context, path string, original []byte, failed []int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(failed) == 0 {
		return nil
	}
	updated, err := commentProxyEntries(original, failed)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve configuration: %w", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("stat configuration: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("configuration is not a regular file")
	}
	current, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	if !bytes.Equal(current, original) {
		return fmt.Errorf("configuration changed since it was loaded")
	}
	f, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary configuration: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(updated); err == nil {
		err = f.Chmod(info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky))
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write temporary configuration: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Check both the symlink resolution and the target identity: replacing the
	// path with an equal-content file must not overwrite somebody else's file.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != target {
		return fmt.Errorf("configuration path changed since it was loaded")
	}
	latestInfo, err := os.Stat(target)
	if err != nil || !os.SameFile(info, latestInfo) || latestInfo.Mode() != info.Mode() {
		return fmt.Errorf("configuration changed since it was loaded")
	}
	current, err = os.ReadFile(target)
	if err != nil || !bytes.Equal(current, original) {
		return fmt.Errorf("configuration changed since it was loaded")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("replace configuration: %w", err)
	}
	return nil
}

func commentProxyEntries(original []byte, failed []int) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(original, &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("cannot locate proxies in configuration")
	}
	seq := findProxySequence(doc.Content[0], make(map[*yaml.Node]bool))
	source := seq
	if seq != nil && seq.Kind == yaml.AliasNode {
		seq = seq.Alias
	}
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("cannot safely edit an indirect proxies sequence")
	}
	selected := make([]bool, len(seq.Content))
	for _, index := range failed {
		if index < 0 || index >= len(selected) || selected[index] {
			return nil, fmt.Errorf("invalid failed proxy index")
		}
		selected[index] = true
	}
	lines := lineStarts(original)
	newline := "\n"
	if bytes.Contains(original, []byte("\r\n")) {
		newline = "\r\n"
	}
	var edits []sourceEdit
	var err error
	if source.Kind == yaml.AliasNode {
		edits, err = aliasProxyEdits(original, lines, source, seq, selected, newline)
	} else if seq.Style&yaml.FlowStyle != 0 {
		edits, err = flowProxyEdits(original, lines, seq, selected, newline)
	} else {
		edits, err = blockProxyEdits(original, lines, seq, selected, newline)
	}
	if err != nil {
		return nil, err
	}
	sort.SliceStable(edits, func(i, j int) bool {
		if edits[i].start == edits[j].start {
			return edits[i].end > edits[j].end
		}
		return edits[i].start > edits[j].start
	})
	updated := append([]byte(nil), original...)
	for _, edit := range edits {
		if edit.start < 0 || edit.end < edit.start || edit.end > len(updated) {
			return nil, fmt.Errorf("cannot safely edit proxy entries")
		}
		updated = append(updated[:edit.start], append([]byte(edit.text), updated[edit.end:]...)...)
	}
	// Re-parse without the runtime validation that would reject an empty list
	// or an unchanged chain.length. Compare the entire decoded configuration,
	// including aliases, so that no unrelated value can silently change.
	var before, after fileConfig
	if yaml.Unmarshal(original, &before) != nil || yaml.Unmarshal(updated, &after) != nil {
		return nil, fmt.Errorf("cannot comment proxies without invalidating YAML or an alias")
	}
	remaining := make([]Proxy, 0, len(before.Proxies))
	for i, proxy := range before.Proxies {
		if !selected[i] {
			remaining = append(remaining, proxy)
		}
	}
	before.Proxies = remaining
	if len(after.Proxies) == 0 {
		after.Proxies = []Proxy{}
	}
	if !reflect.DeepEqual(before, after) {
		return nil, fmt.Errorf("cannot comment proxies without changing other configuration")
	}
	return updated, nil
}

// The YAML decoder accepts merge keys. Look up direct keys first, then merge
// sources in order, just as decoding a mapping does.
func findProxySequence(node *yaml.Node, seen map[*yaml.Node]bool) *yaml.Node {
	if node == nil || seen[node] {
		return nil
	}
	seen[node] = true
	if node.Kind == yaml.AliasNode {
		return findProxySequence(node.Alias, seen)
	}
	if node.Kind == yaml.SequenceNode {
		for _, item := range node.Content {
			if result := findProxySequence(item, seen); result != nil {
				return result
			}
		}
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind == yaml.ScalarNode && key.Tag == "!!str" && key.Value == "proxies" {
			return node.Content[i+1]
		}
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Value == "<<" && key.Tag == "!!merge" {
			if result := findProxySequence(node.Content[i+1], seen); result != nil {
				return result
			}
		}
	}
	return nil
}

func lineStarts(data []byte) []int {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func nodeOffset(data []byte, lines []int, node *yaml.Node) (int, bool) {
	if node.Line < 1 || node.Line > len(lines) || node.Column < 1 {
		return 0, false
	}
	pos := lines[node.Line-1]
	for col := 1; col < node.Column; col++ {
		if pos >= len(data) || data[pos] == '\n' {
			return 0, false
		}
		_, size := utf8.DecodeRune(data[pos:])
		pos += size
	}
	return pos, true
}

func lineEnd(data []byte, start int) int {
	if n := bytes.IndexByte(data[start:], '\n'); n >= 0 {
		return start + n + 1
	}
	return len(data)
}

func blockProxyEdits(data []byte, lines []int, seq *yaml.Node, selected []bool, newline string) ([]sourceEdit, error) {
	markers := make([]int, len(seq.Content))
	indent := -1
	previousLine := 0
	for i, item := range seq.Content {
		found := false
		for line := item.Line - 1; line >= previousLine && line >= 0 && line < len(lines); line-- {
			start := lines[line]
			end := lineEnd(data, start)
			p := start
			for p < end && data[p] == ' ' {
				p++
			}
			if p < end && data[p] == '-' && p+1 < end && (data[p+1] == ' ' || data[p+1] == '\t' || data[p+1] == '\r' || data[p+1] == '\n') && (indent < 0 || p-start == indent) {
				markers[i] = line
				indent = p - start
				previousLine = line + 1
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("cannot safely locate a block proxy entry")
		}
	}
	endLine := len(lines)
	for line := markers[len(markers)-1] + 1; line < len(lines); line++ {
		start := lines[line]
		end := lineEnd(data, start)
		p := start
		for p < end && data[p] == ' ' {
			p++
		}
		if p == end || data[p] == '\r' || data[p] == '\n' || data[p] == '#' {
			continue
		}
		if p-start <= indent {
			endLine = line
			break
		}
	}
	var edits []sourceEdit
	for i, isFailed := range selected {
		if !isFailed {
			continue
		}
		end := endLine
		if i+1 < len(markers) {
			end = markers[i+1]
		}
		for line := markers[i]; line < end; line++ {
			start := lines[line]
			p := start
			for p < len(data) && (data[p] == ' ' || data[p] == '\t') {
				p++
			}
			if p < len(data) && data[p] != '#' && data[p] != '\r' && data[p] != '\n' {
				edits = append(edits, sourceEdit{p, p, "# "})
			}
		}
	}
	all := true
	for _, isFailed := range selected {
		all = all && isFailed
	}
	if all {
		pos := lines[markers[0]]
		edits = append(edits, sourceEdit{pos, pos, strings.Repeat(" ", indent+2) + "[]" + newline})
	}
	return edits, nil
}

func flowProxyEdits(data []byte, lines []int, seq *yaml.Node, selected []bool, newline string) ([]sourceEdit, error) {
	pos, ok := nodeOffset(data, lines, seq)
	if !ok {
		return nil, fmt.Errorf("cannot locate flow proxy sequence")
	}
	first, ok := nodeOffset(data, lines, seq.Content[0])
	if !ok || first < pos {
		return nil, fmt.Errorf("cannot locate flow proxy entry")
	}
	open := bytes.IndexByte(data[pos:first], '[')
	if open < 0 {
		return nil, fmt.Errorf("cannot locate flow proxy sequence")
	}
	open += pos
	var commas []int
	close := -1
	depth := 0
	quote := byte(0)
	comment := false
	for i := open + 1; i < len(data); i++ {
		c := data[i]
		if comment {
			if c == '\n' {
				comment = false
			}
			continue
		}
		if quote != 0 {
			if quote == '"' && c == '\\' {
				i++
			} else if c == quote {
				if quote == '\'' && i+1 < len(data) && data[i+1] == '\'' {
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch c {
		case '#':
			if i == open+1 || data[i-1] == ' ' || data[i-1] == '\t' || data[i-1] == '\n' || data[i-1] == '\r' {
				comment = true
			}
		case '\'', '"':
			if i == open+1 || strings.ContainsRune(" \t\r\n,[{", rune(data[i-1])) {
				quote = c
			}
		case '[', '{':
			depth++
		case ']':
			if depth == 0 {
				close = i
			} else {
				depth--
			}
		case '}':
			depth--
		case ',':
			if depth == 0 {
				commas = append(commas, i)
			}
		}
		if close >= 0 {
			break
		}
	}
	if close < 0 || len(commas) < len(selected)-1 || len(commas) > len(selected) {
		return nil, fmt.Errorf("cannot safely locate flow proxy entries")
	}
	var edits []sourceEdit
	for i, item := range seq.Content {
		start, ok := nodeOffset(data, lines, item)
		end := close
		if i < len(commas) {
			end = commas[i]
		}
		lower := open
		if i > 0 {
			lower = commas[i-1]
		}
		if !ok || start <= lower || start >= end {
			return nil, fmt.Errorf("cannot safely locate flow proxy entry")
		}
		if selected[i] {
			edits = append(edits, sourceEdit{start, start, newline + "# "})
			for p := start; p < end; p++ {
				if data[p] == '\n' && p+1 < end {
					q := p + 1
					for q < end && (data[q] == ' ' || data[q] == '\t') {
						q++
					}
					if q < end && data[q] != '#' && data[q] != '\r' && data[q] != '\n' {
						edits = append(edits, sourceEdit{q, q, "# "})
					}
				}
			}
			if end == start || data[end-1] != '\n' {
				edits = append(edits, sourceEdit{end, end, newline + "  "})
			}
		}
		if i < len(commas) {
			keep := !selected[i]
			hasNext := false
			for j := i + 1; j < len(selected); j++ {
				hasNext = hasNext || !selected[j]
			}
			if !keep || !hasNext {
				edits = append(edits, sourceEdit{commas[i], commas[i] + 1, ""})
			}
		}
	}
	return edits, nil
}

// A sequence alias has no individual entries at its use site. Materialize the
// sequence there, retaining the alias spelling as a comment; its anchor and
// all of the anchor's original comments remain untouched.
func aliasProxyEdits(data []byte, lines []int, source, seq *yaml.Node, selected []bool, newline string) ([]sourceEdit, error) {
	start, ok := nodeOffset(data, lines, source)
	alias := "*" + source.Value
	if !ok || start+len(alias) > len(data) || string(data[start:start+len(alias)]) != alias {
		return nil, fmt.Errorf("cannot safely locate proxy sequence alias")
	}
	var out strings.Builder
	out.WriteString("[")
	out.WriteString(newline)
	out.WriteString("  # ")
	out.WriteString(alias)
	out.WriteString(newline)
	for i, item := range seq.Content {
		expanded, err := expandProxyNode(item, make(map[*yaml.Node]bool))
		if err != nil {
			return nil, err
		}
		encoded, err := yaml.Marshal(expanded)
		if err != nil {
			return nil, fmt.Errorf("cannot materialize proxy sequence alias")
		}
		value := strings.TrimSuffix(string(encoded), "\n")
		parts := strings.SplitSeq(value, "\n")
		for part := range parts {
			out.WriteString("  ")
			if selected[i] {
				out.WriteString("# ")
			}
			out.WriteString(part)
			out.WriteString(newline)
		}
		if !selected[i] {
			for j := i + 1; j < len(selected); j++ {
				if !selected[j] {
					// A comma may appear on its own line in a flow sequence.
					out.WriteString("  ,")
					out.WriteString(newline)
					break
				}
			}
		}
	}
	out.WriteString("  ]")
	return []sourceEdit{{start, start + len(alias), out.String()}}, nil
}

func expandProxyNode(node *yaml.Node, active map[*yaml.Node]bool) (*yaml.Node, error) {
	if node == nil || active[node] {
		return nil, fmt.Errorf("cannot materialize recursive proxy alias")
	}
	active[node] = true
	defer delete(active, node)
	if node.Kind == yaml.AliasNode {
		return expandProxyNode(node.Alias, active)
	}
	copyNode := *node
	copyNode.Anchor = ""
	copyNode.Alias = nil
	copyNode.HeadComment = ""
	copyNode.LineComment = ""
	copyNode.FootComment = ""
	if node.Kind == yaml.MappingNode || node.Kind == yaml.SequenceNode {
		copyNode.Style |= yaml.FlowStyle
	}
	copyNode.Content = make([]*yaml.Node, len(node.Content))
	for i, child := range node.Content {
		var err error
		copyNode.Content[i], err = expandProxyNode(child, active)
		if err != nil {
			return nil, err
		}
	}
	return &copyNode, nil
}
