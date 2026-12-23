package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/openexch/tools/market-sim/oms"
)

// sources answers the text of every non-test Go file of the module.
func sources(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		out[path] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// -describe is what the package manifest is written from: what it prints is the build's own constants and every
// environment key the program reads, no more and no fewer.
func TestDescribeStatesTheBuild(t *testing.T) {
	out, code := runMain(t, nil, "-describe")
	if code != 0 {
		t.Fatalf("-describe: exit %d, output %q", code, out)
	}
	var got map[string]any
	dec := json.NewDecoder(strings.NewReader(out))
	if err := dec.Decode(&got); err != nil || dec.More() {
		t.Fatalf("-describe printed %q, not one JSON object (%v)", out, err)
	}
	want := map[string]any{
		"provides": map[string]any{"market-sim-catalog": float64(catalogBinding)},
		"requires": map[string]any{"gateway-api": []any{float64(oms.APIVersion), float64(oms.APIVersion)}},
	}
	var keys []any
	for _, k := range envKeysInSource(t) {
		keys = append(keys, k)
	}
	want["settings"] = keys
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("-describe printed %v, want %v", got, want)
	}
}

// envKeysInSource answers the keys of every envOr call in the source, sorted.
func envKeysInSource(t *testing.T) []string {
	t.Helper()
	call := regexp.MustCompile(`envOr\(("[^"]*"|[^,)]*)`)
	set := map[string]bool{}
	for path, src := range sources(t) {
		for _, m := range call.FindAllStringSubmatch(src, -1) {
			if strings.HasPrefix(m[0], "envOr(key") {
				continue // its own definition
			}
			if !regexp.MustCompile(`^"[A-Z][A-Z0-9_]*"$`).MatchString(m[1]) {
				t.Fatalf("%s: envOr(%s): an environment key must be a literal, or -describe cannot be checked", path, m[1])
			}
			set[strings.Trim(m[1], `"`)] = true
		}
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		t.Fatal("no envOr call found")
	}
	return keys
}

// envOr is the only reader of the environment, so the keys it records are every key the program accepts. The one
// exception is no setting: systemd sets JOURNAL_STREAM, and logline reads it to know whether stderr is the journal.
func TestTheEnvironmentIsReadOnlyThroughEnvOr(t *testing.T) {
	read := regexp.MustCompile(`os\.(Getenv|LookupEnv|Environ)\(`)
	var where []string
	for path, src := range sources(t) {
		if path == "logline/logline.go" {
			src = strings.Replace(src, `os.Getenv("JOURNAL_STREAM")`, "", 1)
		}
		for range read.FindAllString(src, -1) {
			where = append(where, path)
		}
	}
	if !reflect.DeepEqual(where, []string{"main.go"}) || !strings.Contains(sources(t)["main.go"], "settingKeys[key] = true\n\tif v := os.Getenv(key);") {
		t.Fatalf("the environment is read at %v: only envOr in main.go may read it", where)
	}
}
