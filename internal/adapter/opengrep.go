package adapter

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cybedefend/cybedefend-scanners/internal/sarif"
)

// DefaultOpengrepRulesDir is where the opengrep image bundles our rules.
const DefaultOpengrepRulesDir = "/opt/cybedefend-scanners/rules/opengrep"

// OpengrepConfigEnv overrides the rules: a path, or several, comma-separated.
const OpengrepConfigEnv = "OPENGREP_CONFIG"

// OpengrepInterfileEnv chooses whether the taint rules follow a value across
// functions and files. true turns the cross-file analysis on, false off: every
// rule then runs within one function, as before Opengrep 2, faster and in far
// less memory. Unset or auto, the scanner decides from the memory it may use
// (see OpengrepInterfileMinMemory).
const OpengrepInterfileEnv = "OPENGREP_INTERFILE"

// OpengrepInterfileMinMemory is the memory, in bytes, below which the
// automatic mode runs the rules one file at a time: the cross-file analysis
// needs 1.5 to 4.5 GB on repositories of a few thousand files.
const OpengrepInterfileMinMemory = 4 << 30

// Opengrep runs Opengrep (LGPL-2.1) on our own rules only. Registry rule sets
// (`auto`, `p/…`, `r/…`) carry the Semgrep Rules License and are never named.
type Opengrep struct {
	// RulesDir is the --config used when OPENGREP_CONFIG is unset.
	RulesDir string
	// perFile runs every rule within one file at a time: the supplement of a
	// run whose cross-file analysis ran out of time (see Supplement).
	perFile bool
}

// OpengrepInterfileTimeout is how long, in seconds, the cross-file analysis
// of one rule may run. A rule that exceeds it reports nothing at all, so the
// adapter runs it again within each file (see Supplement).
const OpengrepInterfileTimeout = "300"

// opengrepSupplementReason is logged when the supplement runs.
const opengrepSupplementReason = "the cross-file analysis of some rules ran out of time, ran them again one file at a time"

// OpengrepInterfileShare is the share of the scan's timeout the run with
// --enable-interfile gets. On some files that analysis runs on after
// --interfile-timeout, until the process is killed (dropbear's libtomcrypt
// anubis.c, with any cross-file taint rule): the rest of the timeout then
// goes to the rules run one file at a time (see DeadlineFallback).
const OpengrepInterfileShare = 2.0 / 3

// opengrepDeadlineReason is logged when the run one file at a time replaces
// a cross-file run that used up its share of the timeout.
const opengrepDeadlineReason = "the cross-file analysis did not finish in its share of the timeout, ran the rules again one file at a time"

// opengrepKilledReason is logged when the run one file at a time replaces a
// cross-file run that a signal killed, most often for lack of memory.
const opengrepKilledReason = "the cross-file analysis was killed (out of memory?), ran the rules again one file at a time"

func init() { Register(Opengrep{}) }

// Name implements Adapter.
func (Opengrep) Name() string { return "opengrep" }

// Type implements Adapter.
func (Opengrep) Type() ImportType { return TypeSAST }

// ForwardedEnv implements EnvForwarder: OPENGREP_CONFIG and
// OPENGREP_INTERFILE, so that Command and Configured can read them. Since 2.0
// Opengrep is one static binary that unpacks nothing, so no cache directory
// is passed.
func (Opengrep) ForwardedEnv() []string {
	return []string{OpengrepConfigEnv, OpengrepInterfileEnv}
}

// Configured implements EnvConfiguredAdapter. OPENGREP_INTERFILE=false runs
// every rule one file at a time from the start, with no cross-file analysis
// and so no supplement and no fallback; true runs the cross-file analysis
// whatever the memory. Unset or auto, the cross-file analysis runs only when
// the scanner may use at least OpengrepInterfileMinMemory, or when that
// cannot be read.
func (o Opengrep) Configured(env map[string]string) (Adapter, string, error) {
	switch strings.ToLower(strings.TrimSpace(env[OpengrepInterfileEnv])) {
	case "true", "1", "yes", "on":
		return o, "", nil
	case "false", "0", "no", "off":
		o.perFile = true
		return o, "", nil
	case "", "auto":
		mem, ok := availableMemory()
		if !ok {
			return o, "", nil
		}
		gb := float64(mem) / (1 << 30)
		if mem < OpengrepInterfileMinMemory {
			o.perFile = true
			return o, fmt.Sprintf("%.1f GB of memory, under %d GB: the rules run one file at a time, without the cross-file analysis (%s=true forces it)", gb, OpengrepInterfileMinMemory>>30, OpengrepInterfileEnv), nil
		}
		return o, fmt.Sprintf("%.1f GB of memory: the rules follow values across files (%s=false turns it off)", gb, OpengrepInterfileEnv), nil
	}
	return nil, "", fmt.Errorf("%s must be auto, true or false", OpengrepInterfileEnv)
}

// SuccessExitCodes implements Adapter: Opengrep exits 0 with findings unless
// --error is given, which this adapter never does.
func (Opengrep) SuccessExitCodes() []int { return []int{0} }

// Command implements Adapter. Opengrep sends no metrics and, since 2.0, has
// no version check either: nothing is needed to keep the run off the network.
// --enable-interfile makes the taint rules that set options.taint_interfile
// follow a value across functions and files; without it they stay within one
// function. --interfile-timeout bounds that analysis for each rule, so that
// one rule cannot take the whole run's time on a very large repository.
func (o Opengrep) Command(src, out string, env map[string]string) ([]string, bool) {
	argv := []string{"opengrep", "scan"}
	for _, c := range o.configs(env[OpengrepConfigEnv]) {
		argv = append(argv, "--config", c)
	}
	if !o.perFile {
		argv = append(argv, "--enable-interfile", "--interfile-timeout", OpengrepInterfileTimeout)
	}
	argv = append(argv, "--sarif", "--output", out, src)
	return argv, false
}

// Supplement implements SupplementAdapter. Opengrep exits 0 when the
// cross-file analysis of a rule runs out of time, and that rule then reports
// nothing: the SARIF only carries a « Timeout » notification naming it. The
// supplement is the same rules without --enable-interfile; only the results
// of the rules that timed out are kept, the others already reported.
func (o Opengrep) Supplement(l *sarif.Log) (Adapter, func(*sarif.Result) bool, string, bool) {
	if o.perFile {
		return nil, nil, "", false
	}
	timedOut := opengrepInterfileTimeouts(l)
	if len(timedOut) == 0 {
		return nil, nil, "", false
	}
	alt := o
	alt.perFile = true
	keep := func(r *sarif.Result) bool {
		var id string
		if json.Unmarshal(r.Extra["ruleId"], &id) != nil {
			return false
		}
		return timedOut[id]
	}
	return alt, keep, opengrepSupplementReason, true
}

// DeadlineFallback implements DeadlineFallbackAdapter: the cross-file run
// gets OpengrepInterfileShare of the timeout, and the run one file at a time,
// which Opengrep bounds per file and which needs far less memory, the rest,
// or what is left when a signal killed the first run. That run has no
// fallback itself.
func (o Opengrep) DeadlineFallback() (float64, Adapter, string, string) {
	if o.perFile {
		return 0, nil, "", ""
	}
	alt := o
	alt.perFile = true
	return OpengrepInterfileShare, alt, opengrepDeadlineReason, opengrepKilledReason
}

// opengrepInterfileTimeouts returns the ids of the rules whose cross-file
// analysis timed out, as Opengrep names them in its results. Its notification
// reads « Timeout when running <rule id>: »; the timeout of a rule on one
// file reads « … <rule id> on <path>: » and is not one of these.
func opengrepInterfileTimeouts(l *sarif.Log) map[string]bool {
	const prefix = "Timeout when running "
	ids := map[string]bool{}
	for i := range l.Runs {
		var invocations []struct {
			Notifications []struct {
				Descriptor struct {
					ID string `json:"id"`
				} `json:"descriptor"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"toolExecutionNotifications"`
		}
		if json.Unmarshal(l.Runs[i].Extra["invocations"], &invocations) != nil {
			continue
		}
		for _, inv := range invocations {
			for _, n := range inv.Notifications {
				text := strings.TrimSpace(n.Message.Text)
				if n.Descriptor.ID != "Timeout" || !strings.HasPrefix(text, prefix) {
					continue
				}
				id := strings.TrimSuffix(strings.TrimPrefix(text, prefix), ":")
				if id != "" && !strings.ContainsAny(id, " \t\n") {
					ids[id] = true
				}
			}
		}
	}
	return ids
}

// configs returns the rule paths. A registry name in OPENGREP_CONFIG is
// dropped; when nothing is left, the bundled rules are used.
func (o Opengrep) configs(override string) []string {
	var paths []string
	for _, p := range strings.Split(override, ",") {
		p = strings.TrimSpace(p)
		if p == "" || isRegistryConfig(p) {
			continue
		}
		paths = append(paths, p)
	}
	if len(paths) > 0 {
		return paths
	}
	if o.RulesDir != "" {
		return []string{o.RulesDir}
	}
	return []string{DefaultOpengrepRulesDir}
}

// isRegistryConfig reports a --config value that Opengrep fetches from a
// rule registry rather than reads from disk.
func isRegistryConfig(c string) bool {
	return c == "auto" || strings.HasPrefix(c, "p/") || strings.HasPrefix(c, "r/") ||
		strings.HasPrefix(c, "s/") || strings.Contains(c, "://")
}

// RewriteSARIF implements SARIFRewriter. Opengrep, like Semgrep, prefixes the
// id of every rule with the dotted path of the directory of its rule file
// (relative to its working directory when under it): the bundled python-eval
// comes out as opt.cybedefend-scanners.rules.opengrep.python-eval. The platform
// keys findings on the rule id, so the prefix of each --config this adapter
// passed is removed from the rule ids of Opengrep's runs; any other id is kept.
func (o Opengrep) RewriteSARIF(l *sarif.Log, src string, env map[string]string) int {
	var prefixes []string
	seen := map[string]bool{}
	for _, c := range o.configs(env[OpengrepConfigEnv]) {
		for _, p := range opengrepRulePrefixes(c, src) {
			if !seen[p] {
				seen[p] = true
				prefixes = append(prefixes, p+".")
			}
		}
	}
	// The longest prefix first: /r and /r/sub may both be --config.
	sort.SliceStable(prefixes, func(i, j int) bool { return len(prefixes[i]) > len(prefixes[j]) })
	rename := func(id string) (string, bool) {
		for _, p := range prefixes {
			if strings.HasPrefix(id, p) && len(id) > len(p) {
				return id[len(p):], true
			}
		}
		return "", false
	}
	return sarif.RenameRuleIDs(l, func(run *sarif.Run) func(string) (string, bool) {
		name := strings.ToLower(run.Tool.Driver.Name)
		if !strings.Contains(name, "opengrep") && !strings.Contains(name, "semgrep") {
			return nil
		}
		return rename
	})
}

// opengrepRulePrefixes returns the dotted prefixes Opengrep may give the rules
// of one --config (without the trailing dot): the path as given, the absolute
// path, and the path relative to src, the tool's working directory. A rule
// file's prefix is its directory's. Each is the path with "/" read as "." and
// its leading dots and slashes removed, as Semgrep computes it.
func opengrepRulePrefixes(config, src string) []string {
	p := filepath.Clean(config)
	if ext := strings.ToLower(filepath.Ext(p)); ext == ".yaml" || ext == ".yml" {
		p = filepath.Dir(p)
	}
	forms := []string{p}
	abs := p
	if !filepath.IsAbs(p) && src != "" {
		abs = filepath.Join(src, p)
	}
	forms = append(forms, abs)
	if src != "" && filepath.IsAbs(abs) {
		if rel, err := filepath.Rel(filepath.Clean(src), abs); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			forms = append(forms, rel)
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range forms {
		d := strings.TrimLeft(strings.ReplaceAll(filepath.ToSlash(f), "/", "."), "./")
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}
