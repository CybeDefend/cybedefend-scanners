package adapter

import (
	"github.com/cybedefend/cybedefend-scanners/internal/sarif"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestOpengrepCommand(t *testing.T) {
	argv, onStdout := Opengrep{}.Command("/src", "/tmp/o.sarif", map[string]string{})
	want := []string{
		"opengrep", "scan",
		"--config", "/opt/cybedefend-scanners/rules/opengrep",
		"--enable-interfile", "--interfile-timeout", OpengrepInterfileTimeout,
		"--sarif", "--output", "/tmp/o.sarif",
		"/src",
	}
	if !reflect.DeepEqual(argv, want) {
		t.Fatalf("argv = %q\nwant  %q", argv, want)
	}
	if onStdout {
		t.Fatal("sarifOnStdout = true, want false")
	}
}

func TestOpengrepConfigOverride(t *testing.T) {
	argv, _ := Opengrep{}.Command("/src", "/tmp/o.sarif", map[string]string{"OPENGREP_CONFIG": "/r1, /r2,"})
	want := []string{
		"opengrep", "scan",
		"--config", "/r1", "--config", "/r2",
		"--enable-interfile", "--interfile-timeout", OpengrepInterfileTimeout,
		"--sarif", "--output", "/tmp/o.sarif",
		"/src",
	}
	if !reflect.DeepEqual(argv, want) {
		t.Fatalf("argv = %q\nwant  %q", argv, want)
	}
}

func TestOpengrepRulesDirField(t *testing.T) {
	argv, _ := Opengrep{RulesDir: "/rules"}.Command("/src", "/tmp/o.sarif", nil)
	if argv[2] != "--config" || argv[3] != "/rules" {
		t.Fatalf("argv = %q, want --config /rules", argv)
	}
}

func TestOpengrepNeverUsesRegistryRules(t *testing.T) {
	for _, env := range []map[string]string{
		{},
		{"OPENGREP_CONFIG": "auto,p/python,r/python.lang.eval,/ok"},
	} {
		argv, _ := Opengrep{}.Command("/src", "/tmp/o.sarif", env)
		for _, a := range argv {
			if a == "auto" || strings.HasPrefix(a, "p/") || strings.HasPrefix(a, "r/") {
				t.Errorf("env %v: argv %q names registry rules (%q)", env, argv, a)
			}
		}
	}
}

func TestOpengrepSuccessExitCodes(t *testing.T) {
	if got := (Opengrep{}).SuccessExitCodes(); !reflect.DeepEqual(got, []int{0}) {
		t.Fatalf("SuccessExitCodes() = %v, want [0]", got)
	}
}

func TestOpengrepIsRegisteredAsSAST(t *testing.T) {
	a, ok := Get("opengrep")
	if !ok {
		t.Fatal("opengrep is not registered")
	}
	if a.Type() != TypeSAST {
		t.Fatalf("type = %s, want sast", a.Type())
	}
	p, ok := a.(EnvForwarder)
	// Opengrep 2.x is one static binary: no cache directory to hand over.
	if want := []string{"OPENGREP_CONFIG", "OPENGREP_INTERFILE"}; !ok || !reflect.DeepEqual(p.ForwardedEnv(), want) {
		t.Fatalf("opengrep receives %v, want %v only", p.ForwardedEnv(), want)
	}
}

// timeoutSARIF is what Opengrep 2.1.0 writes when the cross-file analysis of
// rules.a ran out of time: no result for it, and a notification naming it.
// The second notification is the timeout of a rule on one file, which is not
// a cross-file one.
const timeoutSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep OSS"}},
"invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[
{"descriptor":{"id":"SemgrepWarning"},"level":"warning","message":{"text":"SemgrepWarning:\n rule rules.b: the interfile search stopped at depth 3"}},
{"descriptor":{"id":"Timeout"},"level":"warning","message":{"text":"Timeout when running rules.a:\n "}},
{"descriptor":{"id":"Timeout"},"level":"warning","message":{"text":"Timeout when running rules.c on app/big.py:\n "}}]}],
"results":[{"ruleId":"rules.b","message":{"text":"m"}}]}]}`

func TestOpengrepSupplementsTheRulesWhoseCrossFileAnalysisTimedOut(t *testing.T) {
	l, err := sarif.Parse(strings.NewReader(timeoutSARIF))
	if err != nil {
		t.Fatal(err)
	}
	alt, keep, reason, ok := Opengrep{}.Supplement(l)
	if !ok || reason == "" {
		t.Fatalf("Supplement = _, _, %q, %v, want a supplement", reason, ok)
	}
	argv, _ := alt.Command("/src", "/tmp/o.sarif", nil)
	for _, a := range argv {
		if a == "--enable-interfile" || a == "--interfile-timeout" {
			t.Fatalf("the supplement still runs across files: %q", argv)
		}
	}
	if alt.Name() != "opengrep" {
		t.Fatalf("the supplement is named %q", alt.Name())
	}
	second, err := sarif.Parse(strings.NewReader(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep OSS"}},"results":[
{"ruleId":"rules.a","message":{"text":"m"}},{"ruleId":"rules.b","message":{"text":"m"}},{"ruleId":"rules.c","message":{"text":"m"}},{"message":{"text":"m"}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var kept []bool
	for i := range second.Runs[0].Results {
		kept = append(kept, keep(&second.Runs[0].Results[i]))
	}
	if want := []bool{true, false, false, false}; !reflect.DeepEqual(kept, want) {
		t.Fatalf("kept = %v, want %v: only the rule that timed out across files", kept, want)
	}
	// The supplement is never supplemented.
	if _, _, _, ok := alt.(SupplementAdapter).Supplement(l); ok {
		t.Fatal("the supplement asked for a supplement")
	}
}

func TestOpengrepAsksForNoSupplementWithoutACrossFileTimeout(t *testing.T) {
	l, err := sarif.Parse(strings.NewReader(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep OSS"}},
"invocations":[{"toolExecutionNotifications":[
{"descriptor":{"id":"Timeout"},"level":"warning","message":{"text":"Timeout when running rules.c on app/big.py:\n "}}]}],"results":[]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := (Opengrep{}).Supplement(l); ok {
		t.Fatal("a per-file timeout asked for a supplement")
	}
}

func TestOpengrepFallsBackToOneFileAtATimeAtItsDeadline(t *testing.T) {
	share, alt, timedOut, killed := Opengrep{RulesDir: "/rules"}.DeadlineFallback()
	if share <= 0 || share >= 1 || alt == nil || timedOut == "" || killed == "" || timedOut == killed {
		t.Fatalf("DeadlineFallback = %v, %v, %q, %q", share, alt, timedOut, killed)
	}
	argv, _ := alt.Command("/src", "/tmp/o.sarif", nil)
	for _, a := range argv {
		if a == "--enable-interfile" || a == "--interfile-timeout" {
			t.Fatalf("the fallback still runs across files: %q", argv)
		}
	}
	if !strings.Contains(strings.Join(argv, " "), "--config /rules") {
		t.Fatalf("the fallback lost the rules: %q", argv)
	}
	// The run one file at a time has no deadline of its own.
	if s, a, _, _ := alt.(DeadlineFallbackAdapter).DeadlineFallback(); s != 0 || a != nil {
		t.Fatalf("the fallback has a fallback: %v, %v", s, a)
	}
}

// withMemory makes availableMemory answer mem (ok false: unknown) for one test.
func withMemory(t *testing.T, mem uint64, ok bool) {
	t.Helper()
	saved := availableMemory
	availableMemory = func() (uint64, bool) { return mem, ok }
	t.Cleanup(func() { availableMemory = saved })
}

func opengrepHasInterfile(a Adapter) bool {
	argv, _ := a.Command("/src", "/tmp/o.sarif", nil)
	return strings.Contains(strings.Join(argv, " "), "--enable-interfile")
}

func TestOpengrepInterfileIsForcedOnOrOff(t *testing.T) {
	withMemory(t, 1<<30, true) // forcing ignores the memory
	for _, v := range []string{"true", "1", " TRUE ", "on"} {
		a, note, err := Opengrep{}.Configured(map[string]string{OpengrepInterfileEnv: v})
		if err != nil || note != "" || !opengrepHasInterfile(a) {
			t.Errorf("%s=%q: %v, %q; want the cross-file analysis", OpengrepInterfileEnv, v, err, note)
		}
	}
	withMemory(t, 64<<30, true)
	for _, v := range []string{"false", "0", "off", "No"} {
		a, note, err := Opengrep{}.Configured(map[string]string{OpengrepInterfileEnv: v})
		if err != nil || note != "" || opengrepHasInterfile(a) {
			t.Fatalf("%s=%q: %v, %q; want the run one file at a time", OpengrepInterfileEnv, v, err, note)
		}
		// Off from the start: no share of the timeout, no supplement.
		if s, alt, _, _ := a.(DeadlineFallbackAdapter).DeadlineFallback(); s != 0 || alt != nil {
			t.Fatalf("%s=%q: the run still has a deadline fallback", OpengrepInterfileEnv, v)
		}
	}
	if _, _, err := (Opengrep{}).Configured(map[string]string{OpengrepInterfileEnv: "maybe"}); err == nil || !strings.Contains(err.Error(), OpengrepInterfileEnv) {
		t.Fatalf("err = %v, want one naming %s", err, OpengrepInterfileEnv)
	}
	if !slices.Contains(Opengrep{}.ForwardedEnv(), OpengrepInterfileEnv) {
		t.Fatalf("%s is not forwarded", OpengrepInterfileEnv)
	}
}

func TestOpengrepInterfileFollowsTheMemoryByDefault(t *testing.T) {
	for _, v := range []string{"", "auto", "AUTO"} {
		withMemory(t, 2<<30, true)
		a, note, err := Opengrep{}.Configured(map[string]string{OpengrepInterfileEnv: v})
		if err != nil || opengrepHasInterfile(a) || !strings.Contains(note, "2.0 GB") || !strings.Contains(note, "one file at a time") {
			t.Errorf("%q with 2 GB: %v, %q; want the run one file at a time, said", v, err, note)
		}
		withMemory(t, 8<<30, true)
		a, note, err = Opengrep{}.Configured(map[string]string{OpengrepInterfileEnv: v})
		if err != nil || !opengrepHasInterfile(a) || !strings.Contains(note, "8.0 GB") {
			t.Errorf("%q with 8 GB: %v, %q; want the cross-file analysis, said", v, err, note)
		}
	}
	// Exactly the threshold is enough.
	withMemory(t, OpengrepInterfileMinMemory, true)
	if a, _, _ := (Opengrep{}).Configured(nil); !opengrepHasInterfile(a) {
		t.Error("at the threshold: no cross-file analysis")
	}
	// Memory that cannot be read keeps the cross-file analysis, silently.
	withMemory(t, 0, false)
	if a, note, err := (Opengrep{}).Configured(nil); err != nil || note != "" || !opengrepHasInterfile(a) {
		t.Errorf("unknown memory: %v, %q; want the cross-file analysis", err, note)
	}
}
