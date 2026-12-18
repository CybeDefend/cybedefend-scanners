// Package runner runs a tool with a timeout and a scrubbed environment, and
// reads the SARIF it produced.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cybedefend/cybedefend-scanners/internal/adapter"
	"github.com/cybedefend/cybedefend-scanners/internal/sarif"
	"github.com/cybedefend/cybedefend-scanners/internal/sbom"
)

// BaseEnvKeys are passed to every tool, when the caller's environment has them.
var BaseEnvKeys = []string{"PATH", "HOME", "TMPDIR"}

// forbiddenPrefix marks the variables of this program (the token among them):
// they never reach a tool.
const forbiddenPrefix = "CYBEDEFEND_"

// maxSARIFBytes is how much of a tool's SARIF is kept: one byte past the
// parser's limit, so that sarif.Parse refuses it with ErrTooLarge.
const maxSARIFBytes = sarif.MaxDecompressedBytes + 1

// maxSBOMBytes is the largest SBOM read: the instance's limit. A variable so
// that a test can lower it.
var maxSBOMBytes = sbom.MaxBytes

// tailBytes is how much of the tool's other output is kept, for a failure.
const tailBytes = 8 << 10

// waitDelay bounds the wait for the tool's output pipes once it was killed.
const waitDelay = time.Second

// Result is one run of a tool. Output holds the end of what the tool printed
// besides its SARIF (stderr, and stdout when the SARIF goes to a file).
type Result struct {
	SARIF    []byte
	ExitCode int
	Duration time.Duration
	Output   []byte
	// FallbackReason is set when the first run failed and the adapter's
	// fallback (adapter.FallbackAdapter) ran instead: why, in a fixed sentence.
	FallbackReason string
	// SupplementReason is set when the run succeeded and the adapter asked
	// for a second run to complete it (adapter.SupplementAdapter): why, in a
	// fixed sentence. Supplemented is how many results that run added;
	// SupplementErr says why it added none, and never fails the run.
	SupplementReason string
	Supplemented     int
	SupplementErr    error
	// NothingToAudit is set when the tool said the source holds nothing it
	// audits (adapter.QuietAdapter): SARIF is then an empty run of the tool.
	NothingToAudit bool
	// SBOM is the CycloneDX SBOM a converting adapter wrote
	// (adapter.ConvertingAdapter), as the tool wrote it. SBOMErr says why
	// there is none when one was asked for: it never fails the run, and
	// names no path or package.
	SBOM    []byte
	SBOMErr error
}

// Run runs the adapter's tool on src, writing its SARIF to out. The tool's
// environment is the keys of BaseEnvKeys and of the keys the adapter declares
// (adapter.EnvForwarder) found in env, never a CYBEDEFEND_* key. An exit
// code outside the adapter's success set, a timeout or a missing SARIF is an
// error; the Result is returned with it when the tool ran.
//
// When the run fails and the adapter names a fallback for that failure
// (adapter.FallbackAdapter), the fallback runs once, with what is left of
// the timeout, and its outcome is the Run's. When the run succeeds and the
// adapter asks for a supplement (adapter.SupplementAdapter), that second run
// adds its results to the first: see supplement.
//
// An adapter whose run may never end (adapter.DeadlineFallbackAdapter) gets
// only its share of the timeout for the first run; when that runs out, the
// adapter it names runs once with what is left, and its outcome is the Run's.
// The same happens when a signal kills the first run (out of memory).
func Run(ctx context.Context, a adapter.Adapter, src, out string, timeout time.Duration, env map[string]string) (*Result, error) {
	start := time.Now()
	first := timeout
	var late adapter.Adapter
	var timedOutReason, killedReason string
	if d, ok := a.(adapter.DeadlineFallbackAdapter); ok {
		var share float64
		share, late, timedOutReason, killedReason = d.DeadlineFallback()
		if share > 0 && share < 1 && late != nil {
			first = time.Duration(float64(timeout) * share)
		} else {
			late = nil
		}
	}
	res, err := runOnce(ctx, a, src, out, first, env)
	if late != nil && ctx.Err() == nil && (errors.Is(err, errTimedOut) || errors.Is(err, errKilled)) {
		left := timeout - time.Since(start)
		if left <= 0 {
			return res, err
		}
		reason := timedOutReason
		if errors.Is(err, errKilled) {
			reason = killedReason
		}
		more, merr := runOnce(ctx, late, src, out, left, env)
		if more != nil {
			more.FallbackReason = reason
			if res != nil {
				more.Duration += res.Duration
			}
		}
		return more, merr
	}
	if err == nil {
		supplement(ctx, a, res, src, out, timeout-time.Since(start), env)
		return res, nil
	}
	if res == nil || ctx.Err() != nil {
		return res, err
	}
	f, ok := a.(adapter.FallbackAdapter)
	if !ok {
		return res, err
	}
	alt, reason, ok := f.Fallback(res.ExitCode, res.Output)
	if !ok {
		return res, err
	}
	left := timeout - time.Since(start)
	if left <= 0 {
		return res, err
	}
	res, err = runOnce(ctx, alt, src, out, left, env)
	if res != nil {
		res.FallbackReason = reason
	}
	return res, err
}

// supplement completes res, a run that succeeded, when the adapter asks for
// it (adapter.SupplementAdapter): the adapter it names runs once, with what
// is left of the timeout, and the results it keeps join the first run of
// res's SARIF. Whatever goes wrong is told in res.SupplementErr and leaves
// res as it was.
func supplement(ctx context.Context, a adapter.Adapter, res *Result, src, out string, left time.Duration, env map[string]string) {
	s, ok := a.(adapter.SupplementAdapter)
	if !ok || res.NothingToAudit {
		return
	}
	log, err := sarif.Parse(bytes.NewReader(res.SARIF))
	if err != nil || len(log.Runs) == 0 {
		return
	}
	alt, keep, reason, ok := s.Supplement(log)
	if !ok {
		return
	}
	res.SupplementReason = reason
	if left <= 0 {
		res.SupplementErr = errors.New("no time was left for the second run")
		return
	}
	extra := out + ".supplement"
	defer os.Remove(extra)
	more, err := runOnce(ctx, alt, src, extra, left, env)
	if more != nil {
		res.Duration += more.Duration
	}
	if err != nil {
		res.SupplementErr = err
		return
	}
	moreLog, err := sarif.Parse(bytes.NewReader(more.SARIF))
	if err != nil {
		res.SupplementErr = errors.New("the SARIF of the second run could not be read")
		return
	}
	added := 0
	for i := range moreLog.Runs {
		for j := range moreLog.Runs[i].Results {
			if keep(&moreLog.Runs[i].Results[j]) {
				log.Runs[0].Results = append(log.Runs[0].Results, moreLog.Runs[i].Results[j])
				added++
			}
		}
	}
	if added == 0 {
		return
	}
	var buf bytes.Buffer
	if err := sarif.Write(&buf, log); err != nil {
		res.SupplementErr = errors.New("the results of the second run could not be added")
		return
	}
	res.SARIF = buf.Bytes()
	res.Supplemented = added
}

// runOnce is one run of the adapter's tool: see Run. A converting adapter
// (adapter.ConvertingAdapter) then has its report converted into the SARIF,
// which must succeed, and into the SBOM, which may fail without failing the
// run; both within the run's timeout.
func runOnce(ctx context.Context, a adapter.Adapter, src, out string, timeout time.Duration, env map[string]string) (*Result, error) {
	childEnv := toolEnv(a, env)
	argv, onStdout := a.Command(src, out, childEnv)
	if len(argv) == 0 || argv[0] == "" {
		return nil, fmt.Errorf("%s: the adapter gave no command", a.Name())
	}
	var conv adapter.Conversion
	converting := false
	if c, ok := a.(adapter.ConvertingAdapter); ok {
		conv, converting = c.Conversion(out)
	}
	if converting && (onStdout || len(conv.SARIF) == 0 || conv.SARIF[0] == "" || conv.Report == "") {
		return nil, fmt.Errorf("%s: the adapter gave no usable conversion", a.Name())
	}

	if !onStdout {
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return nil, fmt.Errorf("create the output directory: %w", err)
		}
		// A file left by an earlier run must not pass for this run's output.
		stale := []string{out}
		if converting {
			stale = append(stale, conv.Report)
			if conv.SBOMPath != "" {
				if err := os.MkdirAll(filepath.Dir(conv.SBOMPath), 0o700); err != nil {
					return nil, fmt.Errorf("create the SBOM's directory: %w", err)
				}
				stale = append(stale, conv.SBOMPath)
			}
			defer os.Remove(conv.Report)
		}
		for _, p := range stale {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("remove the previous output: %w", err)
			}
		}
	}

	ensureToolDirs(childEnv)

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tail := &tailWriter{max: tailBytes}
	var captured *limitedBuffer
	var stdout io.Writer = tail
	if onStdout {
		captured = &limitedBuffer{max: maxSARIFBytes}
		stdout = captured
	}

	start := time.Now()
	code, runErr := execute(runCtx, argv, childEnv, src, stdout, tail)
	res := &Result{Duration: time.Since(start), Output: tail.bytes(), ExitCode: code}

	if err := interrupted(ctx, runCtx, a, timeout); err != nil {
		return res, err
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return res, fmt.Errorf("start %s: %w", a.Name(), runErr)
		}
		if q, ok := a.(adapter.QuietAdapter); ok && q.NothingToAudit(res.ExitCode, res.Output) {
			res.NothingToAudit = true
			res.SARIF = emptySARIF(a.Name())
			return res, nil
		}
		if exitErr.ProcessState != nil && !exitErr.ProcessState.Exited() {
			return res, fmt.Errorf("%s %w (%s)", a.Name(), errKilled, exitErr.ProcessState)
		}
		if res.ExitCode < 0 || !slices.Contains(a.SuccessExitCodes(), res.ExitCode) {
			return res, fmt.Errorf("%s failed with exit code %d (expected one of %v)", a.Name(), res.ExitCode, a.SuccessExitCodes())
		}
	} else if !slices.Contains(a.SuccessExitCodes(), 0) {
		return res, fmt.Errorf("%s failed with exit code 0 (expected one of %v)", a.Name(), a.SuccessExitCodes())
	}

	if onStdout {
		if len(captured.buf) == 0 {
			return res, fmt.Errorf("%s wrote no SARIF to its standard output", a.Name())
		}
		res.SARIF = captured.buf
		return res, nil
	}
	if converting {
		convTail := &tailWriter{max: tailBytes}
		code, err := execute(runCtx, conv.SARIF, childEnv, src, convTail, convTail)
		res.Duration = time.Since(start)
		if ierr := interrupted(ctx, runCtx, a, timeout); ierr != nil {
			return res, ierr
		}
		if err != nil {
			res.Output = convTail.bytes()
			return res, fmt.Errorf("%s: converting its report to SARIF failed with exit code %d", a.Name(), code)
		}
	}
	data, err := readLimited(out, maxSARIFBytes)
	if errors.Is(err, os.ErrNotExist) {
		return res, fmt.Errorf("%s wrote no SARIF to %s", a.Name(), out)
	}
	if err != nil {
		return res, fmt.Errorf("read the SARIF of %s: %w", a.Name(), err)
	}
	if len(data) == 0 {
		return res, fmt.Errorf("%s wrote an empty SARIF file", a.Name())
	}
	res.SARIF = data
	if converting && len(conv.SBOM) > 0 {
		res.SBOM, res.SBOMErr = convertSBOM(runCtx, conv, childEnv, src)
		res.Duration = time.Since(start)
		if ctx.Err() != nil {
			return res, fmt.Errorf("%s was stopped: %w", a.Name(), ctx.Err())
		}
	}
	return res, nil
}

// convertSBOM runs the SBOM conversion and reads what it wrote. Its errors
// are fixed sentences: no path, no package, no tool output.
func convertSBOM(runCtx context.Context, conv adapter.Conversion, env map[string]string, src string) ([]byte, error) {
	discard := &tailWriter{max: tailBytes}
	code, err := execute(runCtx, conv.SBOM, env, src, discard, discard)
	if runCtx.Err() != nil {
		return nil, errors.New("the SBOM conversion ran out of time")
	}
	if err != nil {
		return nil, fmt.Errorf("the SBOM conversion failed with exit code %d", code)
	}
	data, err := readLimited(conv.SBOMPath, int64(maxSBOMBytes)+1)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, errors.New("the SBOM conversion wrote no SBOM")
	case err != nil:
		return nil, errors.New("the SBOM could not be read")
	case len(data) > maxSBOMBytes:
		return nil, sbom.ErrTooLarge
	case len(data) == 0:
		return nil, errors.New("the SBOM conversion wrote an empty SBOM")
	}
	return data, nil
}

// errTimedOut marks the error of a run that used up its own timeout.
var errTimedOut = errors.New("timed out")

// errKilled marks the error of a run a signal ended (the kernel's
// out-of-memory killer, an operator): the tool did not exit by itself.
var errKilled = errors.New("was killed by a signal")

// interrupted reports the run's timeout, or a stop of the caller's context.
func interrupted(ctx, runCtx context.Context, a adapter.Adapter, timeout time.Duration) error {
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s %w after %s", a.Name(), errTimedOut, timeout)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%s was stopped: %w", a.Name(), ctx.Err())
	}
	return nil
}

// execute runs argv (never through a shell) with exactly env, in src when it
// is a directory, and returns its exit code.
func execute(ctx context.Context, argv []string, env map[string]string, src string, stdout, stderr io.Writer) (int, error) {
	// argv goes to the kernel as a list: never through a shell.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = envList(env)
	cmd.Stdin = nil
	cmd.WaitDelay = waitDelay
	if info, err := os.Stat(src); err == nil && info.IsDir() {
		cmd.Dir = src
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return code, err
}

// toolDirKeys name the directories a tool writes besides its output: the
// images point them under /tmp/cybedefend-scanner, where an emptyDir or a tmpfs
// arrives empty on a read-only root filesystem.
var toolDirKeys = []string{"HOME", "TMPDIR"}

// ensureToolDirs creates the absolute HOME and TMPDIR of the tool's
// environment (0700, the parents as needed) before the tool starts. It is
// best effort: a directory it cannot create is left to the tool, which may
// never use it (a CI runner's HOME, say), and reports its own error if it does.
func ensureToolDirs(env map[string]string) {
	for _, k := range toolDirKeys {
		if dir := env[k]; dir != "" && filepath.IsAbs(dir) {
			_ = os.MkdirAll(dir, 0o700)
		}
	}
}

// toolEnv keeps the base keys and the adapter's own keys, never CYBEDEFEND_*.
func toolEnv(a adapter.Adapter, env map[string]string) map[string]string {
	// The base keys first, then the keys the adapter declares
	// (adapter.EnvForwarder).
	keys := append(slices.Clone(BaseEnvKeys), adapter.ToolEnvKeys(a)...)
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		if k == "" || strings.HasPrefix(strings.ToUpper(k), forbiddenPrefix) {
			continue
		}
		if v, ok := env[k]; ok {
			out[k] = v
		}
	}
	return out
}

// envList is never nil: a nil cmd.Env would hand the tool this process's
// whole environment, the token included.
func envList(env map[string]string) []string {
	list := make([]string, 0, len(env))
	for k, v := range env {
		list = append(list, k+"="+v)
	}
	slices.Sort(list)
	return list
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// limitedBuffer keeps the first max bytes and drops the rest, without ever
// blocking the tool.
type limitedBuffer struct {
	buf []byte
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// tailWriter keeps the last max bytes written.
type tailWriter struct {
	buf []byte
	max int
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = append(t.buf[:0:0], t.buf[over:]...)
	}
	return len(p), nil
}

func (t *tailWriter) bytes() []byte { return t.buf }

// emptySARIF is one run of the tool with no result, for a tool that had
// nothing to audit.
func emptySARIF(tool string) []byte {
	name, _ := json.Marshal(tool)
	return []byte(`{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":` + string(name) + `}},"results":[]}]}`)
}
