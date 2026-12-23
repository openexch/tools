package logline

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
)

// The child process of lines(): writes one line of every kind.
func TestMain(m *testing.M) {
	if os.Getenv("LOGLINE_CHILD") == "1" {
		Setup()
		log.Printf("[run] source=%s", "gbm")
		Warnf("[feed] session error: %v", "eof")
		Errorf("[health] server error: %v", "address in use")
		Infof("two\n  lines\n")
		Plainf(Error, "market-sim: refusing to start (exit %d)", 78)
		Fatalf("run failed: %v", "x")
	}
	os.Exit(m.Run())
}

// lines runs the child with stderr on a file; variable gives JOURNAL_STREAM from that file's device and inode.
func lines(t *testing.T, variable func(dev, ino uint64) string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stderr")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "LOGLINE_CHILD=1", "JOURNAL_STREAM="+variable(uint64(st.Dev), uint64(st.Ino)))
	cmd.Stderr = f
	if err := cmd.Run(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
		t.Fatalf("child: %v, want exit 1 of Fatalf", err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestUnderTheJournalALineIsItsPriorityAndText(t *testing.T) {
	got := lines(t, func(dev, ino uint64) string { return fmt.Sprintf("%d:%d", dev, ino) })
	want := "<6>[run] source=gbm\n<4>[feed] session error: eof\n<3>[health] server error: address in use\n" +
		"<6>two; lines\n<3>market-sim: refusing to start (exit 78)\n<3>run failed: x\n"
	if got != want {
		t.Fatalf("got\n%swant\n%s", got, want)
	}
}

// The variable is inherited by a child whose stderr is not the journal: the lines stay as the standard logger's.
func TestElsewhereALineIsTheStandardLoggers(t *testing.T) {
	for name, variable := range map[string]func(dev, ino uint64) string{
		"unset":          func(_, _ uint64) string { return "" },
		"another stream": func(dev, ino uint64) string { return fmt.Sprintf("%d:%d", dev, ino+1) },
	} {
		got := lines(t, variable)
		d := `\d{4}/\d\d/\d\d \d\d:\d\d:\d\d `
		want := regexp.MustCompile(`^` + d + `\[run\] source=gbm\n` + d + `\[feed\] session error: eof\n` + d +
			`\[health\] server error: address in use\n` + d + `two\n  lines\n` +
			`market-sim: refusing to start \(exit 78\)\n` + d + `run failed: x\n$`)
		if !want.MatchString(got) {
			t.Fatalf("%s: got\n%s", name, got)
		}
	}
}
