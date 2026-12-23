// Package logline writes the log lines of the process with a level. When stderr is the systemd journal, which keeps
// the time and the priority of every entry itself, a line is the sd-daemon prefix "<p>" and the text, with no date
// and time of its own. Anywhere else (a terminal, a test, a container) a line looks as the standard logger writes it.
package logline

import (
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"
)

// The syslog priorities the process uses.
const (
	Error   = 3
	Warning = 4
	Info    = 6
)

// Setup makes the standard logger write INFO entries when stderr is the journal. Call it once, before the first line.
func Setup() {
	if onJournal(os.Stderr) {
		log.SetFlags(0)
		log.SetOutput(infoWriter{})
	}
}

// Infof, Warnf and Errorf write one line of the standard logger with a level.
func Infof(format string, args ...any)  { write(Info, format, args) }
func Warnf(format string, args ...any)  { write(Warning, format, args) }
func Errorf(format string, args ...any) { write(Error, format, args) }

// Fatalf is Errorf followed by exit 1, as log.Fatalf.
func Fatalf(format string, args ...any) {
	write(Error, format, args)
	os.Exit(1)
}

// Plainf writes one line that has no date and time anywhere (a usage or configuration error).
func Plainf(priority int, format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	if onJournal(os.Stderr) {
		text = strings.TrimSuffix(entry(priority, text), "\n")
	}
	fmt.Fprintln(os.Stderr, text)
}

func write(priority int, format string, args []any) {
	text := fmt.Sprintf(format, args...)
	if onJournal(os.Stderr) {
		fmt.Fprint(os.Stderr, entry(priority, text))
		return
	}
	log.Print(text)
}

type infoWriter struct{}

func (infoWriter) Write(line []byte) (int, error) {
	if _, err := fmt.Fprint(os.Stderr, entry(Info, string(line))); err != nil {
		return 0, err
	}
	return len(line), nil
}

// entry is text as one journal entry: a line break inside it becomes "; ", since every line would be an entry of its
// own.
func entry(priority int, text string) string {
	var parts []string
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
		}
		parts = append(parts, line)
	}
	return fmt.Sprintf("<%d>%s\n", priority, strings.Join(parts, "; "))
}

// onJournal is true when JOURNAL_STREAM names the device and inode of f. The variable alone is not enough: a child
// process inherits it, also when its own stream goes somewhere else.
func onJournal(f *os.File) bool {
	named := os.Getenv("JOURNAL_STREAM")
	if named == "" {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && named == fmt.Sprintf("%d:%d", uint64(st.Dev), uint64(st.Ino))
}
