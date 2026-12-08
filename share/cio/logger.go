package cio

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync/atomic"
)

// redactedPlaceholder substitutes every registered secret in log output.
const redactedPlaceholder = "[redacted]"

// defaultOutput is the destination for loggers created from now on. It is
// an atomic pointer so redirections never race concurrent logger
// construction (Fork runs on connection goroutines).
var defaultOutput atomic.Pointer[io.Writer]

func init() {
	w := io.Writer(os.Stderr)
	defaultOutput.Store(&w)
}

// SetDefaultOutput sets the destination for loggers created from now on;
// existing loggers (and their forks) keep their current destination. The
// process default is os.Stderr.
func SetDefaultOutput(w io.Writer) {
	defaultOutput.Store(&w)
}

// defaultWriter returns the current default destination, os.Stderr if none
// was ever set.
func defaultWriter() io.Writer {
	if p := defaultOutput.Load(); p != nil && *p != nil {
		return *p
	}
	return os.Stderr
}

// Logger is pkg/log Logger with prefixing and 2 log levels
type Logger struct {
	Info, Debug bool
	//internal
	prefix      string
	logger      *log.Logger
	info, debug *bool
	secrets     []string
	out         io.Writer
}

func NewLogger(prefix string) *Logger {
	return NewLoggerFlag(prefix, log.Ldate|log.Ltime)
}

func NewLoggerFlag(prefix string, flag int) *Logger {
	out := defaultWriter()
	l := &Logger{
		prefix: prefix,
		logger: log.New(out, "", flag),
		Info:   false,
		Debug:  false,
		out:    out,
	}
	return l
}

// SetRedact registers secret strings (the SSH auth password, proxy
// credentials) that must never reach log output. From then on, every line
// this logger emits (Info and Debug) has each occurrence of each secret
// replaced with "[redacted]", and raw carriage returns/newlines replaced
// with their literal "\r" "\n" escape text — a malicious server must not be
// able to reflect credentials into logs or forge log lines with
// server-controlled strings (design §6 4.8). Empty strings are ignored.
// Forks created after this call inherit the registered secrets.
func (l *Logger) SetRedact(secrets ...string) {
	for _, s := range secrets {
		if s != "" {
			l.secrets = append(l.secrets, s)
		}
	}
}

// redact replaces every registered secret, then neutralizes raw line
// breaks, so the result is always a single line without credentials.
func (l *Logger) redact(msg string) string {
	for _, s := range l.secrets {
		msg = strings.ReplaceAll(msg, s, redactedPlaceholder)
	}
	msg = strings.ReplaceAll(msg, "\r", `\r`)
	msg = strings.ReplaceAll(msg, "\n", `\n`)
	return msg
}

func (l *Logger) Infof(f string, args ...interface{}) {
	if l.IsInfo() {
		l.writef(f, args...)
	}
}

func (l *Logger) Debugf(f string, args ...interface{}) {
	if l.IsDebug() {
		l.writef(f, args...)
	}
}

// writef formats and emits one log line. With no secrets registered the
// output is identical to the plain Printf (upstream parity); otherwise the
// formatted message passes through redact first.
func (l *Logger) writef(f string, args ...interface{}) {
	msg := fmt.Sprintf(l.prefix+": "+f, args...)
	if len(l.secrets) > 0 {
		msg = l.redact(msg)
	}
	l.logger.Print(msg)
}

func (l *Logger) Errorf(f string, args ...interface{}) error {
	return fmt.Errorf(l.prefix+": "+f, args...)
}

// SetOutput sets the destination for logger output. Forks created after
// this call write to the same destination (upstream forks always wrote to
// os.Stderr; inheriting the destination is what makes a redirected logger
// tree fully capturable).
func (l *Logger) SetOutput(w io.Writer) {
	l.out = w
	l.logger.SetOutput(w)
}

func (l *Logger) Fork(prefix string, args ...interface{}) *Logger {
	//slip the parent prefix at the front
	args = append([]interface{}{l.prefix}, args...)
	ll := &Logger{
		prefix:  fmt.Sprintf("%s: "+prefix, args...),
		logger:  log.New(l.out, "", log.Ldate|log.Ltime),
		Info:    l.Info,
		Debug:   l.Debug,
		secrets: l.secrets,
		out:     l.out,
	}
	//store link to parent settings too
	if l.info != nil {
		ll.info = l.info
	} else {
		ll.info = &l.Info
	}
	if l.debug != nil {
		ll.debug = l.debug
	} else {
		ll.debug = &l.Debug
	}
	return ll
}

func (l *Logger) Prefix() string {
	return l.prefix
}

func (l *Logger) IsInfo() bool {
	return l.Info || (l.info != nil && *l.info)
}

func (l *Logger) IsDebug() bool {
	return l.Debug || (l.debug != nil && *l.debug)
}
