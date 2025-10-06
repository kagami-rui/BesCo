package pbft

import (
	"fmt"
	"time"
)

type Logger interface {
	Info(string)
	Infof(string, ...any)
	Error(string)
	Errorf(string, ...any)
	Debug(string)
	Debugf(string, ...any)
}

const (
	LogLevelError = 0
	LogLevelInfo  = 1
	LogLevelDebug = 2
)

type FmtLogger struct {
	level  int
	prefix string
}

func NewFmtLogger(index int, level int) *FmtLogger {
	return &FmtLogger{
		level:  level,
		prefix: fmt.Sprintf("[node %d]", index),
	}
}

func (f *FmtLogger) Info(format string) {
	if f.level >= LogLevelInfo {
		format = f.prefix + format + "[" + time.Now().String() + "]"
		fmt.Println(format)
	}
}
func (f *FmtLogger) Infof(format string, args ...any) {
	if f.level >= LogLevelInfo {
		format = f.prefix + format + "[" + time.Now().String() + "]\n"
		fmt.Printf(format, args...)
	}
}

func (f *FmtLogger) Debug(format string) {
	if f.level >= LogLevelDebug {
		format = f.prefix + format + "[" + time.Now().String() + "]"
		fmt.Println(format)
	}
}

func (f *FmtLogger) Debugf(format string, args ...any) {
	if f.level >= LogLevelDebug {
		format = f.prefix + format + "[" + time.Now().String() + "]\n"
		fmt.Printf(format, args...)
	}
}

func (f *FmtLogger) Error(format string) {
	if f.level >= LogLevelError {
		format = f.prefix + format + "[" + time.Now().String() + "]"
		fmt.Println(format)
	}
}

func (f *FmtLogger) Errorf(format string, args ...any) {
	if f.level >= LogLevelError {
		format = f.prefix + format + "[" + time.Now().String() + "]\n"
		fmt.Printf(format, args...)
	}
}
