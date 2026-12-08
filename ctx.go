package main

import (
	"context"
	"runtime"
	"time"
)

// contextWithTimeout 统一上下文构造（平台无关）。
func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

type ctxT = context.Context
type cancelT = context.CancelFunc

func runtimeGOOS() string { return runtime.GOOS }
