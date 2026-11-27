package logs

import (
	"context"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type baseLoggerKey struct{ key string }

type baseLogger struct {
	base   *zerolog.Logger
	logger *zerolog.Logger
}

// BaseLogger returns the context logger without the key field set by WithLogger, as zerolog cannot remove a field.
func BaseLogger(ctx context.Context, key string) *zerolog.Logger {
	l, ok := ctx.Value(baseLoggerKey{key}).(baseLogger)
	if ok && l.logger == log.Ctx(ctx) {
		return l.base
	}

	return log.Ctx(ctx)
}

// WithLogger returns a context carrying logger, built from BaseLogger(ctx, key) with the key field.
func WithLogger(ctx context.Context, key string, logger *zerolog.Logger) context.Context {
	base := BaseLogger(ctx, key)
	ctx = logger.WithContext(ctx)

	return context.WithValue(ctx, baseLoggerKey{key}, baseLogger{base: base, logger: log.Ctx(ctx)})
}
