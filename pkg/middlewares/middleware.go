package middlewares

import (
	"context"

	"github.com/rs/zerolog"
	"github.com/traefik/traefik/v3/pkg/observability/logs"
)

// GetLogger creates a logger with the middleware fields.
func GetLogger(ctx context.Context, middleware, middlewareType string) *zerolog.Logger {
	logger := logs.BaseLogger(ctx, logs.MiddlewareName).With().
		Str(logs.MiddlewareName, middleware).
		Str(logs.MiddlewareType, middlewareType).
		Logger()

	return &logger
}

// WithLogger is like GetLogger, but returns a context on which later middlewares replace the fields instead of repeating them.
func WithLogger(ctx context.Context, middleware, middlewareType string) (context.Context, *zerolog.Logger) {
	logger := GetLogger(ctx, middleware, middlewareType)

	return logs.WithLogger(ctx, logs.MiddlewareName, logger), logger
}
