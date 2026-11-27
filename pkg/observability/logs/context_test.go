package logs

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithLogger(t *testing.T) {
	var buf bytes.Buffer
	ctx := zerolog.New(&buf).With().Str(EntryPointName, "web").Logger().WithContext(t.Context())

	ctx = withStr(ctx, RouterName, "router")
	ctx = withStr(ctx, ServiceName, "parent")
	ctx = withStr(ctx, ServiceName, "child")

	log.Ctx(ctx).Info().Msg("test")

	for _, key := range []string{EntryPointName, RouterName, ServiceName} {
		assert.Equal(t, 1, strings.Count(buf.String(), `"`+key+`"`))
	}

	var fields map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &fields))

	assert.Equal(t, "web", fields[EntryPointName])
	assert.Equal(t, "router", fields[RouterName])
	assert.Equal(t, "child", fields[ServiceName])
}

func withStr(ctx context.Context, key, value string) context.Context {
	logger := BaseLogger(ctx, key).With().Str(key, value).Logger()

	return WithLogger(ctx, key, &logger)
}
