package httpserver

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/SUNET/vc/internal/verifier/apiv1"
	"github.com/SUNET/vc/pkg/httphelpers"
	"github.com/SUNET/vc/pkg/logger"
	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/trace"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type authorizeErrApiv1 struct {
	unimplementedApiv1
	err error
}

func (a *authorizeErrApiv1) Authorize(ctx context.Context, req *apiv1.AuthorizeRequest) (*apiv1.AuthorizeResponse, error) {
	return nil, a.err
}

func authorizeRequest(t *testing.T, apiErr error, redirectURI, state string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)

	log, err := logger.New("test", "", false)
	require.NoError(t, err)
	tracer, err := trace.NewForTesting(context.Background(), "test", log)
	require.NoError(t, err)

	cfg := &model.Cfg{
		Common:   &model.Common{},
		Verifier: &model.Verifier{PublicURL: "https://verifier.example.com"},
	}
	helpers, err := httphelpers.New(context.Background(), tracer, cfg, log)
	require.NoError(t, err)

	s := &Service{
		cfg:         cfg,
		log:         log.New("httpserver"),
		tracer:      tracer,
		httpHelpers: helpers,
		apiv1:       &authorizeErrApiv1{err: apiErr},
	}

	engine := gin.New()
	engine.GET("/authorize", func(c *gin.Context) {
		_, _ = s.endpointAuthorize(c.Request.Context(), c)
	})

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", "client")
	q.Set("scope", "openid")
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)

	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil))
	return w
}

func TestEndpointAuthorize_ErrorRedirect(t *testing.T) {
	t.Run("unregistered redirect_uri is not redirected and keeps its status", func(t *testing.T) {
		err := fmt.Errorf("%w: %w", apiv1.ErrInvalidRequest, apiv1.ErrUntrustedRedirect)
		w := authorizeRequest(t, err, "https://evil.example.com/cb", "abc")

		assert.Empty(t, w.Header().Get("Location"))
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("unknown client keeps 401 and is not redirected", func(t *testing.T) {
		err := fmt.Errorf("%w: %w", apiv1.ErrInvalidClient, apiv1.ErrUntrustedRedirect)
		w := authorizeRequest(t, err, "https://evil.example.com/cb", "abc")

		assert.Empty(t, w.Header().Get("Location"))
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("registered redirect_uri keeps its query and round-trips state", func(t *testing.T) {
		const state = "a&b+c=d e"
		w := authorizeRequest(t, apiv1.ErrInvalidScope, "https://client.example.com/cb?tenant=x", state)

		require.Equal(t, http.StatusFound, w.Code)
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "client.example.com", loc.Host)
		assert.Equal(t, "x", loc.Query().Get("tenant"))
		assert.Equal(t, "invalid_scope", loc.Query().Get("error"))
		assert.Equal(t, state, loc.Query().Get("state"))
		assert.Len(t, loc.Query()["state"], 1)
	})
}
