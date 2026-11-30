package analyzer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	httpsScheme         = "https"
	headerContentType   = "Content-Type"
	headerAuth          = "Authorization"
	mimeJSON            = "application/json"
	bearerPrefix        = "Bearer "
	maxLLMRedirects     = 2
	responsesPathSuffix = "/responses"
	responseSchemaName  = "netpulse_diagnosis_summary"
)

// TokenProvider acquires bearer tokens for outbound LLM requests (e.g., Microsoft Entra ID).
type TokenProvider interface {
	GetBearerToken(ctx context.Context) (string, error)
}

type entraTokenProvider struct {
	cred     azcore.TokenCredential
	scope    string
	tenantID string
}

func newEntraTokenProvider(scope, tenantID string) (*entraTokenProvider, error) {
	if strings.TrimSpace(scope) == "" {
		scope = config.DefaultEntraAIScope
	}
	var opts *azidentity.DefaultAzureCredentialOptions
	trimmedTenant := strings.TrimSpace(tenantID)
	if trimmedTenant != "" {
		opts = &azidentity.DefaultAzureCredentialOptions{
			TenantID: trimmedTenant,
		}
	}
	cred, err := azidentity.NewDefaultAzureCredential(opts)
	if err != nil {
		return nil, fmt.Errorf("%w: init entra default credential: %v", domain.ErrLLMUnavailable, err)
	}
	return &entraTokenProvider{
		cred:     cred,
		scope:    scope,
		tenantID: trimmedTenant,
	}, nil
}

func (p *entraTokenProvider) GetBearerToken(ctx context.Context) (string, error) {
	reqOpts := policy.TokenRequestOptions{
		Scopes: []string{p.scope},
	}
	if p.tenantID != "" {
		reqOpts.TenantID = p.tenantID
	}
	tok, err := p.cred.GetToken(ctx, reqOpts)
	if err != nil {
		return "", fmt.Errorf("%w: entra_token_acquisition_failed", domain.ErrLLMUnavailable)
	}
	if strings.TrimSpace(tok.Token) == "" {
		return "", fmt.Errorf("%w: entra_empty_token", domain.ErrLLMUnavailable)
	}
	return tok.Token, nil
}

// LLMResponse wraps the validated structured output and provider metadata.
type LLMResponse struct {
	Output   LLMOutput
	Provider string
	Model    string
}

// LLMClient calls an administrator-approved HTTPS LLM endpoint with a compact snapshot.
type LLMClient interface {
	Summarize(ctx context.Context, snapshot CompactLLMSnapshot) (LLMResponse, error)
}

// HTTPLLMClient implements LLMClient against Microsoft Foundry / OpenAI v1 HTTPS endpoints
// supporting both Microsoft Entra ID (DefaultAzureCredential) and API key auth, as well as
// both Responses API (/openai/v1/responses) and Chat Completions API (/chat/completions).
type HTTPLLMClient struct {
	cfg           config.LLMConfig
	maxSummary    int
	maxRespBytes  int64
	useResponses  bool
	tokenProvider TokenProvider
	client        *http.Client
}

// NewHTTPLLMClient creates an HTTPS-only LLM client. Returns nil if no endpoint is configured.
func NewHTTPLLMClient(cfg config.LLMConfig, maxSummaryChars int, maxRespBytes int64) (*HTTPLLMClient, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, nil
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || !strings.EqualFold(u.Scheme, httpsScheme) {
		return nil, fmt.Errorf("%w: llm endpoint must be https", domain.ErrConfigInvalid)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.CABundlePath) != "" {
		pemData, err := os.ReadFile(filepath.Clean(cfg.CABundlePath))
		if err != nil {
			return nil, fmt.Errorf("%w: read llm ca bundle: %v", domain.ErrConfigInvalid, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("%w: invalid llm ca bundle", domain.ErrConfigInvalid)
		}
		tlsCfg.RootCAs = pool
	}
	if maxRespBytes <= 0 {
		maxRespBytes = config.DefaultMaxLLMResponseBytes
	}

	authMode := cfg.AuthMode
	if authMode == "" {
		authMode = config.LLMAuthModeEntraID
	}

	var tp TokenProvider
	if authMode == config.LLMAuthModeEntraID {
		scope := cfg.EntraScope
		if scope == "" {
			scope = config.DefaultEntraAIScope
		}
		provider, perr := newEntraTokenProvider(scope, cfg.EntraTenantID)
		if perr != nil {
			return nil, perr
		}
		tp = provider
	}

	useResponses := resolveUseResponsesAPI(cfg.APIStyle, u.Path)

	return &HTTPLLMClient{
		cfg:           cfg,
		maxSummary:    maxSummaryChars,
		maxRespBytes:  maxRespBytes,
		useResponses:  useResponses,
		tokenProvider: tp,
		client: &http.Client{
			Timeout: cfg.Timeout.Std(),
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
				Proxy:           http.ProxyFromEnvironment,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= maxLLMRedirects {
					return errors.New("redirect limit exceeded")
				}
				if !strings.EqualFold(req.URL.Scheme, httpsScheme) {
					return errors.New("non-https redirect rejected")
				}
				return nil
			},
		},
	}, nil
}

func resolveUseResponsesAPI(style config.LLMAPIStyle, urlPath string) bool {
	switch style {
	case config.LLMAPIStyleResponses:
		return true
	case config.LLMAPIStyleChatCompletions:
		return false
	default:
		clean := strings.TrimRight(strings.ToLower(urlPath), "/")
		return strings.HasSuffix(clean, responsesPathSuffix)
	}
}

// WithHTTPClient allows injecting a test HTTPS client (e.g. httptest.NewTLSServer).
func (c *HTTPLLMClient) WithHTTPClient(hc *http.Client) *HTTPLLMClient {
	if hc != nil {
		c.client = hc
	}
	return c
}

// WithTokenProvider allows injecting a mock TokenProvider in unit tests.
func (c *HTTPLLMClient) WithTokenProvider(tp TokenProvider) *HTTPLLMClient {
	c.tokenProvider = tp
	return c
}

type chatCompletionRequest struct {
	Model          string            `json:"model,omitempty"`
	Messages       []chatMessage     `json:"messages"`
	ResponseFormat map[string]string `json:"response_format,omitempty"`
	Temperature    float64           `json:"temperature"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResponse struct {
	Model    string `json:"model"`
	Provider string `json:"provider"`
	Choices  []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

type responsesRequest struct {
	Model        string             `json:"model,omitempty"`
	Instructions string             `json:"instructions,omitempty"`
	Input        string             `json:"input"`
	Text         *responsesTextSpec `json:"text,omitempty"`
}

type responsesTextSpec struct {
	Format responsesTextFormat `json:"format"`
}

type responsesTextFormat struct {
	Type   string         `json:"type"`
	Name   string         `json:"name,omitempty"`
	Strict bool           `json:"strict,omitempty"`
	Schema map[string]any `json:"schema,omitempty"`
}

type responsesAPIEnvelope struct {
	Model      string `json:"model"`
	Provider   string `json:"provider"`
	OutputText string `json:"output_text"`
	Output     []struct {
		Type    string `json:"type"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
}

func buildResponsesJSONSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"summary": map[string]any{
				"type": "string",
			},
			"highlights": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "string"},
			},
			"suggestion_ids": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "string"},
			},
		},
		"required":             []string{"summary", "highlights", "suggestion_ids"},
		"additionalProperties": false,
	}
}

// Summarize posts the compact privacy-filtered snapshot to the configured HTTPS endpoint
// and validates the returned JSON strictly against LLMOutput.
func (c *HTTPLLMClient) Summarize(ctx context.Context, snapshot CompactLLMSnapshot) (LLMResponse, error) {
	if c == nil || c.cfg.Endpoint == "" {
		return LLMResponse{}, domain.ErrLLMUnavailable
	}
	userPayload, err := MarshalCompactPrompt(snapshot)
	if err != nil {
		return LLMResponse{}, fmt.Errorf("%w: encode snapshot", domain.ErrLLMUnavailable)
	}

	var rawReq []byte
	if c.useResponses {
		reqBody := responsesRequest{
			Model:        c.cfg.Model,
			Instructions: SystemPrompt,
			Input:        userPayload,
			Text: &responsesTextSpec{
				Format: responsesTextFormat{
					Type:   "json_schema",
					Name:   responseSchemaName,
					Strict: true,
					Schema: buildResponsesJSONSchema(),
				},
			},
		}
		rawReq, err = json.Marshal(reqBody)
	} else {
		reqBody := chatCompletionRequest{
			Model: c.cfg.Model,
			Messages: []chatMessage{
				{Role: "system", Content: SystemPrompt},
				{Role: "user", Content: userPayload},
			},
			ResponseFormat: map[string]string{"type": "json_object"},
			Temperature:    0,
		}
		rawReq, err = json.Marshal(reqBody)
	}
	if err != nil {
		return LLMResponse{}, fmt.Errorf("%w: encode request", domain.ErrLLMUnavailable)
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout.Std())
	defer cancel()

	bearer, err := c.resolveBearerToken(reqCtx)
	if err != nil {
		return LLMResponse{}, err
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.cfg.Endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return LLMResponse{}, fmt.Errorf("%w: build request", domain.ErrLLMUnavailable)
	}
	req.Header.Set(headerContentType, mimeJSON)
	if bearer != "" {
		req.Header.Set(headerAuth, bearerPrefix+bearer)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return LLMResponse{}, fmt.Errorf("%w: provider_timeout", domain.ErrLLMUnavailable)
		}
		return LLMResponse{}, fmt.Errorf("%w: provider_transport_error", domain.ErrLLMUnavailable)
	}
	defer resp.Body.Close()

	// Cap response size to prevent resource exhaustion.
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, c.maxRespBytes+1))
	if err != nil {
		return LLMResponse{}, fmt.Errorf("%w: provider_read_error", domain.ErrLLMUnavailable)
	}
	if int64(len(rawResp)) > c.maxRespBytes {
		return LLMResponse{}, fmt.Errorf("%w: response_too_large", domain.ErrLLMInvalidOutput)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return LLMResponse{}, fmt.Errorf("%w: provider_http_%d", domain.ErrLLMUnavailable, resp.StatusCode)
	}

	contentBytes, modelName, providerName := extractModelPayload(rawResp, c.useResponses)

	validated, err := ParseAndValidateLLMOutput(contentBytes, snapshot.AllowedSuggestionIDs, c.maxSummary)
	if err != nil {
		// Never include full raw model output in the error.
		return LLMResponse{}, err
	}

	if modelName == "" {
		modelName = c.cfg.Model
	}
	if providerName == "" {
		if u, uerr := url.Parse(c.cfg.Endpoint); uerr == nil {
			providerName = u.Host
		}
	}

	return LLMResponse{
		Output:   validated,
		Provider: providerName,
		Model:    modelName,
	}, nil
}

func (c *HTTPLLMClient) resolveBearerToken(ctx context.Context) (string, error) {
	if c.tokenProvider != nil {
		return c.tokenProvider.GetBearerToken(ctx)
	}
	return c.cfg.ResolvedAPIKey, nil
}

func extractModelPayload(rawResp []byte, preferResponses bool) ([]byte, string, string) {
	if preferResponses {
		var respEnv responsesAPIEnvelope
		if err := json.Unmarshal(rawResp, &respEnv); err == nil {
			if txt := strings.TrimSpace(respEnv.OutputText); txt != "" {
				return []byte(txt), respEnv.Model, respEnv.Provider
			}
			for _, item := range respEnv.Output {
				if item.Type != "message" {
					continue
				}
				for _, part := range item.Content {
					if part.Type == "output_text" && strings.TrimSpace(part.Text) != "" {
						return []byte(part.Text), respEnv.Model, respEnv.Provider
					}
				}
			}
		}
	}

	var chatEnv chatCompletionResponse
	if err := json.Unmarshal(rawResp, &chatEnv); err == nil && len(chatEnv.Choices) > 0 {
		return []byte(chatEnv.Choices[0].Message.Content), chatEnv.Model, chatEnv.Provider
	}

	// Fallback: inspect Responses API shape even if api_style was not explicitly set.
	if !preferResponses {
		var respEnv responsesAPIEnvelope
		if err := json.Unmarshal(rawResp, &respEnv); err == nil {
			if txt := strings.TrimSpace(respEnv.OutputText); txt != "" {
				return []byte(txt), respEnv.Model, respEnv.Provider
			}
			for _, item := range respEnv.Output {
				for _, part := range item.Content {
					if part.Type == "output_text" && strings.TrimSpace(part.Text) != "" {
						return []byte(part.Text), respEnv.Model, respEnv.Provider
					}
				}
			}
		}
	}

	return rawResp, "", ""
}
