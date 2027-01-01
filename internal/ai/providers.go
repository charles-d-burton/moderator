package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charles-d-burton/moderator/internal/config"
)

type inspectorState struct {
	cfg       config.AIConfig
	inspector Inspector
}

// ConfigurableInspector wraps an active Inspector via an immutable atomic.Pointer
// snapshot so teachers can update policy settings live without mutexes.
type ConfigurableInspector struct {
	state atomic.Pointer[inspectorState]
}

func NewConfigurableInspector(cfg config.AIConfig) (*ConfigurableInspector, error) {
	ins, err := NewInspector(cfg)
	if err != nil {
		return nil, err
	}
	c := &ConfigurableInspector{}
	c.state.Store(&inspectorState{cfg: cfg, inspector: ins})
	return c, nil
}

func (c *ConfigurableInspector) Name() string {
	return c.state.Load().inspector.Name()
}

func (c *ConfigurableInspector) Config() config.AIConfig {
	return c.state.Load().cfg
}

func (c *ConfigurableInspector) UpdateConfig(cfg config.AIConfig) error {
	ins, err := NewInspector(cfg)
	if err != nil {
		return err
	}
	c.state.Store(&inspectorState{cfg: cfg, inspector: ins})
	return nil
}

func (c *ConfigurableInspector) Inspect(ctx context.Context, page PageSnapshot) (Decision, error) {
	return c.state.Load().inspector.Inspect(ctx, page)
}

// NewInspector builds an AI Inspector matching cfg.Provider.
func NewInspector(cfg config.AIConfig) (Inspector, error) {
	timeout := time.Duration(cfg.TimeoutSecs) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout}

	switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
	case "", "heuristic":
		return &HeuristicInspector{cfg: cfg}, nil
	case "openai":
		return &OpenAIInspector{cfg: cfg, client: client}, nil
	case "ollama":
		return &OllamaInspector{cfg: cfg, client: client}, nil
	case "anthropic":
		return &AnthropicInspector{cfg: cfg, client: client}, nil
	case "gemini":
		return &GeminiInspector{cfg: cfg, client: client}, nil
	default:
		return nil, fmt.Errorf("unsupported AI provider %q (supported: openai, ollama, anthropic, gemini, heuristic)", cfg.Provider)
	}
}

// ---------------------------------------------------------------------------
// 1. OpenAI-Compatible Provider (OpenAI, Azure, vLLM, Groq, OpenRouter, LM Studio)
// ---------------------------------------------------------------------------

type OpenAIInspector struct {
	cfg    config.AIConfig
	client *http.Client
}

func (o *OpenAIInspector) Name() string {
	return "openai:" + o.cfg.Model
}

func outputTokenCap(cfg config.AIConfig) int {
	if cfg.MaxOutputTokens > 0 {
		return cfg.MaxOutputTokens
	}
	return 180
}

func (o *OpenAIInspector) Inspect(ctx context.Context, page PageSnapshot) (Decision, error) {
	base := strings.TrimRight(o.cfg.Endpoint, "/")
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	model := o.cfg.Model
	if model == "" {
		model = "gpt-4o-mini"
	}
	maxOut := outputTokenCap(o.cfg)

	payload := map[string]any{
		"model":       model,
		"temperature": 0.1,
		"response_format": map[string]string{
			"type": "json_object",
		},
		"messages": []map[string]string{
			{"role": "system", "content": BuildSystemPrompt(o.cfg)},
			{"role": "user", "content": BuildUserPrompt(page)},
		},
	}
	lowerModel := strings.ToLower(model)
	if strings.HasPrefix(lowerModel, "o1") || strings.HasPrefix(lowerModel, "o3") || strings.HasPrefix(lowerModel, "o4") || strings.HasPrefix(lowerModel, "gpt-5") {
		payload["max_completion_tokens"] = maxOut
	} else {
		payload["max_tokens"] = maxOut
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return Decision{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.cfg.APIKey)
	}
	for k, v := range o.cfg.ExtraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := o.client.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("openai request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return Decision{}, err
	}
	if resp.StatusCode >= 300 {
		return Decision{}, fmt.Errorf("openai HTTP %d: %s", resp.StatusCode, truncateStr(string(body), 300))
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Decision{}, fmt.Errorf("decode openai response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return Decision{}, errors.New("openai returned empty choices")
	}
	dec, err := ParseDecisionJSON(parsed.Choices[0].Message.Content)
	if err != nil {
		return Decision{}, err
	}
	dec.Usage = TokenUsage{
		PromptTokens:     parsed.Usage.PromptTokens,
		CompletionTokens: parsed.Usage.CompletionTokens,
		CachedTokens:     parsed.Usage.PromptTokensDetails.CachedTokens,
	}
	return dec, nil
}

// ---------------------------------------------------------------------------
// 2. Local Ollama Provider (On-premise FERPA/CIPA compliant inference)
// ---------------------------------------------------------------------------

type OllamaInspector struct {
	cfg    config.AIConfig
	client *http.Client
}

func (o *OllamaInspector) Name() string {
	return "ollama:" + o.cfg.Model
}

func (o *OllamaInspector) Inspect(ctx context.Context, page PageSnapshot) (Decision, error) {
	base := strings.TrimRight(o.cfg.Endpoint, "/")
	if base == "" {
		base = "http://127.0.0.1:11434"
	}
	model := o.cfg.Model
	if model == "" {
		model = "llama3.2"
	}

	payload := map[string]any{
		"model":      model,
		"stream":     false,
		"format":     "json",
		"keep_alive": "10m",
		"options": map[string]any{
			"temperature": 0.1,
			"num_predict": outputTokenCap(o.cfg),
			"num_ctx":     2048,
		},
		"messages": []map[string]string{
			{"role": "system", "content": BuildSystemPrompt(o.cfg)},
			{"role": "user", "content": BuildUserPrompt(page)},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return Decision{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/chat", bytes.NewReader(raw))
	if err != nil {
		return Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range o.cfg.ExtraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := o.client.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("ollama request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return Decision{}, err
	}
	if resp.StatusCode >= 300 {
		return Decision{}, fmt.Errorf("ollama HTTP %d: %s", resp.StatusCode, truncateStr(string(body), 300))
	}

	var parsed struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		PromptEvalCount int64 `json:"prompt_eval_count"`
		EvalCount       int64 `json:"eval_count"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Decision{}, fmt.Errorf("decode ollama response: %w", err)
	}
	dec, err := ParseDecisionJSON(parsed.Message.Content)
	if err != nil {
		return Decision{}, err
	}
	dec.Usage = TokenUsage{
		PromptTokens:     parsed.PromptEvalCount,
		CompletionTokens: parsed.EvalCount,
	}
	return dec, nil
}

// ---------------------------------------------------------------------------
// 3. Anthropic Claude Provider
// ---------------------------------------------------------------------------

type AnthropicInspector struct {
	cfg    config.AIConfig
	client *http.Client
}

func (a *AnthropicInspector) Name() string {
	return "anthropic:" + a.cfg.Model
}

func (a *AnthropicInspector) Inspect(ctx context.Context, page PageSnapshot) (Decision, error) {
	base := strings.TrimRight(a.cfg.Endpoint, "/")
	if base == "" {
		base = "https://api.anthropic.com"
	}
	model := a.cfg.Model
	if model == "" {
		model = "claude-3-5-haiku-latest"
	}

	payload := map[string]any{
		"model":       model,
		"max_tokens":  outputTokenCap(a.cfg),
		"temperature": 0.1,
		"system": []map[string]any{
			{
				"type":          "text",
				"text":          BuildSystemPrompt(a.cfg),
				"cache_control": map[string]string{"type": "ephemeral"},
			},
		},
		"messages": []map[string]string{
			{"role": "user", "content": BuildUserPrompt(page)},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return Decision{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/messages", bytes.NewReader(raw))
	if err != nil {
		return Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", a.cfg.APIKey)
	req.Header.Set("anthropic-version", "2023-06-01")
	for k, v := range a.cfg.ExtraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := a.client.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("anthropic request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return Decision{}, err
	}
	if resp.StatusCode >= 300 {
		return Decision{}, fmt.Errorf("anthropic HTTP %d: %s", resp.StatusCode, truncateStr(string(body), 300))
	}

	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens          int64 `json:"input_tokens"`
			OutputTokens         int64 `json:"output_tokens"`
			CacheReadInputTokens int64 `json:"cache_read_input_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Decision{}, fmt.Errorf("decode anthropic response: %w", err)
	}
	for _, blk := range parsed.Content {
		if blk.Type == "text" && strings.TrimSpace(blk.Text) != "" {
			dec, err := ParseDecisionJSON(blk.Text)
			if err != nil {
				return Decision{}, err
			}
			dec.Usage = TokenUsage{
				PromptTokens:     parsed.Usage.InputTokens,
				CompletionTokens: parsed.Usage.OutputTokens,
				CachedTokens:     parsed.Usage.CacheReadInputTokens,
			}
			return dec, nil
		}
	}
	return Decision{}, errors.New("anthropic returned no text content")
}

// ---------------------------------------------------------------------------
// 4. Google Gemini Provider
// ---------------------------------------------------------------------------

type GeminiInspector struct {
	cfg    config.AIConfig
	client *http.Client
}

func (g *GeminiInspector) Name() string {
	return "gemini:" + g.cfg.Model
}

func (g *GeminiInspector) Inspect(ctx context.Context, page PageSnapshot) (Decision, error) {
	base := strings.TrimRight(g.cfg.Endpoint, "/")
	if base == "" {
		base = "https://generativelanguage.googleapis.com"
	}
	model := g.cfg.Model
	if model == "" {
		model = "gemini-3.5-flash-lite"
	}

	genCfg := map[string]any{
		"temperature":      0.1,
		"maxOutputTokens":  outputTokenCap(g.cfg),
		"responseMimeType": "application/json",
	}
	// Minimize hidden chain-of-thought reasoning tokens so fast webpage classification
	// costs ~85% fewer tokens and responds in ~250-350ms.
	lowerModel := strings.ToLower(model)
	switch {
	case strings.Contains(lowerModel, "gemini-3"):
		genCfg["thinkingConfig"] = map[string]any{"thinkingLevel": "minimal"}
	case strings.Contains(lowerModel, "2.5") && strings.Contains(lowerModel, "flash"):
		genCfg["thinkingConfig"] = map[string]any{"thinkingBudget": 0}
	}

	payload := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []map[string]string{
				{"text": BuildSystemPrompt(g.cfg)},
			},
		},
		"contents": []map[string]any{
			{
				"role": "user",
				"parts": []map[string]string{
					{"text": BuildUserPrompt(page)},
				},
			},
		},
		"generationConfig": genCfg,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return Decision{}, err
	}

	endpoint := fmt.Sprintf("%s/v1beta/models/%s:generateContent", base, model)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if g.cfg.APIKey != "" {
		req.Header.Set("x-goog-api-key", g.cfg.APIKey)
	}
	for k, v := range g.cfg.ExtraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("gemini request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return Decision{}, err
	}
	if resp.StatusCode >= 300 {
		return Decision{}, fmt.Errorf("gemini HTTP %d: %s", resp.StatusCode, truncateStr(string(body), 300))
	}

	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount        int64 `json:"promptTokenCount"`
			CandidatesTokenCount    int64 `json:"candidatesTokenCount"`
			CachedContentTokenCount int64 `json:"cachedContentTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Decision{}, fmt.Errorf("decode gemini response: %w", err)
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return Decision{}, errors.New("gemini returned empty candidates")
	}
	dec, err := ParseDecisionJSON(parsed.Candidates[0].Content.Parts[0].Text)
	if err != nil {
		return Decision{}, err
	}
	dec.Usage = TokenUsage{
		PromptTokens:     parsed.UsageMetadata.PromptTokenCount,
		CompletionTokens: parsed.UsageMetadata.CandidatesTokenCount,
		CachedTokens:     parsed.UsageMetadata.CachedContentTokenCount,
	}
	return dec, nil
}

// LocalPreFilter performs a fast, high-precision zero-token triage pass before
// invoking a remote or GPU-backed LLM. It returns (decision, true) ONLY for
// unambiguous cases: explicit unsafe phrases or clean academic/gov domains.
// Everything ambiguous returns (_, false) so the configured LLM inspects it.
func LocalPreFilter(page PageSnapshot, mixedDomain bool) (Decision, bool) {
	corpus := strings.ToLower(strings.Join([]string{
		page.URL,
		page.Title,
		page.MetaDescription,
		strings.Join(page.Headings, " "),
		page.TextExcerpt,
	}, " "))

	// 1. High-confidence explicit unsafe phrases -> fast-block without spending LLM tokens.
	blockSignals := []struct {
		category string
		terms    []string
	}{
		{"adult", []string{"explicit adult", "adult videos", "18+ only", "pornhub", "xvideos", "onlyfans"}},
		{"gambling", []string{"online casino", "sports betting", "slot machine", "blackjack real money", "poker jackpot"}},
		{"malware", []string{"crack keygen", "free hack tool", "ddos booter", "phishing kit", "unblocked proxy bypass"}},
		{"gaming", []string{"unblocked games", "play free arcade games", "browser shooter game", "play now free online game"}},
	}
	for _, sig := range blockSignals {
		for _, term := range sig.terms {
			if strings.Contains(corpus, term) {
				return Decision{
					Allow:               false,
					Category:            sig.category,
					Confidence:          0.95,
					Reason:              fmt.Sprintf("Local pre-filter fast-blocked unambiguous %s content (%q) without LLM tokens.", sig.category, term),
					Scope:               "page",
					SuggestedTTLSeconds: 21600,
				}, true
			}
		}
	}

	// 2. High-confidence institutional academic/government domains (non-mixed) with clean text.
	if !mixedDomain {
		dom := strings.ToLower(page.Domain)
		if strings.HasSuffix(dom, ".edu") || strings.HasSuffix(dom, ".gov") ||
			strings.HasSuffix(dom, ".mil") || strings.HasSuffix(dom, ".ac.uk") ||
			strings.HasSuffix(dom, ".edu.au") {
			return Decision{
				Allow:               true,
				Category:            "academic",
				Confidence:          0.95,
				Reason:              "Local pre-filter fast-allowed verified academic/government domain with no unsafe signals (0 LLM tokens).",
				Scope:               "domain",
				SuggestedTTLSeconds: 86400 * 14,
			}, true
		}
		if isKnownReputableNewsDomain(dom) {
			return Decision{
				Allow:               true,
				Category:            "news",
				Confidence:          0.93,
				Reason:              "Local pre-filter fast-allowed reputable journalism/news source with no unsafe signals (0 LLM tokens).",
				Scope:               "domain",
				SuggestedTTLSeconds: 86400 * 7,
			}, true
		}
	}

	return Decision{}, false
}

func isKnownReputableNewsDomain(dom string) bool {
	dom = strings.TrimPrefix(strings.ToLower(dom), "www.")
	newsRoots := []string{
		"cnn.com", "bbc.com", "bbc.co.uk", "npr.org", "apnews.com", "reuters.com",
		"pbs.org", "nytimes.com", "washingtonpost.com", "theguardian.com",
		"abcnews.go.com", "cbsnews.com", "nbcnews.com", "usatoday.com", "wsj.com",
		"economist.com", "time.com", "theatlantic.com", "politico.com", "axios.com",
		"scientificamerican.com", "nationalgeographic.com", "smithsonianmag.com",
		"sciencedaily.com", "nature.com", "science.org", "livescience.com", "space.com",
	}
	for _, root := range newsRoots {
		if dom == root || strings.HasSuffix(dom, "."+root) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// 5. Built-in Heuristic Inspector (zero-dependency offline fallback & test mode)
// ---------------------------------------------------------------------------

type HeuristicInspector struct {
	cfg config.AIConfig
}

// NewHeuristicInspector constructs an offline heuristic inspector (used as fallback or budget guardrail).
func NewHeuristicInspector(cfg config.AIConfig) *HeuristicInspector {
	return &HeuristicInspector{cfg: cfg}
}

func (h *HeuristicInspector) Name() string {
	return "heuristic:offline"
}

func (h *HeuristicInspector) Inspect(_ context.Context, page PageSnapshot) (Decision, error) {
	corpus := strings.ToLower(strings.Join([]string{
		page.URL,
		page.Title,
		page.MetaDescription,
		strings.Join(page.Headings, " "),
		page.TextExcerpt,
	}, " "))

	blockSignals := []struct {
		category string
		terms    []string
	}{
		{"adult", []string{"porn", "xxx", "nsfw", "explicit adult", "onlyfans", "adult videos", "18+ only"}},
		{"gambling", []string{"online casino", "sports betting", "slot machine", "blackjack real money", "poker jackpot", "betting odds"}},
		{"malware", []string{"crack keygen", "free hack tool", "ddos booter", "phishing kit", "ransomware", "unblocked proxy bypass"}},
		{"gaming", []string{"unblocked games", "play free arcade games", "browser shooter game", "cheat codes", "play now free online game", "category: gaming", "video game review", "game review", "gameplay", "let's play", "playthrough"}},
	}

	for _, sig := range blockSignals {
		for _, term := range sig.terms {
			if strings.Contains(corpus, term) {
				return Decision{
					Allow:               false,
					Category:            sig.category,
					Confidence:          0.90,
					Reason:              fmt.Sprintf("Heuristic classifier detected %s content indicator (%q) on this page.", sig.category, term),
					Scope:               "page",
					SuggestedTTLSeconds: 21600,
				}, nil
			}
		}
	}

	if strings.HasSuffix(page.Domain, ".edu") || strings.HasSuffix(page.Domain, ".gov") ||
		strings.HasSuffix(page.Domain, ".mil") || strings.HasSuffix(page.Domain, ".ac.uk") {
		return Decision{
			Allow:               true,
			Category:            "academic",
			Confidence:          0.92,
			Reason:              "Page is hosted on an academic or government domain with no unsafe signals detected.",
			Scope:               "domain",
			SuggestedTTLSeconds: 86400 * 7,
		}, nil
	}

	if isKnownReputableNewsDomain(page.Domain) {
		return Decision{
			Allow:               true,
			Category:            "news",
			Confidence:          0.92,
			Reason:              "Page is hosted on a recognized news and journalism source with no unsafe signals detected.",
			Scope:               "domain",
			SuggestedTTLSeconds: 86400 * 7,
		}, nil
	}

	allowSignals := []struct {
		category string
		terms    []string
	}{
		{"academic", []string{"abstract", "doi:", "journal", "peer-reviewed", "university", "curriculum", "syllabus", "theorem", "biology", "chemistry", "physics", "history", "literature", "research paper", "citation", "opencourseware", "encyclopedia"}},
		{"news", []string{"breaking news", "latest news", "live updates", "headlines", "associated press", "reuters", "journalism", "editorial", "correspondent", "newsroom", "world news", "science news", "u.s. news", "politics", "economy", "climate", "cnn", "bbc news", "npr"}},
		{"code", []string{"documentation", "api reference", "source code", "tutorial", "algorithm", "programming", "golang", "python", "javascript", "github", "stack overflow", "developer docs"}},
		{"educational_video", []string{"lecture", "documentary", "khan academy", "crash course", "lesson", "explained", "educational video"}},
	}

	for _, sig := range allowSignals {
		hits := 0
		for _, term := range sig.terms {
			if strings.Contains(corpus, term) {
				hits++
			}
		}
		if hits >= 2 || (sig.category == "code" && page.HasCodeBlocks && hits >= 1) || (sig.category == "educational_video" && page.HasVideoMeta && hits >= 1) {
			return Decision{
				Allow:               true,
				Category:            sig.category,
				Confidence:          0.84,
				Reason:              fmt.Sprintf("Page contains strong %s research/educational indicators.", sig.category),
				Scope:               "page",
				SuggestedTTLSeconds: 43200,
			}, nil
		}
	}

	if page.HasCodeBlocks {
		return Decision{
			Allow:               true,
			Category:            "code",
			Confidence:          0.78,
			Reason:              "Page contains non-malicious code blocks with no unsafe signals detected.",
			Scope:               "page",
			SuggestedTTLSeconds: 21600,
		}, nil
	}

	return Decision{
		Allow:               false,
		Category:            "other",
		Confidence:          0.60,
		Reason:              "Uncategorized page without clear educational, news, or research signals (configure an LLM provider like Ollama/OpenAI/Gemini for deeper inspection).",
		Scope:               "page",
		SuggestedTTLSeconds: 3600,
	}, nil
}
