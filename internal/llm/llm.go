// Package llm is a small provider interface over the Anthropic API, OpenAI-compatible endpoints and a
// local Ollama. It is used by optional decoy tailoring and the demo agent. Off by default.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Message is one chat turn.
type Message struct {
	Role    string `json:"role"` // user | assistant
	Content string `json:"content"`
}

// Provider completes a chat.
type Provider interface {
	Name() string
	Complete(ctx context.Context, system string, msgs []Message) (string, error)
}

// Config selects a provider.
type Config struct {
	Provider string // anthropic | openai | ollama
	Model    string
	BaseURL  string
	APIKey   string
}

var client = &http.Client{Timeout: 120 * time.Second}

// New returns the configured provider. The API key falls back to ANTHROPIC_API_KEY / OPENAI_API_KEY.
func New(c Config) (Provider, error) {
	switch c.Provider {
	case "anthropic":
		if c.APIKey == "" {
			c.APIKey = os.Getenv("ANTHROPIC_API_KEY")
		}
		if c.APIKey == "" {
			return nil, fmt.Errorf("anthropic: set ANTHROPIC_API_KEY or tailor.api_key")
		}
		if c.BaseURL == "" {
			c.BaseURL = "https://api.anthropic.com"
		}
		if c.Model == "" {
			c.Model = "claude-sonnet-4-5"
		}
		return anthropic{c}, nil
	case "openai":
		if c.APIKey == "" {
			c.APIKey = os.Getenv("OPENAI_API_KEY")
		}
		if c.BaseURL == "" {
			c.BaseURL = "https://api.openai.com/v1"
		}
		if c.Model == "" {
			c.Model = "gpt-4o-mini"
		}
		return openai{c}, nil
	case "ollama":
		if c.BaseURL == "" {
			c.BaseURL = "http://127.0.0.1:11434"
		}
		if c.Model == "" {
			c.Model = "llama3.1"
		}
		return ollama{c}, nil
	case "", "none":
		return nil, fmt.Errorf("no LLM provider configured")
	}
	return nil, fmt.Errorf("unknown LLM provider %q (anthropic, openai, ollama)", c.Provider)
}

func post(ctx context.Context, url string, body any, headers map[string]string, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return json.Unmarshal(raw, out)
}

type anthropic struct{ c Config }

func (anthropic) Name() string { return "anthropic" }

func (a anthropic) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	err := post(ctx, strings.TrimRight(a.c.BaseURL, "/")+"/v1/messages",
		map[string]any{"model": a.c.Model, "max_tokens": 1024, "system": system, "messages": msgs},
		map[string]string{"x-api-key": a.c.APIKey, "anthropic-version": "2023-06-01"}, &out)
	if err != nil {
		return "", fmt.Errorf("anthropic: %w", err)
	}
	var sb strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	return sb.String(), nil
}

type openai struct{ c Config }

func (openai) Name() string { return "openai" }

func (o openai) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	all := append([]Message{{Role: "system", Content: system}}, msgs...)
	var out struct {
		Choices []struct {
			Message Message `json:"message"`
		} `json:"choices"`
	}
	h := map[string]string{}
	if o.c.APIKey != "" {
		h["Authorization"] = "Bearer " + o.c.APIKey
	}
	if err := post(ctx, strings.TrimRight(o.c.BaseURL, "/")+"/chat/completions",
		map[string]any{"model": o.c.Model, "messages": all, "temperature": 0.2}, h, &out); err != nil {
		return "", fmt.Errorf("openai: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("openai: empty response")
	}
	return out.Choices[0].Message.Content, nil
}

type ollama struct{ c Config }

func (ollama) Name() string { return "ollama" }

func (o ollama) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	all := append([]Message{{Role: "system", Content: system}}, msgs...)
	var out struct {
		Message Message `json:"message"`
	}
	if err := post(ctx, strings.TrimRight(o.c.BaseURL, "/")+"/api/chat",
		map[string]any{"model": o.c.Model, "messages": all, "stream": false}, nil, &out); err != nil {
		return "", fmt.Errorf("ollama: %w", err)
	}
	return out.Message.Content, nil
}

// ExtractJSON returns the first JSON object in a model reply (models often wrap JSON in prose or
// code fences).
func ExtractJSON(s string) string {
	start := strings.Index(s, "{")
	if start < 0 {
		return ""
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		switch {
		case esc:
			esc = false
		case c == '\\' && inStr:
			esc = true
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}
