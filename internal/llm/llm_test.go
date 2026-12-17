package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProviders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/messages":
			if r.Header.Get("x-api-key") != "k" || body["system"] != "sys" {
				w.WriteHeader(401)
				return
			}
			_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"from anthropic"}]}`)
		case "/v1/chat/completions":
			if r.Header.Get("Authorization") != "Bearer k" {
				w.WriteHeader(401)
				return
			}
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"from openai"}}]}`)
		case "/api/chat":
			_, _ = io.WriteString(w, `{"message":{"role":"assistant","content":"from ollama"}}`)
		}
	}))
	defer srv.Close()
	for _, c := range []struct {
		cfg  Config
		want string
	}{
		{Config{Provider: "anthropic", APIKey: "k", BaseURL: srv.URL}, "from anthropic"},
		{Config{Provider: "openai", APIKey: "k", BaseURL: srv.URL + "/v1"}, "from openai"},
		{Config{Provider: "ollama", BaseURL: srv.URL}, "from ollama"},
	} {
		p, err := New(c.cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.Complete(context.Background(), "sys", []Message{{Role: "user", Content: "hi"}})
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v", c.cfg.Provider, got, err)
		}
	}
	if _, err := New(Config{Provider: "nope"}); err == nil {
		t.Error("unknown provider accepted")
	}
	t.Setenv("ANTHROPIC_API_KEY", "")
	if _, err := New(Config{Provider: "anthropic"}); err == nil {
		t.Error("anthropic without a key accepted")
	}
}

func TestExtractJSON(t *testing.T) {
	for in, want := range map[string]string{
		"x {\"a\": \"}\"} y":              "{\"a\": \"}\"}",
		"```json\n{\"a\":{\"b\":1}}\n```": "{\"a\":{\"b\":1}}",
		"none":                            "",
	} {
		if got := ExtractJSON(in); got != want {
			t.Errorf("ExtractJSON(%q) = %q, want %q", in, got, want)
		}
	}
}
