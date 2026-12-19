package rules

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/interpreter"
)

// Matching speed. Rules are mostly "does this field contain one of these words": Go's regexp walks
// such alternations position by position, which for 200 rules costs milliseconds per request. Every
// constant pattern is compiled once at load, together with a set of literals at least one of which any
// match must contain; when none of them is in the input (the usual case) the regexp is not run.

// fastRegex is a compiled pattern with its required-literal prefilter.
type fastRegex struct {
	re   *regexp.Regexp
	lits []literal // nil when the pattern has no usable required literal
}

// literal is a lower-case string a match must contain (one of the set). proves is true when the
// literal is a whole alternative of a case-insensitive pattern, so finding it is a match by itself.
type literal struct {
	s      string
	proves bool
}

const maxPrefilterLiterals = 64

func compileFast(pattern string) (*fastRegex, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	f := &fastRegex{re: re}
	if p, err := syntax.Parse(pattern, syntax.Perl); err == nil {
		if lits, ok := required(p.Simplify(), true); ok && len(lits) <= maxPrefilterLiterals {
			f.lits = lits
		}
	}
	return f, nil
}

func (f *fastRegex) match(s string) bool {
	if f.lits != nil {
		l := lowerCached(s)
		hit := false
		for _, lit := range f.lits {
			if strings.Contains(l, lit.s) {
				if lit.proves {
					return true
				}
				hit = true
			}
		}
		if !hit {
			return false
		}
	}
	return f.re.MatchString(s)
}

// required returns literals (lower-case ASCII) at least one of which every match of re contains.
// Comparing lower-cased input with lower-cased literals only makes the prefilter more permissive, so
// it is safe for case-sensitive patterns too. top is true while re is the whole pattern or a whole
// alternative of it: only there does a case-insensitive literal prove a match.
func required(re *syntax.Regexp, top bool) ([]literal, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		s := string(re.Rune)
		if s == "" || !isASCII(s) {
			return nil, false
		}
		return []literal{{strings.ToLower(s), top && re.Flags&syntax.FoldCase != 0}}, true
	case syntax.OpCapture:
		return required(re.Sub[0], top)
	case syntax.OpPlus:
		return required(re.Sub[0], false)
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return required(re.Sub[0], false)
		}
	case syntax.OpConcat:
		var best []literal
		bestLen := 0
		for _, sub := range re.Sub {
			lits, ok := required(sub, false)
			if !ok {
				continue
			}
			if m := minLen(lits); m > bestLen {
				best, bestLen = lits, m
			}
		}
		return best, best != nil
	case syntax.OpAlternate:
		var all []literal
		for _, sub := range re.Sub {
			lits, ok := required(sub, top)
			if !ok {
				return nil, false
			}
			all = append(all, lits...)
		}
		return all, len(all) > 0
	}
	return nil, false
}

func minLen(lits []literal) int {
	m := -1
	for _, l := range lits {
		if m < 0 || len(l.s) < m {
			m = len(l.s)
		}
	}
	return m
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// lowerASCII lower-cases ASCII letters, without allocating when there are none to change.
func lowerASCII(s string) string {
	i := 0
	for ; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			break
		}
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if c := b[i]; 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// lowerCache remembers recent lower-casings: one request's User-Agent is matched by many rules.
// Entries are immutable and checked by content, so a stale or colliding entry is only a miss.
var lowerCache [256]atomic.Pointer[lowerEntry]

type lowerEntry struct{ orig, lower string }

func lowerCached(s string) string {
	if len(s) == 0 {
		return s
	}
	h := (uint(len(s))*31 + uint(s[0])*7 + uint(s[len(s)/2])*13 + uint(s[len(s)-1])) % uint(len(lowerCache))
	if e := lowerCache[h].Load(); e != nil && e.orig == s {
		return e.lower
	}
	l := lowerASCII(s)
	if len(s) <= 4096 {
		lowerCache[h].Store(&lowerEntry{s, l})
	}
	return l
}

// matchesOptimization replaces CEL's constant-pattern `matches` with fastRegex. Keyed by overload
// ID, so it takes precedence over the default regex optimization.
var matchesOptimization = &interpreter.RegexOptimization{
	Function:   "matches",
	OverloadID: "matches_string",
	RegexIndex: 1,
	Factory: func(call interpreter.InterpretableCall, pattern string) (interpreter.InterpretableCall, error) {
		f, err := compileFast(pattern)
		if err != nil {
			return nil, err
		}
		return newConstCall(call, func(v ref.Val) ref.Val {
			in, ok := v.(types.String)
			if !ok {
				return types.NoSuchOverloadErr()
			}
			return types.Bool(f.match(string(in)))
		}), nil
	},
}

// pathSep joins path_in patterns into the single string literal the path_in macro passes.
const pathSep = "\x00"

// pathInOptimization compiles a path_in list once.
var pathInOptimization = &interpreter.RegexOptimization{
	Function:   "_path_in",
	OverloadID: "_path_in_string_string",
	RegexIndex: 1,
	Factory: func(call interpreter.InterpretableCall, list string) (interpreter.InterpretableCall, error) {
		pats := strings.Split(strings.ToLower(list), pathSep)
		return newConstCall(call, func(v ref.Val) ref.Val {
			p, ok := v.(types.String)
			if !ok {
				return types.NoSuchOverloadErr()
			}
			return types.Bool(pathIn(string(p), pats))
		}), nil
	},
}

func pathIn(path string, lowerPatterns []string) bool {
	path = lowerASCII(path)
	for _, pat := range lowerPatterns {
		if PathMatch(path, pat) {
			return true
		}
	}
	return false
}

// headerMatchesOptimization compiles a header_matches pattern once.
var headerMatchesOptimization = &interpreter.RegexOptimization{
	Function:   "_header_matches",
	OverloadID: "_header_matches_map_string",
	RegexIndex: 1,
	Factory: func(call interpreter.InterpretableCall, pattern string) (interpreter.InterpretableCall, error) {
		f, err := compileFast(pattern)
		if err != nil {
			return nil, err
		}
		return newConstCall(call, func(v ref.Val) ref.Val { return types.Bool(anyHeaderMatches(v, f)) }), nil
	},
}

func anyHeaderMatches(v ref.Val, f *fastRegex) bool {
	if h, ok := v.Value().(map[string]string); ok {
		for _, val := range h {
			if f.match(val) {
				return true
			}
		}
		return false
	}
	m, ok := v.(traits.Mapper)
	if !ok {
		return false
	}
	it := m.Iterator()
	for it.HasNext() == types.True {
		if s, ok := m.Get(it.Next()).(types.String); ok && f.match(string(s)) {
			return true
		}
	}
	return false
}

// constCall is a call whose second argument is a constant compiled away: it evaluates the first
// argument and applies fn, without the argument slice CEL's generic call node allocates per
// evaluation. Under cost tracking it runs the generic node, so the tracker sees the call.
type constCall struct {
	interpreter.InterpretableCall // generic node: ID, Function, OverloadID, Args, and the tracked path
	arg                           interpreter.InterpretableV2
	fn                            func(ref.Val) ref.Val
}

func newConstCall(call interpreter.InterpretableCall, fn func(ref.Val) ref.Val) *constCall {
	generic := interpreter.NewCall(call.ID(), call.Function(), call.OverloadID(), call.Args(), func(values ...ref.Val) ref.Val {
		if len(values) != 2 {
			return types.NoSuchOverloadErr()
		}
		return fn(values[0])
	})
	return &constCall{InterpretableCall: generic, arg: call.Args()[0], fn: fn}
}

func (c *constCall) Exec(frame *interpreter.ExecutionFrame) ref.Val {
	if frame.CostTracker() != nil {
		return c.InterpretableCall.Exec(frame)
	}
	return c.apply(c.arg.Exec(frame))
}

func (c *constCall) Eval(a interpreter.Activation) ref.Val { return c.InterpretableCall.Eval(a) }

func (c *constCall) apply(v ref.Val) ref.Val {
	switch v.(type) {
	case *types.Err, *types.Unknown:
		return v
	}
	return c.fn(v)
}
