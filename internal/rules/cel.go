package rules

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/interpreter"
	"cel.dev/cel-go/parser"
)

// CostLimit is the runtime cost budget of one rule evaluation (CEL cost units: roughly one per
// operation, more for string scans and regular expressions in proportion to their input). A rule that
// exceeds it stops and does not match. Real rules cost tens to a few hundred units.
const CostLimit = 20000

// Fields available to expressions. Each is declared as a typed, qualified variable, so a typo or a
// type error (session.requests > "3") fails at load time, not at request time.
var fields = []struct {
	name string
	typ  *cel.Type
}{
	{"request.method", cel.StringType}, {"request.path", cel.StringType}, {"request.query", cel.StringType},
	{"request.host", cel.StringType}, {"request.ip", cel.StringType}, {"request.ua", cel.StringType},
	{"request.headers", cel.MapType(cel.StringType, cel.StringType)}, {"request.content_type", cel.StringType},
	{"request.body_size", cel.IntType}, {"request.proto", cel.StringType},
	{"session.id", cel.StringType}, {"session.requests", cel.IntType}, {"session.requests_1m", cel.IntType},
	{"session.distinct_paths", cel.IntType}, {"session.not_found_1m", cel.IntType},
	{"session.secret_path_hits_1m", cel.IntType}, {"session.decoy_hits", cel.IntType},
	{"session.median_gap_ms", cel.DoubleType}, {"session.age_s", cel.IntType}, {"session.label", cel.StringType},
	{"session.confidence", cel.DoubleType}, {"session.self_reported", cel.BoolType}, {"session.has_cookie", cel.BoolType},
	{"decoy.hit", cel.BoolType}, {"decoy.kind", cel.StringType},
}

// FieldNames lists every field an expression can use (for docs and error messages).
func FieldNames() []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = f.name
	}
	return out
}

var (
	envOnce sync.Once
	envVal  *cel.Env
	envErr  error
)

func celEnv() (*cel.Env, error) {
	envOnce.Do(func() {
		opts := []cel.EnvOption{
			ext.Strings(),
			// session.median_gap_ms >= 800 compares a double with an int literal.
			cel.CrossTypeNumericComparisons(true),
			cel.Macros(
				// ua_matches("re") is request.ua.matches("(?i)re"): case-insensitive, and the pattern
				// must be a literal so it is checked (and compiled) once at load.
				cel.GlobalMacro("ua_matches", 1, expandUAMatches),
				// path_in(["/.env", "/backup/*", "*/.git/config"]) tests request.path against a list of
				// paths: exact, prefix (trailing *), suffix (leading *) or contains (*both*), ignoring case.
				cel.GlobalMacro("path_in", 1, expandPathIn),
				// header_matches("re") is true when any header value matches (?i)re.
				cel.GlobalMacro("header_matches", 1, expandHeaderMatches),
			),
			cel.Function("_header_matches",
				cel.Overload("_header_matches_map_string", []*cel.Type{cel.MapType(cel.StringType, cel.StringType), cel.StringType}, cel.BoolType,
					cel.BinaryBinding(headerMatchesBinding))),
			cel.Function("_path_in",
				cel.Overload("_path_in_string_string", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
					cel.BinaryBinding(pathInBinding))),
		}
		for _, f := range fields {
			opts = append(opts, cel.Variable(f.name, f.typ))
		}
		envVal, envErr = cel.NewEnv(opts...)
	})
	return envVal, envErr
}

func expandUAMatches(eh parser.ExprHelper, _ ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
	arg := args[0]
	lit, ok := literalString(arg)
	if !ok {
		return nil, eh.NewError(arg.ID(), "ua_matches needs a string literal")
	}
	if _, err := regexp.Compile("(?i)" + lit); err != nil {
		return nil, eh.NewError(arg.ID(), "ua_matches: "+err.Error())
	}
	ua := eh.NewSelect(eh.NewIdent("request"), "ua")
	return eh.NewMemberCall("matches", ua, eh.NewLiteral(types.String("(?i)"+lit))), nil
}

func expandHeaderMatches(eh parser.ExprHelper, _ ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
	arg := args[0]
	lit, ok := literalString(arg)
	if !ok {
		return nil, eh.NewError(arg.ID(), "header_matches needs a string literal")
	}
	if _, err := regexp.Compile("(?i)" + lit); err != nil {
		return nil, eh.NewError(arg.ID(), "header_matches: "+err.Error())
	}
	return eh.NewCall("_header_matches", eh.NewSelect(eh.NewIdent("request"), "headers"), eh.NewLiteral(types.String("(?i)"+lit))), nil
}

// headerMatchesBinding is the unoptimized _header_matches (headerMatchesOptimization replaces it).
func headerMatchesBinding(lhs, rhs ref.Val) ref.Val {
	pat, ok := rhs.(types.String)
	if !ok {
		return types.False
	}
	f, err := compileFast(string(pat))
	if err != nil {
		return types.WrapErr(err)
	}
	return types.Bool(anyHeaderMatches(lhs, f))
}

func expandPathIn(eh parser.ExprHelper, _ ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
	arg := args[0]
	if arg.Kind() != ast.ListKind {
		return nil, eh.NewError(arg.ID(), "path_in needs a list literal")
	}
	var pats []string
	for _, el := range arg.AsList().Elements() {
		s, ok := literalString(el)
		if !ok || s == "" || strings.Contains(s, pathSep) {
			return nil, eh.NewError(el.ID(), "path_in needs a list of non-empty string literals")
		}
		pats = append(pats, s)
	}
	if len(pats) == 0 {
		return nil, eh.NewError(arg.ID(), "path_in needs at least one path")
	}
	// The list travels as one string constant so it is compiled once (pathInOptimization).
	return eh.NewCall("_path_in", eh.NewSelect(eh.NewIdent("request"), "path"), eh.NewLiteral(types.String(strings.Join(pats, pathSep)))), nil
}

func literalString(e ast.Expr) (string, bool) {
	if e.Kind() != ast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().(types.String)
	return string(s), ok
}

// pathInBinding is the unoptimized _path_in (pathInOptimization replaces it for constant lists,
// which is every list the path_in macro produces).
func pathInBinding(lhs, rhs ref.Val) ref.Val {
	p, ok := lhs.(types.String)
	list, ok2 := rhs.(types.String)
	if !ok || !ok2 {
		return types.False
	}
	return types.Bool(pathIn(string(p), strings.Split(strings.ToLower(string(list)), pathSep)))
}

// PathMatch tests a (lower-case) path against one path_in pattern: exact, "prefix*", "*suffix" or
// "*contains*".
func PathMatch(path, pattern string) bool {
	lead, trail := strings.HasPrefix(pattern, "*"), strings.HasSuffix(pattern, "*") && len(pattern) > 1
	switch {
	case lead && trail:
		return strings.Contains(path, pattern[1:len(pattern)-1])
	case lead:
		return strings.HasSuffix(path, pattern[1:])
	case trail:
		return strings.HasPrefix(path, pattern[:len(pattern)-1])
	}
	return path == pattern
}

// Program is a compiled rule expression.
type Program struct {
	tracked cel.Program // stops at CostLimit
	fast    cel.Program // no cost tracking; nil when the estimate is over CostLimit
	// Cost is the estimated worst-case cost for inputs within the size envelope.
	Cost uint64
}

// Compile type-checks an expression (it must be a bool), estimates its cost and plans it.
func Compile(expr string) (*Program, error) {
	env, err := celEnv()
	if err != nil {
		return nil, err
	}
	checked, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("expression: %w", iss.Err())
	}
	if !checked.OutputType().IsExactType(cel.BoolType) {
		return nil, fmt.Errorf("expression must be a bool, not %s", checked.OutputType())
	}
	opts := []cel.ProgramOption{cel.EvalOptions(cel.OptOptimize),
		cel.OptimizeRegex(matchesOptimization, pathInOptimization, headerMatchesOptimization)}
	p := &Program{}
	if p.tracked, err = env.Program(checked, append(opts, cel.CostLimit(CostLimit))...); err != nil {
		return nil, err
	}
	if c, err := estimateCost(env, checked); err == nil {
		p.Cost = c
		if c <= CostLimit {
			if p.fast, err = env.Program(checked, opts...); err != nil {
				return nil, err
			}
		}
	} else {
		p.Cost = ^uint64(0)
	}
	return p, nil
}

func (p *Program) eval(act *activation, inEnvelope bool) (ref.Val, error) {
	prg := p.tracked
	if inEnvelope && p.fast != nil {
		prg = p.fast
	}
	out, _, err := prg.Eval(act)
	return out, err
}

// activation resolves the declared fields from the Go structs without building maps. Values are
// boxed once per Evaluate and shared by every rule.
type activation struct {
	r    *Request
	s    *Session
	d    *Decoy
	have uint32
	vals [32]any
}

func (a *activation) Parent() interpreter.Activation { return nil }

func (a *activation) ResolveName(name string) (any, bool) {
	i := fieldIndex(name)
	if i < 0 {
		return nil, false
	}
	if a.have&(1<<i) != 0 {
		return a.vals[i], true
	}
	v := a.value(i)
	a.vals[i] = v
	a.have |= 1 << i
	return v, true
}

func fieldIndex(name string) int {
	switch name {
	case "request.method":
		return 0
	case "request.path":
		return 1
	case "request.query":
		return 2
	case "request.host":
		return 3
	case "request.ip":
		return 4
	case "request.ua":
		return 5
	case "request.headers":
		return 6
	case "request.content_type":
		return 7
	case "request.body_size":
		return 8
	case "request.proto":
		return 9
	case "session.id":
		return 10
	case "session.requests":
		return 11
	case "session.requests_1m":
		return 12
	case "session.distinct_paths":
		return 13
	case "session.not_found_1m":
		return 14
	case "session.secret_path_hits_1m":
		return 15
	case "session.decoy_hits":
		return 16
	case "session.median_gap_ms":
		return 17
	case "session.age_s":
		return 18
	case "session.label":
		return 19
	case "session.confidence":
		return 20
	case "session.self_reported":
		return 21
	case "session.has_cookie":
		return 22
	case "decoy.hit":
		return 23
	case "decoy.kind":
		return 24
	}
	return -1
}

func (a *activation) value(i int) any {
	r, s, d := a.r, a.s, a.d
	switch i {
	case 0:
		return types.String(r.Method)
	case 1:
		return types.String(r.Path)
	case 2:
		return types.String(r.Query)
	case 3:
		return types.String(r.Host)
	case 4:
		return types.String(r.IP)
	case 5:
		return types.String(r.UA)
	case 6:
		h := r.Headers
		if h == nil {
			h = map[string]string{}
		}
		return types.NewStringStringMap(types.DefaultTypeAdapter, h)
	case 7:
		return types.String(r.ContentType)
	case 8:
		return types.Int(r.BodySize)
	case 9:
		return types.String(r.Proto)
	case 10:
		return types.String(s.ID)
	case 11:
		return types.Int(s.Requests)
	case 12:
		return types.Int(s.Requests1m)
	case 13:
		return types.Int(s.DistinctPaths)
	case 14:
		return types.Int(s.NotFound1m)
	case 15:
		return types.Int(s.SecretPathHits1m)
	case 16:
		return types.Int(s.DecoyHits)
	case 17:
		return types.Double(s.MedianGapMs)
	case 18:
		return types.Int(s.AgeS)
	case 19:
		return types.String(s.Label)
	case 20:
		return types.Double(s.Confidence)
	case 21:
		return types.Bool(s.SelfReported)
	case 22:
		return types.Bool(s.HasCookie)
	case 23:
		return types.Bool(d.Hit)
	case 24:
		return types.String(d.Kind)
	}
	return nil
}
