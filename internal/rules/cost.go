package rules

import (
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/cost"
)

// Cost control. Every rule has two programs: one with runtime cost tracking (stops at CostLimit) and,
// when the rule's worst-case cost estimated at load time is within CostLimit, one without. The
// estimate assumes inputs within the envelope below; a request outside it (a 10 KB User-Agent, 200
// headers) runs every rule on the tracked program. Tracking roughly doubles evaluation time, so this
// keeps the common case fast without giving up the limit.

// envelope bounds the input sizes the static estimate assumes.
var envelope = map[string]uint64{
	"request.method": maxMethod, "request.path": maxPath, "request.query": maxQuery, "request.host": maxHost,
	"request.ip": maxIP, "request.ua": maxUA, "request.content_type": maxContentType, "request.proto": maxProto,
	"request.headers": maxHeaders, "request.headers.@keys": maxHeaderKey, "request.headers.@values": maxHeaderValue,
	"session.id": maxSessionID, "session.label": maxLabel, "decoy.kind": maxDecoyKind,
}

// Envelope sizes, also used by the estimator.
const (
	maxMethod, maxPath, maxQuery, maxHost, maxIP, maxUA = 16, 2048, 4096, 256, 64, 1024
	maxContentType, maxProto, maxHeaders                = 256, 16, 64
	maxHeaderKey, maxHeaderValue                        = 128, 4096
	maxSessionID, maxLabel, maxDecoyKind                = 128, 32, 64
)

func withinEnvelope(r *Request, s *Session, d *Decoy) bool {
	if len(r.Method) > maxMethod || len(r.Path) > maxPath || len(r.Query) > maxQuery || len(r.Host) > maxHost ||
		len(r.IP) > maxIP || len(r.UA) > maxUA || len(r.ContentType) > maxContentType || len(r.Proto) > maxProto ||
		len(r.Headers) > maxHeaders || len(s.ID) > maxSessionID || len(s.Label) > maxLabel || len(d.Kind) > maxDecoyKind {
		return false
	}
	for k, v := range r.Headers {
		if len(k) > maxHeaderKey || len(v) > maxHeaderValue {
			return false
		}
	}
	return true
}

type sizeEstimator struct{}

func (sizeEstimator) EstimateCallCost(string, string, *cost.AstNode, []cost.AstNode) *cost.CallEstimate {
	return nil
}

func (sizeEstimator) EstimateSize(n cost.AstNode) *cost.SizeEstimate {
	if max, ok := envelope[strings.Join(n.Path(), ".")]; ok {
		return &cost.SizeEstimate{Min: 0, Max: max}
	}
	return nil
}

// estimateCost is the worst-case cost of an expression for inputs within the envelope.
func estimateCost(env *cel.Env, checked *cel.Ast) (uint64, error) {
	est, err := env.EstimateCost(checked, sizeEstimator{})
	if err != nil {
		return 0, err
	}
	return est.Max, nil
}
