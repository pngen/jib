// Package decision is the JIB layer's decision interface: the ops a gate
// may call over the AGIOS wire protocol, and the layer process's main. The
// boundary enforcer, its jurisdictions, domains, rules and artifact bindings
// live in this process.
//
// Bindings are signed twice: with the client's own Ed25519 key and with an
// SLH-DSA-SHA2-128f key derived from its seed (core.BindingSLHDSAKey), and a
// binding verifies only when both signatures do. The layer loads the key at
// startup from the file named by AGIOS_JIB_SIGNING_KEY_FILE: a PEM "PRIVATE
// KEY" block (PKCS#8, as `openssl genpkey -algorithm ed25519` writes) or a
// 32-byte seed as 64 hex characters. The private keys never cross the wire.
// binding_key returns both public keys, which every binding also carries, so
// gates and auditors can pin them; they stay the same across restarts
// because they come from the client's key.
//
// Without a usable key the layer keeps running and serves every other op,
// but refuses bindings: Core layers stay up, and binding fails closed.
package decision

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/pngen/jib/agioswire"
	"github.com/pngen/jib/core"
)

// Layer is the name announced in the hello and in describe.
const Layer = "jib"

// SigningKeyEnv names the file that holds the client's binding key.
const SigningKeyEnv = "AGIOS_JIB_SIGNING_KEY_FILE"

// BindRequest is the request body for bind_artifact. An empty binding type
// means the enforcer's default ("static").
type BindRequest struct {
	ArtifactID     string `json:"artifact_id"`
	JurisdictionID string `json:"jurisdiction_id"`
	ArtifactHash   string `json:"artifact_hash"`
	BindingType    string `json:"binding_type"`
}

// ArtifactRef is the request body for resolve_jurisdictions.
type ArtifactRef struct {
	ArtifactID string `json:"artifact_id"`
}

// CrossingRequest is the request body for check_boundary: may this artifact
// execute across from the source domain to the target domain?
type CrossingRequest struct {
	ArtifactID     string `json:"artifact_id"`
	SourceDomainID string `json:"source_domain_id"`
	TargetDomainID string `json:"target_domain_id"`
}

// BindingKey is the reply to binding_key: the two public keys that verify
// every binding this layer signs, Ed25519 and SLH-DSA-SHA2-128f.
type BindingKey struct {
	Algorithm       string            `json:"algorithm"`
	PublicKey       ed25519.PublicKey `json:"public_key"`
	SLHDSAPublicKey []byte            `json:"slh_dsa_public_key"`
}

var ops = []agioswire.Op{
	{Op: "describe", Request: "null", Response: "description"},
	{Op: "register_jurisdiction", Request: "core.Jurisdiction", Response: "null"},
	{Op: "register_domain", Request: "core.ExecutionDomain", Response: "null"},
	{Op: "register_boundary", Request: "core.Boundary", Response: "null"},
	{Op: "bind_artifact", Request: "BindRequest", Response: "core.CryptographicBinding"},
	{Op: "binding_key", Request: "null", Response: "BindingKey"},
	{Op: "resolve_jurisdictions", Request: "ArtifactRef", Response: "[]string"},
	{Op: "check_boundary", Request: "CrossingRequest", Response: "core.BoundaryProof"},
}

// State is the layer state the ops act on.
type State struct {
	enforcer  *core.BoundaryEnforcer
	key       ed25519.PrivateKey // nil when no usable key is configured
	slhPublic []byte             // the SLH-DSA public key derived from key
	keyErr    error              // why bindings are refused when key is nil
}

// NewState returns an empty enforcer with the signing key from keyPath. A
// missing or unusable key is recorded, not fatal: bindings are refused.
func NewState(keyPath string) *State {
	s := &State{enforcer: core.NewBoundaryEnforcer()}
	s.key, s.keyErr = LoadSigningKey(keyPath)
	if s.key != nil {
		if _, s.slhPublic, s.keyErr = core.BindingSLHDSAKey(s.key); s.keyErr != nil {
			s.key = nil
		}
	}
	return s
}

// LoadSigningKey reads an Ed25519 signing key: one PEM "PRIVATE KEY" block
// (PKCS#8) or a 32-byte seed written as 64 hex characters.
func LoadSigningKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, fmt.Errorf("no signing key configured: set %s to the client's Ed25519 key file", SigningKeyEnv)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	text := bytes.TrimSpace(data)
	if bytes.HasPrefix(text, []byte("-----BEGIN")) {
		block, rest := pem.Decode(text)
		if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("signing key file must hold exactly one PEM PRIVATE KEY block")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("signing key: %w", err)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key is %T, not an Ed25519 key", parsed)
		}
		return key, nil
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing key file must hold a PEM PRIVATE KEY block or a 32-byte seed as 64 hex characters")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// The enforcer's Register methods drop invalid or conflicting entries
// without saying so. An accepted registration always stores a fresh copy,
// so an unchanged entry means the enforcer refused it. Requests are
// serialized, so reading the enforcer's maps here races with nothing.
func refusedIf(unchanged bool, what string) error {
	if unchanged {
		return errors.New(what + " registration refused: invalid or conflicting")
	}
	return nil
}

// Handle serves one op.
func (s *State) Handle(op string, request json.RawMessage) (any, error) {
	be := s.enforcer
	switch op {
	case "describe":
		if err := agioswire.NoRequest(op, request); err != nil {
			return nil, err
		}
		types := agioswire.Schemas(core.Jurisdiction{}, core.ExecutionDomain{}, core.Boundary{}, BindRequest{},
			core.CryptographicBinding{}, BindingKey{}, ArtifactRef{}, CrossingRequest{}, core.BoundaryProof{})
		return agioswire.Describe(Layer, ops, types), nil
	case "register_jurisdiction":
		var j core.Jurisdiction
		if err := agioswire.Decode(op, request, &j); err != nil {
			return nil, err
		}
		before := be.Jurisdictions[j.ID]
		be.RegisterJurisdiction(&j)
		after := be.Jurisdictions[j.ID]
		return nil, refusedIf(after == nil || after == before, "jurisdiction")
	case "register_domain":
		var d core.ExecutionDomain
		if err := agioswire.Decode(op, request, &d); err != nil {
			return nil, err
		}
		before := be.ExecutionDomains[d.ID]
		be.RegisterExecutionDomain(&d)
		after := be.ExecutionDomains[d.ID]
		return nil, refusedIf(after == nil || after == before, "execution domain")
	case "register_boundary":
		var b core.Boundary
		if err := agioswire.Decode(op, request, &b); err != nil {
			return nil, err
		}
		key := b.SourceJurisdictionID + ":" + b.TargetJurisdictionID
		before := be.Boundaries[key]
		be.RegisterBoundary(&b)
		after := be.Boundaries[key]
		return nil, refusedIf(after == nil || after == before, "boundary")
	case "bind_artifact":
		var r BindRequest
		if err := agioswire.Decode(op, request, &r); err != nil {
			return nil, err
		}
		if s.key == nil {
			return nil, fmt.Errorf("binding refused: %v", s.keyErr)
		}
		return be.BindArtifactToJurisdiction(r.ArtifactID, r.JurisdictionID, s.key, r.ArtifactHash, r.BindingType)
	case "binding_key":
		if err := agioswire.NoRequest(op, request); err != nil {
			return nil, err
		}
		if s.key == nil {
			return nil, fmt.Errorf("no binding key: %v", s.keyErr)
		}
		return BindingKey{Algorithm: core.BindingAlgorithm, PublicKey: s.key.Public().(ed25519.PublicKey), SLHDSAPublicKey: s.slhPublic}, nil
	case "resolve_jurisdictions":
		var r ArtifactRef
		if err := agioswire.Decode(op, request, &r); err != nil {
			return nil, err
		}
		return be.ResolveJurisdictionForArtifact(r.ArtifactID), nil
	case "check_boundary":
		var r CrossingRequest
		if err := agioswire.Decode(op, request, &r); err != nil {
			return nil, err
		}
		return be.CheckBoundary(r.ArtifactID, r.SourceDomainID, r.TargetDomainID)
	}
	return nil, fmt.Errorf("unknown op `%s`", op)
}

// Rules is what the protocol enforces for this layer. Each decision op's
// verdict: where it sits in the result, and the one value that approves.
// The layer keeps state between calls, so every request must name the
// epoch it was made for.
var Rules = agioswire.Rules{
	Verdicts: []agioswire.VerdictRule{
		{Op: "check_boundary", Path: "Allowed", Approve: `true`},
	},
	EpochBound: true,
}

// Run is the layer process's main: the signing key, the startup line, the
// decision interface when AGIOS_GATE_TOKEN is set, then the supervised wait.
func Run() {
	state := NewState(os.Getenv(SigningKeyEnv))
	if state.keyErr != nil {
		fmt.Fprintf(os.Stderr, "%s bindings disabled: %v\n", Layer, state.keyErr)
	}
	agioswire.RunRules(Layer, Rules, state.Handle)
}
