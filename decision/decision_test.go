package decision

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pngen/jib/agioswire"
	"github.com/pngen/jib/core"
)

const testToken = "pilot-token-0123456789abcdefghijkl"

// RFC 8032, section 7.1, TEST 1: the seed and the public key it derives.
const (
	rfcSeed      = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	rfcPublicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)

func keyFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "jib-signing.key")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newState(t *testing.T) *State {
	t.Helper()
	s := NewState(keyFile(t, rfcSeed+"\n"))
	if s.key == nil {
		t.Fatal(s.keyErr)
	}
	return s
}

func must(t *testing.T, s *State, op, request string) any {
	t.Helper()
	out, err := s.Handle(op, json.RawMessage(request))
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return out
}

func publicKey(t *testing.T, s *State) ed25519.PublicKey {
	t.Helper()
	return must(t, s, "binding_key", `null`).(BindingKey).PublicKey
}

// Two jurisdictions, a domain in each, US artifacts may run in the EU.
func setup(t *testing.T, s *State) {
	t.Helper()
	must(t, s, "register_jurisdiction", `{"ID":"US","Name":"United States","Type":"sovereign","ParentID":null,"Attributes":{}}`)
	must(t, s, "register_jurisdiction", `{"ID":"EU","Name":"European Union","Type":"legal","ParentID":null,"Attributes":null}`)
	must(t, s, "register_domain", `{"ID":"us-east","Name":"US East","JurisdictionID":"US","Metadata":{}}`)
	must(t, s, "register_domain", `{"ID":"eu-west","Name":"EU West","JurisdictionID":"EU","Metadata":{}}`)
	must(t, s, "register_boundary", `{"ID":"us-eu","SourceJurisdictionID":"US","TargetJurisdictionID":"EU","Allowed":true,"Reason":"adequacy decision"}`)
}

const bindModel = `{"artifact_id":"model-7","jurisdiction_id":"US","artifact_hash":"abc123","binding_type":""}`

func crossing(from, to string) string {
	return `{"artifact_id":"model-7","source_domain_id":"` + from + `","target_domain_id":"` + to + `"}`
}

func TestBindingsAreSignedWithTheClientKey(t *testing.T) {
	s := newState(t)
	setup(t, s)
	want, _ := hex.DecodeString(rfcPublicKey)
	if got := publicKey(t, s); !bytes.Equal(got, want) {
		t.Fatalf("binding_key %x, want the RFC 8032 public key %s", got, rfcPublicKey)
	}
	binding := must(t, s, "bind_artifact", bindModel).(*core.CryptographicBinding)
	if !binding.Verify() || !bytes.Equal(binding.PublicKey, want) || binding.BindingType != core.DefaultBindingType {
		t.Fatalf("binding %+v", binding)
	}
	// Both keys come from the client's seed: binding_key publishes the pair
	// every binding carries, and a restarted layer signs with the same pair.
	key := must(t, s, "binding_key", `null`).(BindingKey)
	seed, _ := hex.DecodeString(rfcSeed)
	_, slhPublic, err := core.BindingSLHDSAKey(ed25519.NewKeyFromSeed(seed))
	if err != nil || key.Algorithm != core.BindingAlgorithm || !bytes.Equal(key.SLHDSAPublicKey, slhPublic) ||
		!bytes.Equal(binding.SLHDSAPublicKey, slhPublic) || binding.SignatureAlgorithm != core.BindingAlgorithm {
		t.Fatalf("binding_key %+v and binding %s/%x do not carry the SLH-DSA key %x (%v)", key, binding.SignatureAlgorithm, binding.SLHDSAPublicKey, slhPublic, err)
	}
	restarted := must(t, NewState(keyFile(t, rfcSeed)), "binding_key", `null`).(BindingKey)
	if !bytes.Equal(restarted.PublicKey, want) || !bytes.Equal(restarted.SLHDSAPublicKey, slhPublic) {
		t.Fatalf("restart changed the binding keys to %x and %x", restarted.PublicKey, restarted.SLHDSAPublicKey)
	}
}

func TestPEMKeyFilesLoad(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	s := NewState(keyFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))))
	if got := publicKey(t, s); !bytes.Equal(got, public) {
		t.Fatalf("PEM key loaded as %x, want %x", got, public)
	}
}

func TestWithoutAUsableKeyBindingFailsClosedAndTheLayerServes(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"":                                          "no signing key configured",
		filepath.Join(t.TempDir(), "missing.key"):   "signing key:",
		keyFile(t, "not a key"):                     "64 hex characters",
		keyFile(t, rfcSeed[:62]):                    "64 hex characters",
		keyFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))): "not an Ed25519 key",
	}
	for path, want := range cases {
		s := NewState(path)
		setup(t, s) // every other op is still served
		if _, err := s.Handle("bind_artifact", json.RawMessage(bindModel)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: bind_artifact gave %v, want %q", path, err, want)
		}
		if _, err := s.Handle("binding_key", json.RawMessage(`null`)); err == nil {
			t.Errorf("%q: binding_key answered without a key", path)
		}
		if _, err := s.Handle("check_boundary", json.RawMessage(crossing("us-east", "eu-west"))); err == nil ||
			!strings.Contains(err.Error(), "no jurisdiction bindings") {
			t.Errorf("%q: unbound artifact crossing gave %v", path, err)
		}
	}
}

func TestBoundaryDecisionsFollowTheEnforcer(t *testing.T) {
	s := newState(t)
	setup(t, s)
	must(t, s, "bind_artifact", bindModel)
	if got := must(t, s, "resolve_jurisdictions", `{"artifact_id":"model-7"}`).([]string); len(got) != 1 || got[0] != "US" {
		t.Fatalf("resolve: %v", got)
	}
	allowed := must(t, s, "check_boundary", crossing("us-east", "eu-west")).(*core.BoundaryProof)
	if !allowed.Allowed || allowed.Reason != "adequacy decision" || len(allowed.Evidence) != 1 {
		t.Fatalf("allowed crossing: %+v", allowed)
	}
	// No EU-to-US rule exists, and the artifact is not bound to the EU.
	if _, err := s.Handle("check_boundary", json.RawMessage(crossing("eu-west", "us-east"))); err == nil ||
		!strings.Contains(err.Error(), "not bound to source jurisdiction EU") {
		t.Fatalf("unbound source: %v", err)
	}
	// A deny rule replaces the allow; an allow cannot replace a deny.
	must(t, s, "register_boundary", `{"ID":"us-eu-2","SourceJurisdictionID":"US","TargetJurisdictionID":"EU","Allowed":false,"Reason":"suspended"}`)
	if _, err := s.Handle("register_boundary", json.RawMessage(`{"ID":"us-eu-3","SourceJurisdictionID":"US","TargetJurisdictionID":"EU","Allowed":true,"Reason":"restored"}`)); err == nil {
		t.Fatal("an allow replaced a deny")
	}
	denied := must(t, s, "check_boundary", crossing("us-east", "eu-west")).(*core.BoundaryProof)
	if denied.Allowed || denied.Reason != "suspended" {
		t.Fatalf("denied crossing: %+v", denied)
	}
}

func TestRefusedRegistrationsAndMalformedRequests(t *testing.T) {
	s := newState(t)
	setup(t, s)
	refused := map[string]string{
		"register_jurisdiction": `{"ID":"XX","Name":"","Type":"sovereign","ParentID":null,"Attributes":{}}`,
		"register_domain":       `{"ID":"us-east","Name":"US East","JurisdictionID":"EU","Metadata":{}}`,
		"register_boundary":     `{"ID":"b","SourceJurisdictionID":"US","TargetJurisdictionID":"EU","Allowed":true,"Reason":""}`,
	}
	for op, request := range refused {
		if _, err := s.Handle(op, json.RawMessage(request)); err == nil || !strings.Contains(err.Error(), "registration refused") {
			t.Errorf("%s: %v", op, err)
		}
	}
	if _, err := s.Handle("bind_artifact", json.RawMessage(`{"artifact_id":"a","jurisdiction_id":"MARS","artifact_hash":"h","binding_type":""}`)); err == nil {
		t.Error("bound to an unregistered jurisdiction")
	}
	if _, err := s.Handle("register_jurisdiction", json.RawMessage(`{"ID":"US","Name":"x","Type":"sovereign","ParentID":null}`)); err == nil ||
		!strings.Contains(err.Error(), "missing field `Attributes`") {
		t.Errorf("missing field: %v", err)
	}
	if _, err := s.Handle("check_boundary", json.RawMessage(`{"artifact_id":"a","source_domain_id":"x","target_domain_id":"y","bypass":true}`)); err == nil ||
		!strings.Contains(err.Error(), "unknown field `bypass`") {
		t.Errorf("unknown field: %v", err)
	}
	if _, err := s.Handle("binding_key", json.RawMessage(`{}`)); err == nil {
		t.Error("binding_key accepted a request body")
	}
	if _, err := s.Handle("export_key", json.RawMessage(`null`)); err == nil || !strings.Contains(err.Error(), "unknown op") {
		t.Errorf("unknown op: %v", err)
	}
}

func TestDescribeListsOpsAndTypes(t *testing.T) {
	out, _ := json.Marshal(must(t, newState(t), "describe", `null`))
	for _, want := range []string{`"layer":"jib"`, `"op":"binding_key"`, "struct core.BoundaryProof {", "type ed25519.PublicKey = string (base64)"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("describe missing %q", want)
		}
	}
}

func TestNetworkRoundTripThroughTheDecisionInterface(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := newState(t)
	setup(t, s)
	go func() { _ = agioswire.ServeOn(ln, Layer, []byte(testToken), "test", s.Handle) }()
	addr := ln.Addr().String()
	reply, err := agioswire.Call(addr, Layer, []byte(testToken), "bind_artifact", json.RawMessage(bindModel))
	if err != nil {
		t.Fatal(err)
	}
	var binding core.CryptographicBinding
	if err := json.Unmarshal(reply.Result, &binding); err != nil || !binding.Verify() {
		t.Fatalf("binding over the wire does not verify: %v", err)
	}
	reply, err = agioswire.Call(addr, Layer, []byte(testToken), "binding_key", json.RawMessage(`null`))
	var key BindingKey
	if err != nil || json.Unmarshal(reply.Result, &key) != nil || !bytes.Equal(key.PublicKey, binding.PublicKey) ||
		!bytes.Equal(key.SLHDSAPublicKey, binding.SLHDSAPublicKey) || key.Algorithm != core.BindingAlgorithm {
		t.Fatalf("binding_key over the wire: %s, %v", reply.Result, err)
	}
	reply, err = agioswire.Call(addr, Layer, []byte(testToken), "check_boundary", json.RawMessage(crossing("us-east", "eu-west")))
	if err != nil || !strings.Contains(string(reply.Result), `"Allowed":true`) {
		t.Fatalf("check: %s, %v", reply.Result, err)
	}
	if _, err := agioswire.Call(addr, Layer, []byte("wrong-token-wrong-token-wrong-token!"), "resolve_jurisdictions", json.RawMessage(`{"artifact_id":"model-7"}`)); err == nil ||
		!strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("forged: %v", err)
	}
}
