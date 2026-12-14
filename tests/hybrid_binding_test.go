package tests

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/pngen/jib/core"
	"github.com/pngen/jib/slhdsa"
)

func bindModelX(t *testing.T, privateKey ed25519.PrivateKey) *core.CryptographicBinding {
	t.Helper()
	enforcer := core.NewBoundaryEnforcer()
	enforcer.RegisterJurisdiction(&core.Jurisdiction{ID: "us", Name: "United States", Type: core.SOVEREIGN})
	binding, err := enforcer.BindArtifactToJurisdiction("model-x", "us", privateKey, "abc123", core.DefaultBindingType)
	if err != nil {
		t.Fatal(err)
	}
	return binding
}

func flipped(b []byte) []byte {
	out := append([]byte(nil), b...)
	out[len(out)/2] ^= 1
	return out
}

// A binding carries an Ed25519 and an SLH-DSA-SHA2-128f signature and
// verifies only when both do, so a forger must break both.
func TestBindingsCarryBothSignaturesAndEachIsChecked(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := bindModelX(t, privateKey)
	_, slhPublic, err := core.BindingSLHDSAKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if binding.SignatureAlgorithm != core.BindingAlgorithm || len(binding.Signature) != ed25519.SignatureSize ||
		len(binding.SLHDSASignature) != slhdsa.SLHDSASHA2128f.SignatureSize() || !bytes.Equal(binding.SLHDSAPublicKey, slhPublic) {
		t.Fatalf("binding %s with signatures of %d and %d bytes", binding.SignatureAlgorithm, len(binding.Signature), len(binding.SLHDSASignature))
	}
	if !binding.Verify() {
		t.Fatal("a fresh binding does not verify")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	otherSLH, otherSLHPublic, _ := core.BindingSLHDSAKey(other)
	canonical := []byte(binding.CanonicalForm())
	foreign, err := slhdsa.SLHDSASign(slhdsa.SLHDSASHA2128f, otherSLH, canonical, []byte(core.BindingContext), nil)
	if err != nil {
		t.Fatal(err)
	}
	slhKey, _, _ := core.BindingSLHDSAKey(privateKey)
	oldContext, err := slhdsa.SLHDSASign(slhdsa.SLHDSASHA2128f, slhKey, canonical, []byte("AGIOS-JIB-BINDING-1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(b *core.CryptographicBinding){
		"Ed25519 signature changed":        func(b *core.CryptographicBinding) { b.Signature = flipped(b.Signature) },
		"SLH-DSA signature changed":        func(b *core.CryptographicBinding) { b.SLHDSASignature = flipped(b.SLHDSASignature) },
		"SLH-DSA signature dropped":        func(b *core.CryptographicBinding) { b.SLHDSASignature = nil },
		"SLH-DSA signature by another key": func(b *core.CryptographicBinding) { b.SLHDSASignature = foreign },
		"SLH-DSA signature, other context": func(b *core.CryptographicBinding) { b.SLHDSASignature = oldContext },
		"SLH-DSA key of another client":    func(b *core.CryptographicBinding) { b.SLHDSAPublicKey = otherSLHPublic },
		"Ed25519 key of another client":    func(b *core.CryptographicBinding) { b.PublicKey = other.Public().(ed25519.PublicKey) },
		"artifact hash changed":            func(b *core.CryptographicBinding) { b.ArtifactHash = "def456" },
		"Ed25519 only, the earlier format": func(b *core.CryptographicBinding) {
			b.SignatureAlgorithm, b.SLHDSAPublicKey, b.SLHDSASignature = "Ed25519", nil, nil
			b.Signature = ed25519.Sign(privateKey, []byte(b.CanonicalForm()))
		},
	} {
		edited := *binding
		edited.PublicKey = append(ed25519.PublicKey(nil), binding.PublicKey...)
		change(&edited)
		if edited.Verify() {
			t.Errorf("%s: the binding still verifies", name)
		}
	}
	if !binding.Verify() {
		t.Fatal("the edits reached the original binding")
	}
}

// The SLH-DSA key comes from the client's Ed25519 seed, so the one key file
// holds both halves and every restart signs with the same pair.
func TestTheSLHDSAKeyIsDerivedFromTheClientSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{0x5a}, 32)
	_, first, err := core.BindingSLHDSAKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	_, again, _ := core.BindingSLHDSAKey(ed25519.NewKeyFromSeed(seed))
	_, other, _ := core.BindingSLHDSAKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5b}, 32)))
	if !bytes.Equal(first, again) || bytes.Equal(first, other) {
		t.Fatalf("derivation is not a function of the seed: %x %x %x", first, again, other)
	}
	_, withOtherInfo, _ := slhdsa.SLHDSAKeyFromSeed(slhdsa.SLHDSASHA2128f, seed, "another purpose")
	if bytes.Equal(first, withOtherInfo) {
		t.Fatal("the derivation ignores its label")
	}
	if _, _, err := core.BindingSLHDSAKey(nil); err == nil {
		t.Fatal("a missing key derived an SLH-DSA key")
	}
}
