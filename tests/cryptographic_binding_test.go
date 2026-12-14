package tests

import (
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/pngen/jib/core"
	"github.com/pngen/jib/slhdsa"
)

func TestCryptographicBindingVerification(t *testing.T) {
	// Generate key pair
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}
	slhKey, slhPublic, err := core.BindingSLHDSAKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	// Create a binding
	binding := &core.CryptographicBinding{
		ID:                 "binding-123",
		ArtifactID:         "model-x",
		JurisdictionID:     "us-ca",
		BindingType:        "static",
		SignatureAlgorithm: core.BindingAlgorithm,
		PublicKey:          publicKey,
		Signature:          []byte{},
		SLHDSAPublicKey:    slhPublic,
		ArtifactHash:       "abc123def456",
		Timestamp:          1234567890,
	}

	// Sign the binding, with both keys
	canonical := binding.CanonicalForm()
	signature := ed25519.Sign(privateKey, []byte(canonical))
	slhSignature, err := slhdsa.SLHDSASign(slhdsa.SLHDSASHA2128f, slhKey, []byte(canonical), []byte(core.BindingContext), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Update binding with signature
	bindingWithSig := &core.CryptographicBinding{
		ID:                 binding.ID,
		ArtifactID:         binding.ArtifactID,
		JurisdictionID:     binding.JurisdictionID,
		BindingType:        binding.BindingType,
		SignatureAlgorithm: binding.SignatureAlgorithm,
		PublicKey:          binding.PublicKey,
		Signature:          signature,
		SLHDSAPublicKey:    binding.SLHDSAPublicKey,
		SLHDSASignature:    slhSignature,
		ArtifactHash:       binding.ArtifactHash,
		Timestamp:          binding.Timestamp,
	}

	// Verify the signature
	if !bindingWithSig.Verify() {
		t.Error("Binding verification failed")
	}
}

func TestKeyManager(t *testing.T) {
	km := core.NewKeyManager()

	// Generate key pair
	privateKey, _, err := km.GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Test getting public key bytes
	pubBytes := km.GetPublicKeyBytes(privateKey)
	if len(pubBytes) != 32 { // Ed25519 public key size
		t.Error("Public key byte length mismatch")
	}
}

func TestMerkleTree(t *testing.T) {
	mt := core.NewMerkleTree()

	// Add some leaves
	leaf1Hash := "hash1"
	leaf2Hash := "hash2"
	leaf3Hash := "hash3"

	mt.AddLeaf(leaf1Hash)
	mt.AddLeaf(leaf2Hash)
	mt.AddLeaf(leaf3Hash)

	// Get root
	root := mt.GetRoot()
	if root == "" {
		t.Error("Merkle tree root should not be empty")
	}

	// Get proof for first leaf
	proof := mt.GetProof(0)
	if len(proof) == 0 {
		t.Error("Merkle tree proof should not be empty")
	}
}

func TestMerkleTreeRebuildDoesNotKeepStaleLevels(t *testing.T) {
	mt := core.NewMerkleTree()
	mt.AddLeaf("hash1")
	mt.AddLeaf("hash2")
	mt.AddLeaf("hash3")

	if len(mt.Tree) != 3 {
		t.Fatalf("expected 3 Merkle levels for 3 leaves, got %d", len(mt.Tree))
	}
	if proof := mt.GetProof(-1); len(proof) != 0 {
		t.Fatal("negative leaf index should return empty proof")
	}
}

func TestBoundaryProofHashIncludesReasonAndEvidence(t *testing.T) {
	proof := &core.BoundaryProof{
		ID:             "proof-1",
		ArtifactID:     "model-x",
		SourceDomainID: "source",
		TargetDomainID: "target",
		JurisdictionID: "us-ca",
		Allowed:        true,
		Reason:         "original",
		Timestamp:      123,
		Evidence:       []string{"binding-1"},
	}

	originalHash := proof.Hash()
	proof.Reason = "tampered"
	if proof.Hash() == originalHash {
		t.Fatal("proof reason changes must affect proof hash")
	}
	proof.Reason = "original"
	proof.Evidence = append(proof.Evidence, "binding-2")
	if proof.Hash() == originalHash {
		t.Fatal("proof evidence changes must affect proof hash")
	}
}

func TestThresholdSignature(t *testing.T) {
	// Create threshold scheme (2-of-3)
	ts := core.NewThresholdSignature(2, 3)

	// Generate keys for 3 parties
	privateKeys := make([]ed25519.PrivateKey, 0)
	publicKeys := make([]ed25519.PublicKey, 0)

	for i := 0; i < 3; i++ {
		publicKey, privateKey, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatalf("Failed to generate key pair: %v", err)
		}
		privateKeys = append(privateKeys, privateKey)
		publicKeys = append(publicKeys, publicKey)
	}

	// Add signers to threshold scheme
	for i, pubKey := range publicKeys {
		ts.AddSigner(fmt.Sprintf("party-%d", i), pubKey)
	}

	// Create binding
	_, slhPublic, err := core.BindingSLHDSAKey(privateKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	binding := &core.CryptographicBinding{
		ID:                 "test-binding",
		ArtifactID:         "model-x",
		JurisdictionID:     "us-ca",
		BindingType:        "static",
		SignatureAlgorithm: core.BindingAlgorithm,
		PublicKey:          publicKeys[0],
		Signature:          []byte{},
		SLHDSAPublicKey:    slhPublic,
		ArtifactHash:       "abc123def456",
		Timestamp:          1234567890,
	}

	// Sign with threshold (should work with 2 keys)
	signature, err := ts.SignWithThreshold(binding, privateKeys[:2])
	if err != nil {
		t.Fatalf("Threshold signing failed: %v", err)
	}
	if len(signature) == 0 {
		t.Error("Signature should not be empty")
	}
}

func TestBindingRevocation(t *testing.T) {
	revoker := core.NewBindingRevocation()

	// Revoke a binding
	timestamp := time.Now().Unix()
	revoker.RevokeBinding("binding-123", timestamp)

	// Check if revoked
	if !revoker.IsRevoked("binding-123", timestamp) {
		t.Error("Binding should be revoked")
	}
	if revoker.IsRevoked("binding-123", timestamp-1) {
		t.Error("Binding should not be revoked before timestamp")
	}

	// Check non-revoked binding
	if revoker.IsRevoked("nonexistent", timestamp) {
		t.Error("Non-existent binding should not be revoked")
	}
}
