package slhdsa

// The NIST ACVP vectors for SLH-DSA (ACVP-Server v1.1.0.38 sample vectors,
// FIPS205 keyGen, sigGen and sigVer, pure and internal interfaces) for every
// parameter set in testdata. Written by pilot\wire\acvp\extract_acvp.py.
// Not vendored into the layers; jib keeps a copy with its own testdata.

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type acvpHex []byte

func (h *acvpHex) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	raw, err := hex.DecodeString(text)
	*h = raw
	return err
}

type acvpFile struct {
	ParameterSet string `json:"parameterSet"`
	KeyGen       []struct {
		TcID                          int
		SkSeed, SkPrf, PkSeed, Sk, Pk acvpHex
	} `json:"keyGen"`
	SigGen []struct {
		TgID, TcID                                            int
		Interface                                             string
		Sk, Message, Context, AdditionalRandomness, Signature acvpHex
		Deterministic                                         bool
	} `json:"sigGen"`
	SigVer []struct {
		TgID, TcID                      int
		Interface                       string
		Pk, Message, Context, Signature acvpHex
		TestPassed                      bool
	} `json:"sigVer"`
}

func loadACVP(t *testing.T) []acvpFile {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "SLH-DSA-*.json.gz"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no ACVP vectors in testdata (%v)", err)
	}
	var files []acvpFile
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		var f acvpFile
		if err := json.Unmarshal(text, &f); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(f.KeyGen) == 0 || len(f.SigGen) == 0 || len(f.SigVer) == 0 {
			t.Fatalf("%s holds no vectors of some kind", path)
		}
		files = append(files, f)
	}
	return files
}

func acvpParams(t *testing.T, name string) *SLHDSAParams {
	t.Helper()
	for _, p := range []*SLHDSAParams{SLHDSASHA2128s, SLHDSASHA2128f} {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no parameter set %s", name)
	return nil
}

func TestSLHDSAMatchesTheACVPVectors(t *testing.T) {
	for _, f := range loadACVP(t) {
		p := acvpParams(t, f.ParameterSet)
		for _, v := range f.KeyGen {
			sk, pk, err := SLHDSAKeyFromSeeds(p, v.SkSeed, v.SkPrf, v.PkSeed)
			if err != nil || !bytes.Equal(sk, v.Sk) || !bytes.Equal(pk, v.Pk) {
				t.Errorf("%s keyGen tcId %d: %v", p.Name, v.TcID, err)
			}
		}
		for _, v := range f.SigGen {
			var addRand []byte
			if !v.Deterministic {
				addRand = v.AdditionalRandomness
			}
			var sig []byte
			var err error
			if v.Interface == "internal" {
				sig, err = SLHDSASignInternal(p, v.Sk, [][]byte{v.Message}, addRand)
			} else {
				sig, err = SLHDSASign(p, v.Sk, v.Message, v.Context, addRand)
			}
			if err != nil || !bytes.Equal(sig, v.Signature) {
				t.Errorf("%s sigGen tgId %d tcId %d (%s, deterministic %v): %v", p.Name, v.TgID, v.TcID, v.Interface, v.Deterministic, err)
			}
			pk := v.Sk[2*slhN:]
			ok := false
			if v.Interface == "internal" {
				ok = SLHDSAVerifyInternal(p, pk, [][]byte{v.Message}, v.Signature)
			} else {
				ok = SLHDSAVerify(p, pk, v.Message, v.Signature, v.Context)
			}
			if !ok {
				t.Errorf("%s sigGen tgId %d tcId %d: the expected signature does not verify", p.Name, v.TgID, v.TcID)
			}
		}
		passed, failed := 0, 0
		for _, v := range f.SigVer {
			var ok bool
			if v.Interface == "internal" {
				ok = SLHDSAVerifyInternal(p, v.Pk, [][]byte{v.Message}, v.Signature)
			} else {
				ok = SLHDSAVerify(p, v.Pk, v.Message, v.Signature, v.Context)
			}
			if ok != v.TestPassed {
				t.Errorf("%s sigVer tgId %d tcId %d: verified %v, want %v", p.Name, v.TgID, v.TcID, ok, v.TestPassed)
			}
			if v.TestPassed {
				passed++
			} else {
				failed++
			}
		}
		if passed == 0 || failed == 0 {
			t.Errorf("%s sigVer: %d valid and %d invalid vectors; want both kinds", p.Name, passed, failed)
		}
		t.Logf("%s: %d keyGen, %d sigGen, %d sigVer (%d invalid) vectors", p.Name, len(f.KeyGen), len(f.SigGen), len(f.SigVer), failed)
	}
}
