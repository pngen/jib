// SLH-DSA (FIPS 205) for the two SHA2 parameter sets of security category 1,
// standard library only: key generation from seeds, signing and
// verification, through the pure interface (with a context string) and the
// internal one.
//
// Canonical copy: pilot\wire\go\agioslicense\agios_slhdsa.go. It is vendored
// with the rest of the agioslicense folder into every Go extension layer,
// where the license check verifies SLH-DSA-SHA2-128s signatures with it, and
// into jib as slhdsa\agios_slhdsa.go (package slhdsa), where it signs and
// verifies SLH-DSA-SHA2-128f binding signatures. Only the package line
// differs between the copies. Tested against the NIST ACVP vectors
// (keyGen, sigGen, sigVer) in agios_slhdsa_acvp_test.go.
package slhdsa

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// SLHDSAParams is an SLH-DSA parameter set (FIPS 205, section 11).
type SLHDSAParams struct {
	Name string
	h    int // hypertree height
	d    int // hypertree layers
	hp   int // XMSS tree height, h / d
	a    int // FORS tree height
	k    int // FORS trees
	m    int // message digest bytes
}

var (
	// SLHDSASHA2128s has small signatures and slow signing. Licenses use it.
	SLHDSASHA2128s = &SLHDSAParams{Name: "SLH-DSA-SHA2-128s", h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30}
	// SLHDSASHA2128f signs fast, with larger signatures. jib's bindings use it.
	SLHDSASHA2128f = &SLHDSAParams{Name: "SLH-DSA-SHA2-128f", h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34}
)

const (
	slhN    = 16 // n, the same for both parameter sets
	slhLgW  = 4  // lg_w
	slhW    = 16 // w = 2^lg_w
	slhLen1 = 8 * slhN / slhLgW
	slhLen2 = 3
	slhLen  = slhLen1 + slhLen2
	// Address types (FIPS 205, section 4.2).
	adrsWOTSHash  = 0
	adrsWOTSPK    = 1
	adrsTree      = 2
	adrsFORSTree  = 3
	adrsFORSRoots = 4
	adrsWOTSPRF   = 5
	adrsFORSPRF   = 6
)

// PublicKeySize is the size of a public key: PK.seed and PK.root.
func (p *SLHDSAParams) PublicKeySize() int { return 2 * slhN }

// PrivateKeySize is the size of a private key: SK.seed, SK.prf, PK.seed and PK.root.
func (p *SLHDSAParams) PrivateKeySize() int { return 4 * slhN }

// SignatureSize is the size of a signature.
func (p *SLHDSAParams) SignatureSize() int {
	return (1 + p.k*(1+p.a) + p.h + p.d*slhLen) * slhN
}

// slhAdrs is the 32-byte address (FIPS 205, section 4.2).
type slhAdrs [32]byte

func (a *slhAdrs) setLayer(l uint32) { binary.BigEndian.PutUint32(a[0:4], l) }

func (a *slhAdrs) setTree(t uint64) {
	binary.BigEndian.PutUint32(a[4:8], 0)
	binary.BigEndian.PutUint64(a[8:16], t)
}

func (a *slhAdrs) setTypeAndClear(t uint32) {
	binary.BigEndian.PutUint32(a[16:20], t)
	for i := 20; i < 32; i++ {
		a[i] = 0
	}
}

func (a *slhAdrs) setKeyPair(i uint32)    { binary.BigEndian.PutUint32(a[20:24], i) }
func (a *slhAdrs) keyPair() uint32        { return binary.BigEndian.Uint32(a[20:24]) }
func (a *slhAdrs) setChain(i uint32)      { binary.BigEndian.PutUint32(a[24:28], i) } // also the tree height
func (a *slhAdrs) setHash(i uint32)       { binary.BigEndian.PutUint32(a[28:32], i) } // also the tree index
func (a *slhAdrs) treeIndex() uint32      { return binary.BigEndian.Uint32(a[28:32]) }
func (a *slhAdrs) setTreeHeight(i uint32) { a.setChain(i) }
func (a *slhAdrs) setTreeIndex(i uint32)  { a.setHash(i) }

// slhCtx holds PK.seed and a buffer for the tweakable hash functions. At
// category 1, F, H, T_l and PRF are all SHA-256 over PK.seed, zero padding to
// one 64-byte block, the 22-byte compressed address, then the input,
// truncated to n bytes (FIPS 205, section 11.2.1).
type slhCtx struct {
	pkSeed []byte
	buf    []byte
}

func newSLHCtx(pkSeed []byte) *slhCtx {
	return &slhCtx{pkSeed: pkSeed, buf: make([]byte, 0, 64+22+slhLen*slhN)}
}

func (c *slhCtx) hash(adrs *slhAdrs, parts ...[]byte) []byte {
	b := append(c.buf[:0], c.pkSeed...)
	for i := slhN; i < 64; i++ {
		b = append(b, 0)
	}
	b = append(b, adrs[3])
	b = append(b, adrs[8:16]...)
	b = append(b, adrs[19])
	b = append(b, adrs[20:32]...)
	for _, part := range parts {
		b = append(b, part...)
	}
	c.buf = b
	sum := sha256.Sum256(b)
	out := make([]byte, slhN)
	copy(out, sum[:slhN])
	return out
}

// slhHashMsg is H_msg: MGF1-SHA-256 over R, PK.seed and SHA-256(R, PK.seed,
// PK.root, M), m bytes long.
func slhHashMsg(r, pkSeed, pkRoot []byte, msg [][]byte, m int) []byte {
	inner := sha256.New()
	inner.Write(r)
	inner.Write(pkSeed)
	inner.Write(pkRoot)
	for _, part := range msg {
		inner.Write(part)
	}
	seed := append(append(append([]byte{}, r...), pkSeed...), inner.Sum(nil)...)
	out := make([]byte, 0, m+sha256.Size)
	var counter [4]byte
	for i := uint32(0); len(out) < m; i++ {
		binary.BigEndian.PutUint32(counter[:], i)
		block := sha256.New()
		block.Write(seed)
		block.Write(counter[:])
		out = block.Sum(out)
	}
	return out[:m]
}

// slhPRFMsg is PRF_msg: HMAC-SHA-256 under SK.prf over opt_rand and M,
// truncated to n bytes.
func slhPRFMsg(skPrf, optRand []byte, msg [][]byte) []byte {
	mac := hmac.New(sha256.New, skPrf)
	mac.Write(optRand)
	for _, part := range msg {
		mac.Write(part)
	}
	return mac.Sum(nil)[:slhN]
}

// slhBase2b splits x into outLen integers of b bits each (FIPS 205, Algorithm 4).
func slhBase2b(x []byte, b, outLen int) []uint32 {
	out := make([]uint32, outLen)
	in, bits, total := 0, 0, uint64(0)
	for i := 0; i < outLen; i++ {
		for bits < b {
			total = (total<<8 | uint64(x[in])) & 0xffffffff
			in++
			bits += 8
		}
		bits -= b
		out[i] = uint32(total>>uint(bits)) & (1<<uint(b) - 1)
	}
	return out
}

func slhToInt(x []byte) uint64 {
	v := uint64(0)
	for _, c := range x {
		v = v<<8 | uint64(c)
	}
	return v
}

// slhChain applies F s times, from step i (Algorithm 5).
func (c *slhCtx) chain(x []byte, i, s uint32, adrs *slhAdrs) []byte {
	tmp := x
	for j := i; j < i+s; j++ {
		adrs.setHash(j)
		tmp = c.hash(adrs, tmp)
	}
	return tmp
}

// slhWOTSDigits are the base-w digits of msg followed by its checksum.
func slhWOTSDigits(msg []byte) []uint32 {
	digits := slhBase2b(msg, slhLgW, slhLen1)
	csum := uint32(0)
	for _, d := range digits {
		csum += slhW - 1 - d
	}
	csum <<= uint((8 - (slhLen2*slhLgW)%8) % 8)
	var cs [2]byte
	binary.BigEndian.PutUint16(cs[:], uint16(csum))
	return append(digits, slhBase2b(cs[:], slhLgW, slhLen2)...)
}

// wotsPKGen is Algorithm 6.
func (c *slhCtx) wotsPKGen(skSeed []byte, adrs *slhAdrs) []byte {
	skAdrs := *adrs
	skAdrs.setTypeAndClear(adrsWOTSPRF)
	skAdrs.setKeyPair(adrs.keyPair())
	tmp := make([][]byte, slhLen)
	for i := 0; i < slhLen; i++ {
		skAdrs.setChain(uint32(i))
		sk := c.hash(&skAdrs, skSeed)
		adrs.setChain(uint32(i))
		tmp[i] = c.chain(sk, 0, slhW-1, adrs)
	}
	pkAdrs := *adrs
	pkAdrs.setTypeAndClear(adrsWOTSPK)
	pkAdrs.setKeyPair(adrs.keyPair())
	return c.hash(&pkAdrs, tmp...)
}

// wotsSign is Algorithm 7.
func (c *slhCtx) wotsSign(msg, skSeed []byte, adrs *slhAdrs) []byte {
	digits := slhWOTSDigits(msg)
	skAdrs := *adrs
	skAdrs.setTypeAndClear(adrsWOTSPRF)
	skAdrs.setKeyPair(adrs.keyPair())
	sig := make([]byte, 0, slhLen*slhN)
	for i, d := range digits {
		skAdrs.setChain(uint32(i))
		sk := c.hash(&skAdrs, skSeed)
		adrs.setChain(uint32(i))
		sig = append(sig, c.chain(sk, 0, d, adrs)...)
	}
	return sig
}

// wotsPKFromSig is Algorithm 8.
func (c *slhCtx) wotsPKFromSig(sig, msg []byte, adrs *slhAdrs) []byte {
	digits := slhWOTSDigits(msg)
	tmp := make([][]byte, slhLen)
	for i, d := range digits {
		adrs.setChain(uint32(i))
		tmp[i] = c.chain(sig[i*slhN:(i+1)*slhN], d, slhW-1-d, adrs)
	}
	pkAdrs := *adrs
	pkAdrs.setTypeAndClear(adrsWOTSPK)
	pkAdrs.setKeyPair(adrs.keyPair())
	return c.hash(&pkAdrs, tmp...)
}

// xmssNode is Algorithm 9.
func (c *slhCtx) xmssNode(skSeed []byte, i, z uint32, adrs *slhAdrs) []byte {
	if z == 0 {
		adrs.setTypeAndClear(adrsWOTSHash)
		adrs.setKeyPair(i)
		return c.wotsPKGen(skSeed, adrs)
	}
	left := c.xmssNode(skSeed, 2*i, z-1, adrs)
	right := c.xmssNode(skSeed, 2*i+1, z-1, adrs)
	adrs.setTypeAndClear(adrsTree)
	adrs.setTreeHeight(z)
	adrs.setTreeIndex(i)
	return c.hash(adrs, left, right)
}

// xmssSign is Algorithm 10.
func (c *slhCtx) xmssSign(p *SLHDSAParams, msg, skSeed []byte, idx uint32, adrs *slhAdrs) []byte {
	auth := make([]byte, 0, p.hp*slhN)
	for j := 0; j < p.hp; j++ {
		k := (idx >> uint(j)) ^ 1
		auth = append(auth, c.xmssNode(skSeed, k, uint32(j), adrs)...)
	}
	adrs.setTypeAndClear(adrsWOTSHash)
	adrs.setKeyPair(idx)
	return append(c.wotsSign(msg, skSeed, adrs), auth...)
}

// xmssPKFromSig is Algorithm 11.
func (c *slhCtx) xmssPKFromSig(p *SLHDSAParams, idx uint32, sig, msg []byte, adrs *slhAdrs) []byte {
	adrs.setTypeAndClear(adrsWOTSHash)
	adrs.setKeyPair(idx)
	node := c.wotsPKFromSig(sig[:slhLen*slhN], msg, adrs)
	auth := sig[slhLen*slhN:]
	adrs.setTypeAndClear(adrsTree)
	adrs.setTreeIndex(idx)
	for k := 0; k < p.hp; k++ {
		adrs.setTreeHeight(uint32(k + 1))
		sibling := auth[k*slhN : (k+1)*slhN]
		if (idx>>uint(k))&1 == 0 {
			adrs.setTreeIndex(adrs.treeIndex() / 2)
			node = c.hash(adrs, node, sibling)
		} else {
			adrs.setTreeIndex((adrs.treeIndex() - 1) / 2)
			node = c.hash(adrs, sibling, node)
		}
	}
	return node
}

// htSign is Algorithm 12.
func (c *slhCtx) htSign(p *SLHDSAParams, msg, skSeed []byte, idxTree uint64, idxLeaf uint32) []byte {
	var adrs slhAdrs
	adrs.setTree(idxTree)
	sigTmp := c.xmssSign(p, msg, skSeed, idxLeaf, &adrs)
	sig := append([]byte{}, sigTmp...)
	root := c.xmssPKFromSig(p, idxLeaf, sigTmp, msg, &adrs)
	for j := 1; j < p.d; j++ {
		idxLeaf = uint32(idxTree & (1<<uint(p.hp) - 1))
		idxTree >>= uint(p.hp)
		adrs.setLayer(uint32(j))
		adrs.setTree(idxTree)
		sigTmp = c.xmssSign(p, root, skSeed, idxLeaf, &adrs)
		sig = append(sig, sigTmp...)
		if j < p.d-1 {
			root = c.xmssPKFromSig(p, idxLeaf, sigTmp, root, &adrs)
		}
	}
	return sig
}

// htVerify is Algorithm 13.
func (c *slhCtx) htVerify(p *SLHDSAParams, msg, sig []byte, idxTree uint64, idxLeaf uint32, pkRoot []byte) bool {
	var adrs slhAdrs
	adrs.setTree(idxTree)
	size := (p.hp + slhLen) * slhN
	node := c.xmssPKFromSig(p, idxLeaf, sig[:size], msg, &adrs)
	for j := 1; j < p.d; j++ {
		idxLeaf = uint32(idxTree & (1<<uint(p.hp) - 1))
		idxTree >>= uint(p.hp)
		adrs.setLayer(uint32(j))
		adrs.setTree(idxTree)
		node = c.xmssPKFromSig(p, idxLeaf, sig[j*size:(j+1)*size], node, &adrs)
	}
	return subtle.ConstantTimeCompare(node, pkRoot) == 1
}

// forsSKGen is Algorithm 14.
func (c *slhCtx) forsSKGen(skSeed []byte, adrs *slhAdrs, idx uint32) []byte {
	skAdrs := *adrs
	skAdrs.setTypeAndClear(adrsFORSPRF)
	skAdrs.setKeyPair(adrs.keyPair())
	skAdrs.setTreeIndex(idx)
	return c.hash(&skAdrs, skSeed)
}

// forsNode is Algorithm 15.
func (c *slhCtx) forsNode(skSeed []byte, i, z uint32, adrs *slhAdrs) []byte {
	if z == 0 {
		sk := c.forsSKGen(skSeed, adrs, i)
		adrs.setTreeHeight(0)
		adrs.setTreeIndex(i)
		return c.hash(adrs, sk)
	}
	left := c.forsNode(skSeed, 2*i, z-1, adrs)
	right := c.forsNode(skSeed, 2*i+1, z-1, adrs)
	adrs.setTreeHeight(z)
	adrs.setTreeIndex(i)
	return c.hash(adrs, left, right)
}

// forsSign is Algorithm 16.
func (c *slhCtx) forsSign(p *SLHDSAParams, md, skSeed []byte, adrs *slhAdrs) []byte {
	indices := slhBase2b(md, p.a, p.k)
	sig := make([]byte, 0, p.k*(p.a+1)*slhN)
	for i := 0; i < p.k; i++ {
		sig = append(sig, c.forsSKGen(skSeed, adrs, uint32(i)<<uint(p.a)+indices[i])...)
		for j := 0; j < p.a; j++ {
			s := (indices[i] >> uint(j)) ^ 1
			sig = append(sig, c.forsNode(skSeed, uint32(i)<<uint(p.a-j)+s, uint32(j), adrs)...)
		}
	}
	return sig
}

// forsPKFromSig is Algorithm 17.
func (c *slhCtx) forsPKFromSig(p *SLHDSAParams, sig, md []byte, adrs *slhAdrs) []byte {
	indices := slhBase2b(md, p.a, p.k)
	roots := make([][]byte, p.k)
	for i := 0; i < p.k; i++ {
		base := i * (p.a + 1) * slhN
		adrs.setTreeHeight(0)
		adrs.setTreeIndex(uint32(i)<<uint(p.a) + indices[i])
		node := c.hash(adrs, sig[base:base+slhN])
		for j := 0; j < p.a; j++ {
			sibling := sig[base+(j+1)*slhN : base+(j+2)*slhN]
			adrs.setTreeHeight(uint32(j + 1))
			if (indices[i]>>uint(j))&1 == 0 {
				adrs.setTreeIndex(adrs.treeIndex() / 2)
				node = c.hash(adrs, node, sibling)
			} else {
				adrs.setTreeIndex((adrs.treeIndex() - 1) / 2)
				node = c.hash(adrs, sibling, node)
			}
		}
		roots[i] = node
	}
	pkAdrs := *adrs
	pkAdrs.setTypeAndClear(adrsFORSRoots)
	pkAdrs.setKeyPair(adrs.keyPair())
	return c.hash(&pkAdrs, roots...)
}

// slhDigestParts splits H_msg's output into the FORS message digest and the
// tree and leaf indices.
func slhDigestParts(p *SLHDSAParams, digest []byte) ([]byte, uint64, uint32) {
	mdLen := (p.k*p.a + 7) / 8
	treeLen := (p.h - p.hp + 7) / 8
	leafLen := (p.hp + 7) / 8
	md := digest[:mdLen]
	idxTree := slhToInt(digest[mdLen:mdLen+treeLen]) & (1<<uint(p.h-p.hp) - 1)
	idxLeaf := uint32(slhToInt(digest[mdLen+treeLen:mdLen+treeLen+leafLen]) & (1<<uint(p.hp) - 1))
	return md, idxTree, idxLeaf
}

// SLHDSAKeyFromSeeds is slh_keygen_internal (Algorithm 18): the private key
// (SK.seed, SK.prf, PK.seed, PK.root) and the public key (PK.seed, PK.root)
// that three n-byte seeds make.
func SLHDSAKeyFromSeeds(p *SLHDSAParams, skSeed, skPrf, pkSeed []byte) (sk, pk []byte, err error) {
	if len(skSeed) != slhN || len(skPrf) != slhN || len(pkSeed) != slhN {
		return nil, nil, fmt.Errorf("%s seeds are %d bytes each", p.Name, slhN)
	}
	var adrs slhAdrs
	adrs.setLayer(uint32(p.d - 1))
	root := newSLHCtx(pkSeed).xmssNode(skSeed, 0, uint32(p.hp), &adrs)
	pk = append(append([]byte{}, pkSeed...), root...)
	sk = append(append(append([]byte{}, skSeed...), skPrf...), pk...)
	return sk, pk, nil
}

// SLHDSAKeyFromSeed derives a key pair from a 32-byte secret seed: the three
// n-byte seeds are HKDF-Expand-SHA-256 (RFC 5869) of the seed with info.
// AGIOS derives its SLH-DSA keys from the Ed25519 seed this way, so one
// sealed seed holds both halves of a hybrid key. Breaking Ed25519 reveals its
// secret scalar, not the seed, so the SLH-DSA key stays secret.
func SLHDSAKeyFromSeed(p *SLHDSAParams, seed []byte, info string) (sk, pk []byte, err error) {
	if len(seed) != 32 {
		return nil, nil, errors.New("the seed must be 32 bytes")
	}
	material := make([]byte, 0, 2*sha256.Size)
	var previous []byte
	for i := byte(1); len(material) < 3*slhN; i++ {
		mac := hmac.New(sha256.New, seed)
		mac.Write(previous)
		mac.Write([]byte(info))
		mac.Write([]byte{i})
		previous = mac.Sum(nil)
		material = append(material, previous...)
	}
	return SLHDSAKeyFromSeeds(p, material[:slhN], material[slhN:2*slhN], material[2*slhN:3*slhN])
}

// SLHDSASignInternal is slh_sign_internal (Algorithm 19). addRand is the
// n-byte additional randomness; nil signs deterministically (PK.seed).
func SLHDSASignInternal(p *SLHDSAParams, sk []byte, msg [][]byte, addRand []byte) ([]byte, error) {
	if len(sk) != p.PrivateKeySize() {
		return nil, fmt.Errorf("an %s private key is %d bytes", p.Name, p.PrivateKeySize())
	}
	skSeed, skPrf, pkSeed, pkRoot := sk[:slhN], sk[slhN:2*slhN], sk[2*slhN:3*slhN], sk[3*slhN:]
	optRand := pkSeed
	if addRand != nil {
		if len(addRand) != slhN {
			return nil, fmt.Errorf("the additional randomness is %d bytes", slhN)
		}
		optRand = addRand
	}
	c := newSLHCtx(pkSeed)
	r := slhPRFMsg(skPrf, optRand, msg)
	digest := slhHashMsg(r, pkSeed, pkRoot, msg, p.m)
	md, idxTree, idxLeaf := slhDigestParts(p, digest)
	var adrs slhAdrs
	adrs.setTree(idxTree)
	adrs.setTypeAndClear(adrsFORSTree)
	adrs.setKeyPair(idxLeaf)
	sigFORS := c.forsSign(p, md, skSeed, &adrs)
	pkFORS := c.forsPKFromSig(p, sigFORS, md, &adrs)
	sig := make([]byte, 0, p.SignatureSize())
	sig = append(append(append(sig, r...), sigFORS...), c.htSign(p, pkFORS, skSeed, idxTree, idxLeaf)...)
	return sig, nil
}

// SLHDSAVerifyInternal is slh_verify_internal (Algorithm 20).
func SLHDSAVerifyInternal(p *SLHDSAParams, pk []byte, msg [][]byte, sig []byte) bool {
	if len(pk) != p.PublicKeySize() || len(sig) != p.SignatureSize() {
		return false
	}
	pkSeed, pkRoot := pk[:slhN], pk[slhN:]
	c := newSLHCtx(pkSeed)
	r := sig[:slhN]
	forsLen := p.k * (p.a + 1) * slhN
	digest := slhHashMsg(r, pkSeed, pkRoot, msg, p.m)
	md, idxTree, idxLeaf := slhDigestParts(p, digest)
	var adrs slhAdrs
	adrs.setTree(idxTree)
	adrs.setTypeAndClear(adrsFORSTree)
	adrs.setKeyPair(idxLeaf)
	pkFORS := c.forsPKFromSig(p, sig[slhN:slhN+forsLen], md, &adrs)
	return c.htVerify(p, pkFORS, sig[slhN+forsLen:], idxTree, idxLeaf, pkRoot)
}

// slhPure is M' of the pure interface: 0, the context's length, the context,
// then the message (Algorithms 22 and 24).
func slhPure(msg, ctx []byte) [][]byte {
	return [][]byte{{0, byte(len(ctx))}, ctx, msg}
}

// SLHDSASign is slh_sign (Algorithm 22), the pure interface with a context
// string of at most 255 bytes. addRand nil signs deterministically.
func SLHDSASign(p *SLHDSAParams, sk, msg, ctx, addRand []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("the context string is longer than 255 bytes")
	}
	return SLHDSASignInternal(p, sk, slhPure(msg, ctx), addRand)
}

// SLHDSAVerify is slh_verify (Algorithm 24), the pure interface.
func SLHDSAVerify(p *SLHDSAParams, pk, msg, sig, ctx []byte) bool {
	if len(ctx) > 255 {
		return false
	}
	return SLHDSAVerifyInternal(p, pk, slhPure(msg, ctx), sig)
}
