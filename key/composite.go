package key

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/awnumar/memcall"
	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/foxboron/ssh-tpm-agent/internal/keyring"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	// KeyAlgoMLDSA87P384 is the SSH algorithm identifier for the ML-DSA-87 +
	// ECDSA P-384 composite key type defined in draft-ietf-sshm-composite-sigs-01.
	KeyAlgoMLDSA87P384 = "ssh-mldsa87-p384"

	// CertAlgoMLDSA87P384 is the SSH certificate algorithm identifier for
	// ssh-mldsa87-p384 keys defined in draft-ietf-sshm-composite-sigs-01 §5.1.
	CertAlgoMLDSA87P384 = "ssh-mldsa87-p384-cert"

	// CompositeKeyPEMType is the PEM armor label for composite TPM keys.
	// Using a distinct label from "TSS2 PRIVATE KEY" guarantees unmodified
	// go-tpm-keyfiles / ssh-tpm-agent / tpm2-openssl tools fail closed and
	// never expose the P-384 component key as a standalone ecdsa-sha2-nistp384
	// signing oracle (draft-ietf-sshm-composite-sigs-01 §7).
	CompositeKeyPEMType = "SSH TPM COMPOSITE KEY"

	compositeKeyFormatVersion = 1

	compositePrefix  = "CompositeAlgorithmSignatures2025"
	mldsa87P384Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"

	p384UncompressedPointSize     = 1 + 2*48 // 0x04 || X(48) || Y(48) = 97 bytes
	compositeMLDSA87P384PubKeyLen = mldsa.MLDSA87PublicKeySize + 4 + p384UncompressedPointSize

	// SRK profile tags persisted inside the composite ASN.1 container so key
	// loading deterministically recreates the exact parent primary key.
	SRKProfileH2         = 0 // TCG H-2: NIST P-256 + AES-128-CFB + SHA-256
	SRKProfileP384AES256 = 1 // High-assurance: NIST P-384 + AES-256-CFB + SHA-384

	tpmHTPermanent  uint32 = 0x40
	tpmHTTransient  uint32 = 0x80
	tpmHTPersistent uint32 = 0x81
)

// ECCSRK_P384_AES256_Template is a NIST P-384 storage primary key template
// using AES-256-CFB and SHA-384 so the sealed ML-DSA-87 seed achieves 256-bit
// symmetric post-quantum strength at rest on TPMs compliant with TCG PTP 1.05+.
var ECCSRK_P384_AES256_Template = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA384,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		Restricted:          true,
		Decrypt:             true,
	},
	Parameters: tpm2.NewTPMUPublicParms(
		tpm2.TPMAlgECC,
		&tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{
				Algorithm: tpm2.TPMAlgAES,
				KeyBits: tpm2.NewTPMUSymKeyBits(
					tpm2.TPMAlgAES,
					tpm2.TPMKeyBits(256),
				),
				Mode: tpm2.NewTPMUSymMode(
					tpm2.TPMAlgAES,
					tpm2.TPMAlgCFB,
				),
			},
			CurveID: tpm2.TPMECCNistP384,
		},
	),
	Unique: tpm2.NewTPMUPublicID(
		tpm2.TPMAlgECC,
		&tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 0)},
			Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 0)},
		},
	),
}

// Serializes multi-step composite TPM operations (SRK -> Unseal -> Sign) so
// concurrent requests never exhaust TPM transient object slots.
var compositeTPMMutex sync.Mutex

// CompositePublicKey implements ssh.PublicKey for ssh-mldsa87-p384 per
// draft-ietf-sshm-composite-sigs-01 §4.1.2.1 & §4.1.3.
type CompositePublicKey struct {
	mldsaPub *mldsa.PublicKey
	ecdsaPub *ecdsa.PublicKey
}

var _ ssh.PublicKey = &CompositePublicKey{}

// NewCompositePublicKey constructs a validated ssh-mldsa87-p384 ssh.PublicKey.
func NewCompositePublicKey(mldsaPub *mldsa.PublicKey, ecdsaPub *ecdsa.PublicKey) (*CompositePublicKey, error) {
	if mldsaPub == nil || mldsaPub.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("invalid ML-DSA-87 public key")
	}
	if ecdsaPub == nil || ecdsaPub.Curve != elliptic.P384() {
		return nil, errors.New("invalid ECDSA P-384 public key")
	}
	point, err := ecdsaPub.Bytes()
	if err != nil || len(point) != p384UncompressedPointSize {
		return nil, fmt.Errorf("invalid ECDSA P-384 public point: %w", err)
	}
	return &CompositePublicKey{
		mldsaPub: mldsaPub,
		ecdsaPub: ecdsaPub,
	}, nil
}

// Type returns "ssh-mldsa87-p384".
func (k *CompositePublicKey) Type() string {
	return KeyAlgoMLDSA87P384
}

func (k *CompositePublicKey) rawCompositeBytes() ([]byte, error) {
	point, err := k.ecdsaPub.Bytes()
	if err != nil {
		return nil, err
	}
	if len(point) != p384UncompressedPointSize {
		return nil, fmt.Errorf("unexpected P-384 point length %d", len(point))
	}
	mldsaBytes := k.mldsaPub.Bytes()
	raw := make([]byte, 0, len(mldsaBytes)+4+len(point))
	raw = append(raw, mldsaBytes...)
	raw = append(raw, ssh.Marshal(struct{ Q []byte }{Q: point})...)
	return raw, nil
}

// Marshal returns the SSH wire public key encoding:
//
//	string "ssh-mldsa87-p384"
//	string (byte[2592] mldsa_pk || string Q)
func (k *CompositePublicKey) Marshal() []byte {
	raw, err := k.rawCompositeBytes()
	if err != nil {
		panic(fmt.Sprintf("composite public key marshal failed: %v", err))
	}
	return ssh.Marshal(struct {
		Name     string
		KeyBytes []byte
	}{
		Name:     KeyAlgoMLDSA87P384,
		KeyBytes: raw,
	})
}

// Verify verifies an ssh-mldsa87-p384 signature against data. Both ML-DSA-87
// and ECDSA P-384 signatures must verify over M'.
func (k *CompositePublicKey) Verify(data []byte, sig *ssh.Signature) error {
	if sig == nil || sig.Format != KeyAlgoMLDSA87P384 {
		return fmt.Errorf("ssh: signature type %q for key type %q", sigFormat(sig), k.Type())
	}
	if len(sig.Blob) <= mldsa.MLDSA87SignatureSize {
		return errors.New("ssh: invalid ssh-mldsa87-p384 signature length")
	}

	mPrime, err := compositeMessageRepresentative(mldsa87P384Label, data, nil)
	if err != nil {
		return err
	}

	mldsaSig := sig.Blob[:mldsa.MLDSA87SignatureSize]
	ecdsaSigBytes := sig.Blob[mldsa.MLDSA87SignatureSize:]

	mldsaErr := mldsa.Verify(k.mldsaPub, mPrime, mldsaSig, &mldsa.Options{
		Context: mldsa87P384Label,
	})

	var rs struct {
		R    *big.Int
		S    *big.Int
		Rest []byte `ssh:"rest"`
	}
	ecdsaOK := false
	if err := ssh.Unmarshal(ecdsaSigBytes, &rs); err == nil && len(rs.Rest) == 0 && rs.R != nil && rs.S != nil {
		order := elliptic.P384().Params().N
		if rs.R.Sign() > 0 && rs.S.Sign() > 0 && rs.R.Cmp(order) < 0 && rs.S.Cmp(order) < 0 {
			canonical := ssh.Marshal(struct{ R, S *big.Int }{R: rs.R, S: rs.S})
			if bytes.Equal(canonical, ecdsaSigBytes) {
				digest := sha512.Sum384(mPrime)
				ecdsaOK = ecdsa.Verify(k.ecdsaPub, digest[:], rs.R, rs.S)
			}
		}
	}

	if mldsaErr != nil || !ecdsaOK {
		return errors.New("ssh: composite signature did not verify")
	}
	return nil
}

func sigFormat(sig *ssh.Signature) string {
	if sig == nil {
		return "<nil>"
	}
	return sig.Format
}

// ParseCompositePublicKey parses an SSH wire-encoded ssh-mldsa87-p384 public key.
func ParseCompositePublicKey(blob []byte) (*CompositePublicKey, error) {
	var wire struct {
		Name     string
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		return nil, fmt.Errorf("failed parsing composite public key: %w", err)
	}
	if len(wire.Rest) != 0 {
		return nil, errors.New("unexpected trailing data in composite public key")
	}
	if wire.Name != KeyAlgoMLDSA87P384 {
		return nil, fmt.Errorf("unexpected composite key type %q", wire.Name)
	}
	return parseRawCompositePublicKey(wire.KeyBytes)
}

func parseRawCompositePublicKey(raw []byte) (*CompositePublicKey, error) {
	if len(raw) != compositeMLDSA87P384PubKeyLen {
		return nil, fmt.Errorf("invalid composite_mldsa87_p384_public_key length %d, want %d", len(raw), compositeMLDSA87P384PubKeyLen)
	}
	mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw[:mldsa.MLDSA87PublicKeySize])
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
	}
	var qWrap struct {
		Q    []byte
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(raw[mldsa.MLDSA87PublicKeySize:], &qWrap); err != nil || len(qWrap.Rest) != 0 {
		return nil, errors.New("malformed ECDSA P-384 public point in composite key")
	}
	ecdsaPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), qWrap.Q)
	if err != nil {
		return nil, fmt.Errorf("invalid ECDSA P-384 public point: %w", err)
	}
	return NewCompositePublicKey(mldsaPub, ecdsaPub)
}

// CompositeCert represents a parsed ssh-mldsa87-p384-cert public certificate
// blob so agent listing and signing work even before x/crypto/ssh merges
// CertAlgoMLDSA87P384 support.
type CompositeCert struct {
	Blob     []byte
	InnerKey *CompositePublicKey
}

// ParseCompositeCert extracts the inner ssh-mldsa87-p384 public key from an
// SSH wire-encoded ssh-mldsa87-p384-cert certificate (draft §5.1).
func ParseCompositeCert(blob []byte) (*CompositeCert, error) {
	var hdr struct {
		Type  string
		Nonce []byte
		PK    []byte
		Rest  []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &hdr); err != nil {
		return nil, fmt.Errorf("failed parsing composite certificate: %w", err)
	}
	if hdr.Type != CertAlgoMLDSA87P384 {
		return nil, fmt.Errorf("not a %s certificate: got %q", CertAlgoMLDSA87P384, hdr.Type)
	}
	if len(hdr.Rest) == 0 {
		return nil, errors.New("truncated composite certificate")
	}
	inner, err := parseRawCompositePublicKey(hdr.PK)
	if err != nil {
		return nil, fmt.Errorf("invalid composite certificate public key: %w", err)
	}
	return &CompositeCert{
		Blob:     bytes.Clone(blob),
		InnerKey: inner,
	}, nil
}

// ParseCompositeCertAuthorizedKey parses an authorized_keys / *-cert.pub line
// for ssh-mldsa87-p384-cert.
func ParseCompositeCertAuthorizedKey(in []byte) (*CompositeCert, string, error) {
	for _, rawLine := range strings.Split(string(in), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, "", errors.New("invalid authorized_keys line")
		}
		if fields[0] != CertAlgoMLDSA87P384 {
			return nil, "", fmt.Errorf("unexpected certificate type %q", fields[0])
		}
		blob, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			return nil, "", fmt.Errorf("invalid base64 certificate blob: %w", err)
		}
		cert, err := ParseCompositeCert(blob)
		if err != nil {
			return nil, "", err
		}
		comment := ""
		if len(fields) >= 3 {
			if idx := strings.Index(line, fields[1]); idx >= 0 {
				comment = strings.TrimSpace(line[idx+len(fields[1]):])
			}
		}
		return cert, comment, nil
	}
	return nil, "", errors.New("no certificate found")
}

func compositeMessageRepresentative(label string, msg, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("composite signature context exceeds 255 bytes")
	}
	h := sha512.Sum512(msg)
	m := make([]byte, 0, len(compositePrefix)+len(label)+1+len(ctx)+len(h))
	m = append(m, compositePrefix...)
	m = append(m, label...)
	m = append(m, byte(len(ctx)))
	m = append(m, ctx...)
	m = append(m, h[:]...)
	return m, nil
}

// CompositeSSHTPMKey holds an ssh-mldsa87-p384 composite key where the NIST
// P-384 private scalar is hardware-resident and non-exportable inside the TPM
// and the 32-byte ML-DSA-87 seed is sealed as a TPM2 keyed-hash object.
type CompositeSSHTPMKey struct {
	Description      string
	SRKProfile       int
	MLDSAPubKey      []byte
	MLDSASealedKey   *keyfile.TPMKey
	ClassicalKey     *keyfile.TPMKey
	PublicKey        *CompositePublicKey
	Certificate      *CompositeCert
	ConfirmBeforeUse bool
}

var _ SSHTPMKeys = &CompositeSSHTPMKey{}

// SupportsMLDSA87P384 reports whether the TPM advertises both NIST P-384 and
// SHA-384, which are required for the hardware half of ssh-mldsa87-p384.
func SupportsMLDSA87P384(tpm transport.TPMCloser) bool {
	if !slices.Contains(keyfile.SupportedECCAlgorithms(tpm), 384) {
		return false
	}
	return tpmSupportsAlgorithm(tpm, tpm2.TPMAlgSHA384)
}

func tpmSupportsAlgorithm(tpm transport.TPMCloser, target tpm2.TPMAlgID) bool {
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapAlgs,
		Property:      uint32(target),
		PropertyCount: 1,
	}).Execute(tpm)
	if err != nil {
		return false
	}
	algs, err := rsp.CapabilityData.Data.Algorithms()
	if err != nil {
		return false
	}
	for _, prop := range algs.AlgProperties {
		if prop.Alg == target {
			return true
		}
	}
	return false
}

// SupportedSRKProfile probes whether the TPM can create a P-384 / AES-256-CFB /
// SHA-384 storage primary key and returns SRKProfileP384AES256 if supported,
// otherwise SRKProfileH2.
func SupportedSRKProfile(tpm transport.TPMCloser) int {
	if !SupportsMLDSA87P384(tpm) {
		return SRKProfileH2
	}
	_, err := (tpm2.TestParms{
		Parameters: tpm2.TPMTPublicParms{
			Type:       tpm2.TPMAlgECC,
			Parameters: ECCSRK_P384_AES256_Template.Parameters,
		},
	}).Execute(tpm)
	if err != nil {
		return SRKProfileH2
	}
	return SRKProfileP384AES256
}

// SRKProfileName returns a human-readable label for srkProfile.
func SRKProfileName(profile int) string {
	switch profile {
	case SRKProfileP384AES256:
		return "p384-aes256-sha384"
	case SRKProfileH2:
		return "p256-aes128-sha256"
	default:
		return fmt.Sprintf("unknown(%d)", profile)
	}
}

type compositeSessionParams struct {
	hashAlg tpm2.TPMAlgID
	aesBits tpm2.TPMKeyBits
	srkPub  tpm2.TPMTPublic
	handle  tpm2.AuthHandle
	flush   bool
}

func openCompositeParent(tpm transport.TPMCloser, parent tpm2.TPMHandle, srkProfile int, ownerAuth []byte) (*compositeSessionParams, error) {
	mso := uint32(parent) >> 24
	switch mso {
	case tpmHTPermanent, tpmHTTransient:
		hier := parent
		if mso == tpmHTTransient {
			hier = tpm2.TPMRHOwner
		}
		var tmpl tpm2.TPMTPublic
		var hashAlg tpm2.TPMAlgID
		var aesBits tpm2.TPMKeyBits
		switch srkProfile {
		case SRKProfileP384AES256:
			tmpl = ECCSRK_P384_AES256_Template
			hashAlg = tpm2.TPMAlgSHA384
			aesBits = 256
		case SRKProfileH2:
			tmpl = keyfile.ECCSRK_H2_Template
			hashAlg = tpm2.TPMAlgSHA256
			aesBits = 128
		default:
			return nil, fmt.Errorf("unsupported composite SRK profile %d", srkProfile)
		}

		rsp, err := (tpm2.CreatePrimary{
			PrimaryHandle: tpm2.AuthHandle{
				Handle: hier,
				Auth:   tpm2.PasswordAuth(ownerAuth),
			},
			InSensitive: tpm2.TPM2BSensitiveCreate{
				Sensitive: &tpm2.TPMSSensitiveCreate{
					UserAuth: tpm2.TPM2BAuth{Buffer: nil},
				},
			},
			InPublic: tpm2.New2B(tmpl),
		}).Execute(tpm)
		if err != nil {
			return nil, fmt.Errorf("failed creating composite SRK (%s): %w", SRKProfileName(srkProfile), err)
		}
		srkPub, err := rsp.OutPublic.Contents()
		if err != nil {
			keyfile.FlushHandle(tpm, rsp.ObjectHandle)
			return nil, fmt.Errorf("failed reading composite SRK public area: %w", err)
		}
		return &compositeSessionParams{
			hashAlg: hashAlg,
			aesBits: aesBits,
			srkPub:  *srkPub,
			handle: tpm2.AuthHandle{
				Handle: rsp.ObjectHandle,
				Name:   rsp.Name,
				Auth:   tpm2.PasswordAuth(nil),
			},
			flush: true,
		}, nil

	case tpmHTPersistent:
		ah, pub, err := keyfile.ReadPublic(tpm, parent)
		if err != nil {
			return nil, fmt.Errorf("failed reading persistent parent 0x%x: %w", uint32(parent), err)
		}
		ah.Auth = tpm2.PasswordAuth(ownerAuth)
		hashAlg := tpm2.TPMAlgSHA256
		aesBits := tpm2.TPMKeyBits(128)
		if pub.NameAlg == tpm2.TPMAlgSHA384 {
			hashAlg = tpm2.TPMAlgSHA384
		}
		if eccParms, err := pub.Parameters.ECCDetail(); err == nil {
			if bits, err := eccParms.Symmetric.KeyBits.AES(); err == nil && *bits == 256 {
				aesBits = 256
			}
		} else if rsaParms, err := pub.Parameters.RSADetail(); err == nil {
			if bits, err := rsaParms.Symmetric.KeyBits.AES(); err == nil && *bits == 256 {
				aesBits = 256
			}
		}
		return &compositeSessionParams{
			hashAlg: hashAlg,
			aesBits: aesBits,
			srkPub:  *pub,
			handle:  *ah,
			flush:   false,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported TPM parent handle 0x%x", uint32(parent))
	}
}

func (p *compositeSessionParams) close(tpm transport.TPMCloser) {
	if p != nil && p.flush {
		keyfile.FlushHandle(tpm, p.handle)
	}
}

func (p *compositeSessionParams) hmacIn() tpm2.Session {
	return tpm2.HMAC(p.hashAlg, 16,
		tpm2.AESEncryption(p.aesBits, tpm2.EncryptIn),
		tpm2.Salted(p.handle.Handle, p.srkPub),
	)
}

func (p *compositeSessionParams) hmacOut() tpm2.Session {
	return tpm2.HMAC(p.hashAlg, 16,
		tpm2.AESEncryption(p.aesBits, tpm2.EncryptOut),
		tpm2.Salted(p.handle.Handle, p.srkPub),
	)
}

func (p *compositeSessionParams) hmacInOut() tpm2.Session {
	return tpm2.HMAC(p.hashAlg, 16,
		tpm2.AESEncryption(p.aesBits, tpm2.EncryptInOut),
		tpm2.Salted(p.handle.Handle, p.srkPub),
	)
}

func (p *compositeSessionParams) authHMACOut(auth []byte) tpm2.Session {
	return tpm2.HMAC(p.hashAlg, 16,
		tpm2.Auth(auth),
		tpm2.AESEncryption(p.aesBits, tpm2.EncryptOut),
		tpm2.Salted(p.handle.Handle, p.srkPub),
	)
}

func (p *compositeSessionParams) authHMACIn(auth []byte) tpm2.Session {
	return tpm2.HMAC(p.hashAlg, 16,
		tpm2.Auth(auth),
		tpm2.AESEncryption(p.aesBits, tpm2.EncryptIn),
		tpm2.Salted(p.handle.Handle, p.srkPub),
	)
}

func (p *compositeSessionParams) childNameAlg() tpm2.TPMAlgID {
	if p.hashAlg == tpm2.TPMAlgSHA384 {
		return tpm2.TPMAlgSHA384
	}
	return tpm2.TPMAlgSHA256
}

// generateHybridSeed mixes 32 bytes from host CSPRNG with 32 bytes from
// TPM2_GetRandom via XOR so neither RNG alone can make the ML-DSA-87 seed
// predictable.
func generateHybridSeed(tpm transport.TPMCloser) ([]byte, error) {
	seed, err := memcall.Alloc(mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("failed allocating locked seed buffer: %w", err)
	}
	if err := memcall.Lock(seed); err != nil {
		slog.Debug("memcall.Lock unavailable for ML-DSA seed", slog.Any("err", err))
	}

	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		_ = memcall.Free(seed)
		return nil, fmt.Errorf("failed reading host CSPRNG: %w", err)
	}

	tpmRand := make([]byte, 0, mldsa.PrivateKeySize)
	defer clear(tpmRand)
	for len(tpmRand) < mldsa.PrivateKeySize {
		need := uint16(mldsa.PrivateKeySize - len(tpmRand))
		rsp, err := (tpm2.GetRandom{BytesRequested: need}).Execute(tpm)
		if err != nil {
			_ = memcall.Free(seed)
			return nil, fmt.Errorf("TPM2_GetRandom failed: %w", err)
		}
		if len(rsp.RandomBytes.Buffer) == 0 {
			_ = memcall.Free(seed)
			return nil, errors.New("TPM2_GetRandom returned 0 bytes")
		}
		tpmRand = append(tpmRand, rsp.RandomBytes.Buffer...)
		clear(rsp.RandomBytes.Buffer)
	}

	for i := range mldsa.PrivateKeySize {
		seed[i] ^= tpmRand[i]
	}
	return seed, nil
}

// NewCompositeSSHTPMKey creates a new ssh-mldsa87-p384 key where:
//   - the NIST P-384 key is generated inside the TPM (non-exportable, sign-only,
//     scheme locked to ECDSA-SHA384), and
//   - the 32-byte ML-DSA-87 seed is generated from host CSPRNG XOR TPM2_GetRandom
//     and sealed to the TPM as a keyed-hash object under the same parent & PIN.
func NewCompositeSSHTPMKey(tpm transport.TPMCloser, parent tpm2.TPMHandle, ownerAuth, userAuth []byte, description string) (*CompositeSSHTPMKey, error) {
	if !SupportsMLDSA87P384(tpm) {
		return nil, errors.New("TPM does not support NIST P-384 and SHA-384 required for ssh-mldsa87-p384")
	}
	if parent == 0 {
		parent = tpm2.TPMRHOwner
	}
	if !utf8.ValidString(description) {
		return nil, errors.New("key description is not valid UTF-8")
	}

	compositeTPMMutex.Lock()
	defer compositeTPMMutex.Unlock()

	srkProfile := SRKProfileH2
	if (uint32(parent) >> 24) == tpmHTPermanent {
		srkProfile = SupportedSRKProfile(tpm)
	}

	sess, err := openCompositeParent(tpm, parent, srkProfile, ownerAuth)
	if err != nil && srkProfile == SRKProfileP384AES256 {
		// Defensive fallback if TestParms succeeded but CreatePrimary failed.
		slog.Debug("falling back to H-2 SRK profile for composite key", slog.Any("err", err))
		srkProfile = SRKProfileH2
		sess, err = openCompositeParent(tpm, parent, srkProfile, ownerAuth)
	}
	if err != nil {
		return nil, err
	}
	defer sess.close(tpm)

	nameAlg := sess.childNameAlg()

	// 1. Create non-exportable, sign-only NIST P-384 key locked to ECDSA+SHA384.
	p384Public := tpm2.New2B(tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: nameAlg,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			SignEncrypt:         true,
			Decrypt:             false,
		},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCParms{
				CurveID: tpm2.TPMECCNistP384,
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDSA,
						&tpm2.TPMSSigSchemeECDSA{
							HashAlg: tpm2.TPMAlgSHA384,
						},
					),
				},
			},
		),
	})

	createP384 := tpm2.Create{
		ParentHandle: sess.handle,
		InPublic:     p384Public,
	}
	if len(userAuth) > 0 {
		createP384.InSensitive = tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: userAuth},
			},
		}
	}
	p384Rsp, err := createP384.Execute(tpm, sess.hmacInOut())
	if err != nil {
		return nil, fmt.Errorf("failed creating TPM P-384 signing key: %w", err)
	}

	classicalKey := keyfile.NewTPMKey(
		keyfile.OIDLoadableKey,
		p384Rsp.OutPublic,
		p384Rsp.OutPrivate,
		keyfile.WithParent(parent),
		keyfile.WithUserAuth(userAuth),
		keyfile.WithDescription(description),
	)

	// 2. Generate ML-DSA-87 seed with hybrid entropy and derive public key.
	seed, err := generateHybridSeed(tpm)
	if err != nil {
		return nil, err
	}
	defer func() {
		clear(seed)
		_ = memcall.Free(seed)
	}()

	var mldsaPub *mldsa.PublicKey
	var mldsaErr error
	secretDo(func() {
		var sk *mldsa.PrivateKey
		sk, mldsaErr = mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if mldsaErr == nil {
			mldsaPub = sk.PublicKey()
		}
	})
	if mldsaErr != nil {
		return nil, fmt.Errorf("failed deriving ML-DSA-87 keypair: %w", mldsaErr)
	}

	// 3. Seal the 32-byte ML-DSA-87 seed to the TPM with UserAuth and DA
	// protection enabled (NoDA: false).
	sealCmd := tpm2.Create{
		ParentHandle: sess.handle,
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: userAuth},
				Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{
					Buffer: seed,
				}),
			},
		},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgKeyedHash,
			NameAlg: nameAlg,
			ObjectAttributes: tpm2.TPMAObject{
				FixedTPM:     true,
				FixedParent:  true,
				UserWithAuth: true,
				NoDA:         false,
			},
		}),
	}
	sealRsp, err := sealCmd.Execute(tpm, sess.hmacIn())
	if err != nil {
		return nil, fmt.Errorf("failed sealing ML-DSA-87 seed to TPM: %w", err)
	}

	sealedKey := keyfile.NewTPMKey(
		keyfile.OIDSealedKey,
		sealRsp.OutPublic,
		sealRsp.OutPrivate,
		keyfile.WithParent(parent),
		keyfile.WithUserAuth(userAuth),
		keyfile.WithDescription(description),
	)

	return wrapCompositeKey(description, srkProfile, mldsaPub.Bytes(), sealedKey, classicalKey)
}

func wrapCompositeKey(description string, srkProfile int, mldsaPubBytes []byte, sealedKey, classicalKey *keyfile.TPMKey) (*CompositeSSHTPMKey, error) {
	if srkProfile != SRKProfileH2 && srkProfile != SRKProfileP384AES256 {
		return nil, fmt.Errorf("unsupported composite SRK profile %d", srkProfile)
	}
	if sealedKey == nil || !sealedKey.Keytype.Equal(keyfile.OIDSealedKey) {
		return nil, errors.New("composite ML-DSA key must be a TPM sealed data key")
	}
	if classicalKey == nil || !classicalKey.Keytype.Equal(keyfile.OIDLoadableKey) {
		return nil, errors.New("composite classical key must be a TPM loadable key")
	}
	if !classicalKey.HasSigner() {
		return nil, errors.New("composite P-384 TPM key does not have SignEncrypt attribute")
	}

	mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mldsaPubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
	}

	rawPub, err := classicalKey.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed extracting TPM P-384 public key: %w", err)
	}
	ecdsaPub, ok := rawPub.(*ecdsa.PublicKey)
	if !ok || ecdsaPub.Curve != elliptic.P384() {
		return nil, errors.New("composite classical TPM key is not NIST P-384")
	}

	compPub, err := NewCompositePublicKey(mldsaPub, ecdsaPub)
	if err != nil {
		return nil, err
	}

	return &CompositeSSHTPMKey{
		Description:    description,
		SRKProfile:     srkProfile,
		MLDSAPubKey:    bytes.Clone(mldsaPubBytes),
		MLDSASealedKey: sealedKey,
		ClassicalKey:   classicalKey,
		PublicKey:      compPub,
	}, nil
}

// MarshalCompositeKey serializes k to ASN.1 DER.
func MarshalCompositeKey(k *CompositeSSHTPMKey) []byte {
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(compositeKeyFormatVersion)
		b.AddASN1(asn1.UTF8String, func(b *cryptobyte.Builder) {
			b.AddBytes([]byte(KeyAlgoMLDSA87P384))
		})
		b.AddASN1(asn1.UTF8String, func(b *cryptobyte.Builder) {
			b.AddBytes([]byte(k.Description))
		})
		b.AddASN1Int64(int64(k.SRKProfile))
		b.AddASN1OctetString(k.MLDSAPubKey)
		b.AddASN1(asn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1OctetString(keyfile.Marshal(k.MLDSASealedKey))
		})
		b.AddASN1(asn1.Tag(1).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1OctetString(keyfile.Marshal(k.ClassicalKey))
		})
	})
	return b.BytesOrPanic()
}

// DecodeComposite parses a PEM-armored SSH TPM COMPOSITE KEY.
func DecodeComposite(b []byte) (*CompositeSSHTPMKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("not an armored composite key")
	}
	if block.Type != CompositeKeyPEMType {
		return nil, keyfile.ErrNotTPMKey
	}
	return ParseCompositeKeyDER(block.Bytes)
}

// ParseCompositeKeyDER parses the ASN.1 DER body of a composite TPM key.
func ParseCompositeKeyDER(der []byte) (*CompositeSSHTPMKey, error) {
	s := cryptobyte.String(der)
	var seq cryptobyte.String
	if !s.ReadASN1(&seq, asn1.SEQUENCE) || !s.Empty() {
		return nil, errors.New("malformed composite key ASN.1 sequence")
	}

	var version int
	if !seq.ReadASN1Integer(&version) || version != compositeKeyFormatVersion {
		return nil, fmt.Errorf("unsupported composite key version %d", version)
	}

	var algBytes cryptobyte.String
	if !seq.ReadASN1(&algBytes, asn1.UTF8String) || !utf8.Valid(algBytes) {
		return nil, errors.New("malformed composite key algorithm")
	}
	if string(algBytes) != KeyAlgoMLDSA87P384 {
		return nil, fmt.Errorf("unsupported composite key algorithm %q", string(algBytes))
	}

	var descBytes cryptobyte.String
	if !seq.ReadASN1(&descBytes, asn1.UTF8String) || !utf8.Valid(descBytes) {
		return nil, errors.New("malformed composite key description")
	}

	var srkProfile int
	if !seq.ReadASN1Integer(&srkProfile) {
		return nil, errors.New("malformed composite key SRK profile")
	}

	var mldsaPubBytes []byte
	if !seq.ReadASN1Bytes(&mldsaPubBytes, asn1.OCTET_STRING) {
		return nil, errors.New("malformed composite ML-DSA public key")
	}

	var mldsaTag cryptobyte.String
	if !seq.ReadASN1(&mldsaTag, asn1.Tag(0).ContextSpecific().Constructed()) {
		return nil, errors.New("missing composite ML-DSA sealed key")
	}
	var mldsaSealedDER []byte
	if !mldsaTag.ReadASN1Bytes(&mldsaSealedDER, asn1.OCTET_STRING) || !mldsaTag.Empty() {
		return nil, errors.New("malformed composite ML-DSA sealed key")
	}

	var classicalTag cryptobyte.String
	if !seq.ReadASN1(&classicalTag, asn1.Tag(1).ContextSpecific().Constructed()) {
		return nil, errors.New("missing composite classical TPM key")
	}
	var classicalDER []byte
	if !classicalTag.ReadASN1Bytes(&classicalDER, asn1.OCTET_STRING) || !classicalTag.Empty() {
		return nil, errors.New("malformed composite classical TPM key")
	}

	if !seq.Empty() {
		return nil, errors.New("unexpected trailing data in composite key")
	}

	sealedKey, err := keyfile.Parse(mldsaSealedDER)
	if err != nil {
		return nil, fmt.Errorf("failed parsing composite ML-DSA TPMKey: %w", err)
	}
	classicalKey, err := keyfile.Parse(classicalDER)
	if err != nil {
		return nil, fmt.Errorf("failed parsing composite classical TPMKey: %w", err)
	}

	return wrapCompositeKey(string(descBytes), srkProfile, mldsaPubBytes, sealedKey, classicalKey)
}

func (k *CompositeSSHTPMKey) Bytes() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  CompositeKeyPEMType,
		Bytes: MarshalCompositeKey(k),
	})
}

func (k *CompositeSSHTPMKey) Fingerprint() string {
	return ssh.FingerprintSHA256(k.PublicKey)
}

func (k *CompositeSSHTPMKey) AuthorizedKey() []byte {
	base := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey)))
	if k.Description == "" {
		return []byte(base + "\n")
	}
	return fmt.Appendf(nil, "%s %s\n", base, k.Description)
}

func (k *CompositeSSHTPMKey) GetDescription() string {
	return k.Description
}

func (k *CompositeSSHTPMKey) AgentKey() *agent.Key {
	if k.Certificate != nil {
		return &agent.Key{
			Format:  CertAlgoMLDSA87P384,
			Blob:    bytes.Clone(k.Certificate.Blob),
			Comment: k.Description,
		}
	}
	return &agent.Key{
		Format:  k.PublicKey.Type(),
		Blob:    k.PublicKey.Marshal(),
		Comment: k.Description,
	}
}

func (k *CompositeSSHTPMKey) GetTPMKey() *keyfile.TPMKey {
	return k.ClassicalKey
}

func (k *CompositeSSHTPMKey) GetConfirmBeforeUse() bool {
	return k.ConfirmBeforeUse
}

func (k *CompositeSSHTPMKey) SetConfirmBeforeUse(confirm bool) {
	k.ConfirmBeforeUse = confirm
}

// CloneWithCert returns a shallow copy of k associated with cert.
func (k *CompositeSSHTPMKey) CloneWithCert(cert *CompositeCert) *CompositeSSHTPMKey {
	c := *k
	c.Certificate = cert
	return &c
}

// ChangeAuth rotates the TPM authorization value (PIN) on BOTH the classical
// P-384 key and the sealed ML-DSA-87 key. Neither in-memory blob is modified
// unless both TPM2_ObjectChangeAuth operations succeed, ensuring atomic updates
// when combined with atomic file replacement.
func (k *CompositeSSHTPMKey) ChangeAuth(tpm transport.TPMCloser, ownerAuth, oldPin, newPin []byte) error {
	compositeTPMMutex.Lock()
	defer compositeTPMMutex.Unlock()

	if k.ClassicalKey.Parent != k.MLDSASealedKey.Parent {
		return errors.New("composite component keys have mismatched TPM parent handles")
	}

	sess, err := openCompositeParent(tpm, k.ClassicalKey.Parent, k.SRKProfile, ownerAuth)
	if err != nil {
		return err
	}
	defer sess.close(tpm)

	changeOne := func(tk *keyfile.TPMKey) (tpm2.TPM2BPrivate, error) {
		loadRsp, err := (tpm2.Load{
			ParentHandle: sess.handle,
			InPrivate:    tk.Privkey,
			InPublic:     tk.Pubkey,
		}).Execute(tpm, sess.hmacInOut())
		if err != nil {
			return tpm2.TPM2BPrivate{}, fmt.Errorf("failed loading TPM object: %w", err)
		}
		defer keyfile.FlushHandle(tpm, loadRsp.ObjectHandle)

		ocaRsp, err := (tpm2.ObjectChangeAuth{
			ParentHandle: sess.handle,
			ObjectHandle: tpm2.AuthHandle{
				Handle: loadRsp.ObjectHandle,
				Name:   loadRsp.Name,
				Auth:   sess.authHMACIn(oldPin),
			},
			NewAuth: tpm2.TPM2BAuth{Buffer: newPin},
		}).Execute(tpm)
		if err != nil {
			return tpm2.TPM2BPrivate{}, fmt.Errorf("TPM2_ObjectChangeAuth failed: %w", err)
		}
		return ocaRsp.OutPrivate, nil
	}

	newClassicalPriv, err := changeOne(k.ClassicalKey)
	if err != nil {
		return fmt.Errorf("changing passphrase on P-384 key: %w", err)
	}
	newSealedPriv, err := changeOne(k.MLDSASealedKey)
	if err != nil {
		return fmt.Errorf("changing passphrase on ML-DSA-87 sealed key: %w", err)
	}

	k.ClassicalKey.AddOptions(
		keyfile.WithPrivkey(newClassicalPriv),
		keyfile.WithUserAuth(newPin),
	)
	k.MLDSASealedKey.AddOptions(
		keyfile.WithPrivkey(newSealedPriv),
		keyfile.WithUserAuth(newPin),
	)
	return nil
}

// SSHSigner returns an ssh.AlgorithmSigner backed by this composite key.
func (k *CompositeSSHTPMKey) SSHSigner(kr *keyring.ThreadKeyring, ownerAuth func() ([]byte, error), tpm func() transport.TPMCloser, auth func(SSHTPMKeys) ([]byte, *keyring.Key, error)) (ssh.AlgorithmSigner, error) {
	return &CompositeSigner{
		key:       k,
		keyring:   kr,
		tpm:       tpm,
		ownerAuth: ownerAuth,
		auth:      auth,
	}, nil
}

// CompositeSigner implements ssh.AlgorithmSigner and ssh.MultiAlgorithmSigner
// for ssh-mldsa87-p384 keys.
type CompositeSigner struct {
	key       *CompositeSSHTPMKey
	keyring   *keyring.ThreadKeyring
	tpm       func() transport.TPMCloser
	ownerAuth func() ([]byte, error)
	auth      func(SSHTPMKeys) ([]byte, *keyring.Key, error)
}

var (
	_ ssh.AlgorithmSigner      = &CompositeSigner{}
	_ ssh.MultiAlgorithmSigner = &CompositeSigner{}
)

func (s *CompositeSigner) PublicKey() ssh.PublicKey {
	return s.key.PublicKey
}

func (s *CompositeSigner) Algorithms() []string {
	return []string{KeyAlgoMLDSA87P384}
}

func (s *CompositeSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(r, data, KeyAlgoMLDSA87P384)
}

func (s *CompositeSigner) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if algorithm != "" && algorithm != KeyAlgoMLDSA87P384 {
		return nil, fmt.Errorf("ssh: unsupported signature algorithm %q for key format %q", algorithm, KeyAlgoMLDSA87P384)
	}

	mPrime, err := compositeMessageRepresentative(mldsa87P384Label, data, nil)
	if err != nil {
		return nil, err
	}

	var pin []byte
	var pinBox *keyring.Key
	defer func() {
		if pinBox != nil {
			if err := pinBox.Free(); err != nil {
				slog.Error("failed to release pin storage", slog.Any("err", err))
			}
		} else {
			clear(pin)
		}
	}()

	if s.key.ClassicalKey.HasAuth() || s.key.MLDSASealedKey.HasAuth() {
		pin, pinBox, err = s.auth(s.key)
		if err != nil {
			return nil, err
		}
	}

	ownerAuth, err := s.ownerAuth()
	if err != nil {
		return nil, err
	}

	sig, err := s.signComposite(mPrime, data, ownerAuth, pin)
	if err != nil {
		if errors.Is(err, tpm2.TPMRCAuthFail) && s.keyring != nil {
			slog.Debug("removed cached userauth for composite key", slog.Any("err", err), slog.String("desc", s.key.GetDescription()))
			_ = s.keyring.RemoveKey(s.key.Fingerprint())
		}
		return nil, err
	}
	return sig, nil
}

func (s *CompositeSigner) signComposite(mPrime, origData, ownerAuth, pin []byte) (*ssh.Signature, error) {
	compositeTPMMutex.Lock()
	defer compositeTPMMutex.Unlock()

	tpm := s.tpm()
	if s.key.ClassicalKey.Parent != s.key.MLDSASealedKey.Parent {
		return nil, errors.New("composite component keys have mismatched TPM parent handles")
	}

	sess, err := openCompositeParent(tpm, s.key.ClassicalKey.Parent, s.key.SRKProfile, ownerAuth)
	if err != nil {
		return nil, err
	}
	defer sess.close(tpm)

	// Step 1: Load and unseal the 32-byte ML-DSA-87 seed, flushing the sealed
	// handle immediately so we never exceed 2 loaded transient TPM objects.
	mldsaSig, err := s.signMLDSA87(tpm, sess, mPrime, pin)
	if err != nil {
		return nil, err
	}

	// Step 2: Hash M' with SHA-384 and sign using the TPM-resident P-384 key.
	rVal, sVal, err := s.signP384(tpm, sess, mPrime, pin)
	if err != nil {
		return nil, err
	}

	ecdsaBytes := ssh.Marshal(struct{ R, S *big.Int }{R: rVal, S: sVal})
	blob := make([]byte, 0, len(mldsaSig)+len(ecdsaBytes))
	blob = append(blob, mldsaSig...)
	blob = append(blob, ecdsaBytes...)

	sig := &ssh.Signature{
		Format: KeyAlgoMLDSA87P384,
		Blob:   blob,
	}

	// Fast self-verification guards against transient hardware faults before
	// releasing a malformed signature on the wire.
	if err := s.key.PublicKey.Verify(origData, sig); err != nil {
		return nil, fmt.Errorf("composite signature self-verification failed: %w", err)
	}
	return sig, nil
}

func (s *CompositeSigner) signMLDSA87(tpm transport.TPMCloser, sess *compositeSessionParams, mPrime, pin []byte) ([]byte, error) {
	loadRsp, err := (tpm2.Load{
		ParentHandle: sess.handle,
		InPrivate:    s.key.MLDSASealedKey.Privkey,
		InPublic:     s.key.MLDSASealedKey.Pubkey,
	}).Execute(tpm, sess.hmacInOut())
	if err != nil {
		return nil, fmt.Errorf("failed loading sealed ML-DSA-87 key: %w", err)
	}

	unsealRsp, err := (tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth:   sess.authHMACOut(pin),
		},
	}).Execute(tpm)
	keyfile.FlushHandle(tpm, loadRsp.ObjectHandle)
	if err != nil {
		return nil, fmt.Errorf("failed unsealing ML-DSA-87 seed: %w", err)
	}

	rawSeed := unsealRsp.OutData.Buffer
	defer clear(rawSeed)
	if len(rawSeed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("unsealed ML-DSA-87 seed has invalid size %d", len(rawSeed))
	}

	seed, err := memcall.Alloc(mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("failed allocating locked buffer for ML-DSA-87 seed: %w", err)
	}
	if err := memcall.Lock(seed); err != nil {
		slog.Debug("memcall.Lock unavailable during ML-DSA sign", slog.Any("err", err))
	}
	copy(seed, rawSeed)
	clear(rawSeed)
	defer func() {
		clear(seed)
		_ = memcall.Free(seed)
	}()

	var sigOut []byte
	var signErr error
	secretDo(func() {
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			signErr = fmt.Errorf("failed expanding ML-DSA-87 private key: %w", err)
			return
		}
		if !bytes.Equal(sk.PublicKey().Bytes(), s.key.MLDSAPubKey) {
			signErr = errors.New("unsealed ML-DSA-87 seed does not match stored public key")
			return
		}
		sig, err := sk.Sign(nil, mPrime, &mldsa.Options{
			Context: mldsa87P384Label,
		})
		if err != nil {
			signErr = fmt.Errorf("ML-DSA-87 signing failed: %w", err)
			return
		}
		// Copy signature out of secret-tracked allocation.
		sigOut = append([]byte(nil), sig...)
	})
	if signErr != nil {
		return nil, signErr
	}
	if len(sigOut) != mldsa.MLDSA87SignatureSize {
		return nil, fmt.Errorf("unexpected ML-DSA-87 signature length %d", len(sigOut))
	}
	return sigOut, nil
}

func (s *CompositeSigner) signP384(tpm transport.TPMCloser, sess *compositeSessionParams, mPrime, pin []byte) (*big.Int, *big.Int, error) {
	loadRsp, err := (tpm2.Load{
		ParentHandle: sess.handle,
		InPrivate:    s.key.ClassicalKey.Privkey,
		InPublic:     s.key.ClassicalKey.Pubkey,
	}).Execute(tpm, sess.hmacInOut())
	if err != nil {
		return nil, nil, fmt.Errorf("failed loading TPM P-384 signing key: %w", err)
	}
	defer keyfile.FlushHandle(tpm, loadRsp.ObjectHandle)

	digest := sha512.Sum384(mPrime)
	signRsp, err := (tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth:   sess.authHMACIn(pin),
		},
		Digest: tpm2.TPM2BDigest{Buffer: digest[:]},
		InScheme: tpm2.TPMTSigScheme{
			Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(
				tpm2.TPMAlgECDSA,
				&tpm2.TPMSSchemeHash{
					HashAlg: tpm2.TPMAlgSHA384,
				},
			),
		},
		Validation: tpm2.TPMTTKHashCheck{
			Tag:       tpm2.TPMSTHashCheck,
			Hierarchy: tpm2.TPMRHNull,
		},
	}).Execute(tpm)
	if err != nil {
		return nil, nil, fmt.Errorf("TPM P-384 signing failed: %w", err)
	}

	eccSig, err := signRsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, nil, fmt.Errorf("failed extracting TPM ECDSA signature: %w", err)
	}
	rVal := new(big.Int).SetBytes(eccSig.SignatureR.Buffer)
	sVal := new(big.Int).SetBytes(eccSig.SignatureS.Buffer)
	return rVal, sVal, nil
}

// ParseSessionBindExtension inspects an SSH_AGENTC_EXTENSION payload for
// OpenSSH's "session-bind@openssh.com" extension:
//
//	string hostkey
//	string session_identifier
//	string signature
//	byte   is_forwarding
func ParseSessionBindExtension(contents []byte) (isForwarding bool, malformed bool) {
	rest := contents
	for range 3 {
		if len(rest) < 4 {
			return true, true
		}
		n := binary.BigEndian.Uint32(rest[:4])
		if uint64(n) > uint64(len(rest)-4) {
			return true, true
		}
		rest = rest[4+n:]
	}
	if len(rest) != 1 {
		return true, true
	}
	return rest[0] != 0, false
}

// Ensure crypto package stays referenced for future interface assertions.
var _ crypto.Hash = crypto.SHA384
