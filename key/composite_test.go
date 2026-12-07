package key_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/foxboron/ssh-tpm-agent/internal/keyring"
	"github.com/foxboron/ssh-tpm-agent/key"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"golang.org/x/crypto/ssh"
)

// TestCompositeDraftTestVector validates our ssh-mldsa87-p384 public key wire
// encoding against the exact example key and SSHFP SHA-256 digest published in
// draft-ietf-sshm-composite-sigs-01 §6 and Appendix.
func TestCompositeDraftTestVector(t *testing.T) {
	mldsaSeed, err := hex.DecodeString("6892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e54")
	if err != nil {
		t.Fatal(err)
	}
	ecdsaD, err := hex.DecodeString("95374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e34da5e4378a0c3851da644e19be64e6d2")
	if err != nil {
		t.Fatal(err)
	}

	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mldsaSeed)
	if err != nil {
		t.Fatalf("mldsa.NewPrivateKey: %v", err)
	}
	ecdsaSK, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), ecdsaD)
	if err != nil {
		t.Fatalf("ecdsa.ParseRawPrivateKey: %v", err)
	}

	pub, err := key.NewCompositePublicKey(mldsaSK.PublicKey(), &ecdsaSK.PublicKey)
	if err != nil {
		t.Fatalf("NewCompositePublicKey: %v", err)
	}

	wire := pub.Marshal()
	if len(wire) != 2717 {
		t.Fatalf("marshaled public key length = %d, want 2717", len(wire))
	}

	sum := sha256.Sum256(wire)
	gotSSHFP := hex.EncodeToString(sum[:])
	const wantSSHFP = "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd"
	if gotSSHFP != wantSSHFP {
		t.Fatalf("SSHFP SHA-256 mismatch:\n got: %s\nwant: %s", gotSSHFP, wantSSHFP)
	}

	parsed, err := key.ParseCompositePublicKey(wire)
	if err != nil {
		t.Fatalf("ParseCompositePublicKey: %v", err)
	}
	if !bytes.Equal(parsed.Marshal(), wire) {
		t.Fatal("ParseCompositePublicKey round-trip changed wire bytes")
	}
}

func TestCompositeKeygenSignAndVerify(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	if !key.SupportsMLDSA87P384(tpm) {
		t.Fatal("TPM simulator should support NIST P-384 and SHA-384")
	}

	for _, tc := range []struct {
		name string
		pin  []byte
	}{
		{name: "empty pin", pin: nil},
		{name: "with pin", pin: []byte("test-pin-1234")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ck, err := key.NewCompositeSSHTPMKey(tpm, tpm2.TPMRHOwner, nil, tc.pin, "alice@host")
			if err != nil {
				t.Fatalf("NewCompositeSSHTPMKey: %v", err)
			}

			// Verify fail-closed behavior against upstream go-tpm-keyfiles.
			pemBytes := ck.Bytes()
			if _, err := keyfile.Decode(pemBytes); !errors.Is(err, keyfile.ErrNotTPMKey) {
				t.Fatalf("expected keyfile.Decode to reject composite key with ErrNotTPMKey, got %v", err)
			}

			// Verify PEM round-trip via key.Decode.
			decodedAny, err := key.Decode(pemBytes)
			if err != nil {
				t.Fatalf("key.Decode: %v", err)
			}
			decoded, ok := decodedAny.(*key.CompositeSSHTPMKey)
			if !ok {
				t.Fatalf("decoded type = %T, want *key.CompositeSSHTPMKey", decodedAny)
			}
			if decoded.Fingerprint() != ck.Fingerprint() {
				t.Fatalf("fingerprint mismatch: %s vs %s", decoded.Fingerprint(), ck.Fingerprint())
			}
			if decoded.GetDescription() != "alice@host" {
				t.Fatalf("description = %q, want %q", decoded.GetDescription(), "alice@host")
			}

			// Verify the P-384 TPM object enforces Decrypt=false, SignEncrypt=true, FixedTPM=true.
			pubArea, err := decoded.ClassicalKey.Pubkey.Contents()
			if err != nil {
				t.Fatalf("classical Pubkey.Contents: %v", err)
			}
			if pubArea.ObjectAttributes.Decrypt {
				t.Fatal("P-384 signing key must have Decrypt=false")
			}
			if !pubArea.ObjectAttributes.SignEncrypt || !pubArea.ObjectAttributes.FixedTPM || !pubArea.ObjectAttributes.FixedParent || !pubArea.ObjectAttributes.SensitiveDataOrigin {
				t.Fatalf("unexpected P-384 attributes: %+v", pubArea.ObjectAttributes)
			}

			// Verify sealed ML-DSA object has NoDA=false (DA protection enabled).
			sealedArea, err := decoded.MLDSASealedKey.Pubkey.Contents()
			if err != nil {
				t.Fatalf("sealed Pubkey.Contents: %v", err)
			}
			if sealedArea.ObjectAttributes.NoDA {
				t.Fatal("sealed ML-DSA object should have NoDA=false for dictionary-attack protection")
			}

			signer, err := decoded.SSHSigner(
				&keyring.ThreadKeyring{},
				func() ([]byte, error) { return nil, nil },
				func() transport.TPMCloser { return tpm },
				func(_ key.SSHTPMKeys) ([]byte, *keyring.Key, error) { return bytes.Clone(tc.pin), nil, nil },
			)
			if err != nil {
				t.Fatalf("SSHSigner: %v", err)
			}

			msg := []byte("The quick brown fox jumps over the lazy dog.")
			sig, err := signer.SignWithAlgorithm(nil, msg, key.KeyAlgoMLDSA87P384)
			if err != nil {
				t.Fatalf("SignWithAlgorithm: %v", err)
			}
			if sig.Format != key.KeyAlgoMLDSA87P384 {
				t.Fatalf("sig.Format = %q, want %q", sig.Format, key.KeyAlgoMLDSA87P384)
			}
			if err := decoded.PublicKey.Verify(msg, sig); err != nil {
				t.Fatalf("Verify failed: %v", err)
			}

			// Wrong message must fail.
			if err := decoded.PublicKey.Verify([]byte("different message"), sig); err == nil {
				t.Fatal("Verify accepted signature for wrong message")
			}

			// Corrupted ML-DSA byte must fail.
			badMLDSA := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob)}
			badMLDSA.Blob[0] ^= 0x01
			if err := decoded.PublicKey.Verify(msg, badMLDSA); err == nil {
				t.Fatal("Verify accepted corrupted ML-DSA signature")
			}

			// Corrupted ECDSA byte must fail.
			badECDSA := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob)}
			badECDSA.Blob[len(badECDSA.Blob)-1] ^= 0x01
			if err := decoded.PublicKey.Verify(msg, badECDSA); err == nil {
				t.Fatal("Verify accepted corrupted ECDSA signature")
			}

			// Trailing garbage must fail.
			trailing := &ssh.Signature{Format: sig.Format, Blob: append(bytes.Clone(sig.Blob), 0x00)}
			if err := decoded.PublicKey.Verify(msg, trailing); err == nil {
				t.Fatal("Verify accepted signature with trailing data")
			}

			// Wrong algorithm name must fail.
			if _, err := signer.SignWithAlgorithm(nil, msg, ssh.KeyAlgoECDSA384); err == nil {
				t.Fatal("SignWithAlgorithm accepted non-composite algorithm")
			}

			// Wrong PIN must fail when key has a PIN.
			if len(tc.pin) > 0 {
				badSigner, err := decoded.SSHSigner(
					&keyring.ThreadKeyring{},
					func() ([]byte, error) { return nil, nil },
					func() transport.TPMCloser { return tpm },
					func(_ key.SSHTPMKeys) ([]byte, *keyring.Key, error) { return []byte("wrong-pin"), nil, nil },
				)
				if err != nil {
					t.Fatalf("bad SSHSigner: %v", err)
				}
				if _, err := badSigner.SignWithAlgorithm(nil, msg, key.KeyAlgoMLDSA87P384); err == nil {
					t.Fatal("SignWithAlgorithm succeeded with wrong PIN")
				}
			}
		})
	}
}

func TestCompositeTamperedMLDSAPubKeyRejected(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	ck, err := key.NewCompositeSSHTPMKey(tpm, tpm2.TPMRHOwner, nil, nil, "tamper-test")
	if err != nil {
		t.Fatalf("NewCompositeSSHTPMKey: %v", err)
	}

	// Replace stored ML-DSA public key with a different valid ML-DSA-87 public key.
	otherSK, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ck.MLDSAPubKey = otherSK.PublicKey().Bytes()

	signer, err := ck.SSHSigner(
		&keyring.ThreadKeyring{},
		func() ([]byte, error) { return nil, nil },
		func() transport.TPMCloser { return tpm },
		func(_ key.SSHTPMKeys) ([]byte, *keyring.Key, error) { return nil, nil, nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignWithAlgorithm(nil, []byte("hello"), key.KeyAlgoMLDSA87P384); err == nil {
		t.Fatal("expected signing to fail when stored ML-DSA public key mismatches unsealed seed")
	}
}

func TestCompositeChangeAuth(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	oldPin := []byte("old-pin-1234")
	newPin := []byte("new-pin-5678")

	ck, err := key.NewCompositeSSHTPMKey(tpm, tpm2.TPMRHOwner, nil, oldPin, "pin-rotate")
	if err != nil {
		t.Fatalf("NewCompositeSSHTPMKey: %v", err)
	}

	// Wrong old PIN must fail without corrupting key.
	if err := ck.ChangeAuth(tpm, nil, []byte("wrong-old"), newPin); err == nil {
		t.Fatal("ChangeAuth succeeded with wrong old PIN")
	}

	// Correct old PIN must rotate BOTH TPM objects.
	if err := ck.ChangeAuth(tpm, nil, oldPin, newPin); err != nil {
		t.Fatalf("ChangeAuth failed: %v", err)
	}

	// Reload from serialized PEM to ensure updated blobs persisted.
	decodedAny, err := key.Decode(ck.Bytes())
	if err != nil {
		t.Fatalf("key.Decode after ChangeAuth: %v", err)
	}
	decoded := decodedAny.(*key.CompositeSSHTPMKey)

	// Old PIN must now fail.
	oldSigner, err := decoded.SSHSigner(
		&keyring.ThreadKeyring{},
		func() ([]byte, error) { return nil, nil },
		func() transport.TPMCloser { return tpm },
		func(_ key.SSHTPMKeys) ([]byte, *keyring.Key, error) { return bytes.Clone(oldPin), nil, nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldSigner.SignWithAlgorithm(nil, []byte("msg"), key.KeyAlgoMLDSA87P384); err == nil {
		t.Fatal("signing succeeded with old PIN after ChangeAuth")
	}

	// New PIN must succeed.
	newSigner, err := decoded.SSHSigner(
		&keyring.ThreadKeyring{},
		func() ([]byte, error) { return nil, nil },
		func() transport.TPMCloser { return tpm },
		func(_ key.SSHTPMKeys) ([]byte, *keyring.Key, error) { return bytes.Clone(newPin), nil, nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := newSigner.SignWithAlgorithm(nil, []byte("msg"), key.KeyAlgoMLDSA87P384)
	if err != nil {
		t.Fatalf("signing failed with new PIN after ChangeAuth: %v", err)
	}
	if err := decoded.PublicKey.Verify([]byte("msg"), sig); err != nil {
		t.Fatalf("verify after ChangeAuth failed: %v", err)
	}
}

// TestCompositeNoTransientSlotLeak executes 50 consecutive composite signs to
// verify SRK, sealed ML-DSA, and P-384 handles are always flushed cleanly
// (well past TPM_PT_HR_TRANSIENT_MIN = 3).
func TestCompositeNoTransientSlotLeak(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	ck, err := key.NewCompositeSSHTPMKey(tpm, tpm2.TPMRHOwner, nil, nil, "leak-test")
	if err != nil {
		t.Fatalf("NewCompositeSSHTPMKey: %v", err)
	}

	signer, err := ck.SSHSigner(
		&keyring.ThreadKeyring{},
		func() ([]byte, error) { return nil, nil },
		func() transport.TPMCloser { return tpm },
		func(_ key.SSHTPMKeys) ([]byte, *keyring.Key, error) { return nil, nil, nil },
	)
	if err != nil {
		t.Fatal(err)
	}

	for i := range 50 {
		msg := []byte{byte(i), 't', 'e', 's', 't'}
		sig, err := signer.SignWithAlgorithm(nil, msg, key.KeyAlgoMLDSA87P384)
		if err != nil {
			t.Fatalf("sign #%d failed (possible TPM transient handle leak): %v", i, err)
		}
		if err := ck.PublicKey.Verify(msg, sig); err != nil {
			t.Fatalf("verify #%d failed: %v", i, err)
		}
	}
}

func TestCompositeCertParse(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()

	ck, err := key.NewCompositeSSHTPMKey(tpm, tpm2.TPMRHOwner, nil, nil, "cert-test")
	if err != nil {
		t.Fatal(err)
	}

	// Build a minimal wire-format ssh-mldsa87-p384-cert matching draft §5.1.
	var pubWrap struct {
		Name string
		Raw  []byte
	}
	if err := ssh.Unmarshal(ck.PublicKey.Marshal(), &pubWrap); err != nil {
		t.Fatal(err)
	}

	certBlob := ssh.Marshal(struct {
		Type        string
		Nonce       []byte
		PK          []byte
		Serial      uint64
		CertType    uint32
		KeyId       string
		Principals  []byte
		ValidAfter  uint64
		ValidBefore uint64
		CritOpts    []byte
		Extensions  []byte
		Reserved    []byte
		SigKey      []byte
		Signature   []byte
	}{
		Type:        key.CertAlgoMLDSA87P384,
		Nonce:       make([]byte, 32),
		PK:          pubWrap.Raw,
		Serial:      1,
		CertType:    ssh.UserCert,
		KeyId:       "test-cert",
		ValidBefore: ^uint64(0),
		SigKey:      []byte("ca"),
		Signature:   []byte("sig"),
	})

	cert, err := key.ParseCompositeCert(certBlob)
	if err != nil {
		t.Fatalf("ParseCompositeCert: %v", err)
	}
	if !bytes.Equal(cert.InnerKey.Marshal(), ck.PublicKey.Marshal()) {
		t.Fatal("parsed composite certificate inner public key does not match")
	}

	// Ensure non-canonical negative mpint is rejected in Verify.
	negSig := make([]byte, mldsa.MLDSA87SignatureSize)
	negSig = append(negSig, ssh.Marshal(struct{ R, S *big.Int }{R: big.NewInt(-1), S: big.NewInt(1)})...)
	if err := ck.PublicKey.Verify([]byte("x"), &ssh.Signature{Format: key.KeyAlgoMLDSA87P384, Blob: negSig}); err == nil {
		t.Fatal("Verify accepted negative mpint")
	}
}
