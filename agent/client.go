package agent

import (
	"errors"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/foxboron/ssh-tpm-agent/key"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// type AddedKey struct {
// 	PrivateKey           *keyfile.TPMKey
// 	Certificate          *ssh.Certificate
// 	Comment              string
// 	LifetimeSecs         uint32
// 	ConfirmBeforeUse     bool
// 	ConstraintExtensions []sshagent.ConstraintExtension
// }

type TPMKeyMsg struct {
	Type        string `sshtype:"17|25"`
	PrivateKey  []byte
	CertBytes   []byte
	Constraints []byte `ssh:"rest"`
}

func MarshalTPMKeyMsg(cert *sshagent.AddedKey) []byte {
	var certBytes []byte
	if cert.Certificate != nil {
		certBytes = cert.Certificate.Marshal()
	}
	return MarshalTPMKeyMsgWithRawCert(cert, certBytes)
}

func MarshalTPMKeyMsgWithRawCert(cert *sshagent.AddedKey, certBytes []byte) []byte {
	var req []byte
	var constraints []byte

	if secs := cert.LifetimeSecs; secs != 0 {
		constraints = append(constraints, ssh.Marshal(constrainLifetimeAgentMsg{secs})...)
	}

	if cert.ConfirmBeforeUse {
		constraints = append(constraints, agentConstrainConfirm)
	}

	switch k := cert.PrivateKey.(type) {
	case *keyfile.TPMKey:
		req = ssh.Marshal(TPMKeyMsg{
			Type:        "TPMKEY",
			PrivateKey:  k.Bytes(),
			CertBytes:   certBytes,
			Constraints: constraints,
		})
	case *key.SSHTPMKey:
		req = ssh.Marshal(TPMKeyMsg{
			Type:        "TPMKEY",
			PrivateKey:  k.Bytes(),
			CertBytes:   certBytes,
			Constraints: constraints,
		})
	case *key.CompositeSSHTPMKey:
		req = ssh.Marshal(TPMKeyMsg{
			Type:        "TPMCOMPOSITEKEY",
			PrivateKey:  k.Bytes(),
			CertBytes:   certBytes,
			Constraints: constraints,
		})
	}
	return req
}

func ParseTPMKeyMsg(req []byte) (key.SSHTPMKeys, error) {
	var (
		k      TPMKeyMsg
		tpmkey key.SSHTPMKeys
		err    error
	)

	if err := ssh.Unmarshal(req, &k); err != nil {
		return nil, err
	}

	if len(k.PrivateKey) != 0 {
		tpmkey, err = key.Decode(k.PrivateKey)
		if err != nil {
			return nil, err
		}
	}

	if tpmkey == nil {
		return nil, errors.New("agent: empty TPM key message")
	}

	if len(k.Constraints) != 0 {
		if err := setConstraints(tpmkey, k.Constraints); err != nil {
			return nil, err
		}
	}

	if len(k.CertBytes) != 0 {
		switch tk := tpmkey.(type) {
		case *key.SSHTPMKey:
			pubKey, err := ssh.ParsePublicKey(k.CertBytes)
			if err != nil {
				return nil, err
			}
			cert, ok := pubKey.(*ssh.Certificate)
			if !ok {
				return nil, errors.New("agent: bad tpm thing")
			}
			tk.Certificate = cert
		case *key.CompositeSSHTPMKey:
			cert, err := key.ParseCompositeCert(k.CertBytes)
			if err != nil {
				return nil, err
			}
			tk.Certificate = cert
		default:
			return nil, errors.New("agent: certificates unsupported for this TPM key type")
		}
	}

	return tpmkey, nil
}
