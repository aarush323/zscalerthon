package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// PayloadTypePolicy is the DSSE payloadType for ZeroTrust MCP policy bundles (POLICY §5.2).
const PayloadTypePolicy = "application/vnd.zerotrust.policy+yaml"

// Envelope is a DSSE v1 envelope. Payload and signatures use standard base64.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one DSSE signature associated with its trusted key identifier.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Sign signs a policy YAML payload using DSSE v1 pre-authentication encoding and Ed25519.
func Sign(payload []byte, keyID string, priv ed25519.PrivateKey) (Envelope, error) {
	return SignTyped(PayloadTypePolicy, payload, keyID, priv)
}

// SignTyped signs payload with an explicit DSSE payloadType.
func SignTyped(payloadType string, payload []byte, keyID string, priv ed25519.PrivateKey) (Envelope, error) {
	if strings.TrimSpace(payloadType) == "" {
		return Envelope{}, errors.New("payload type is empty")
	}
	if strings.TrimSpace(keyID) == "" {
		return Envelope{}, errors.New("key id is empty")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return Envelope{}, fmt.Errorf("private key has length %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
	pae := preAuthEncode(payloadType, payload)
	sig := ed25519.Sign(priv, pae)
	return Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// Verify checks a policy DSSE envelope against trustedKeys, returning the raw YAML payload
// and the verified signing key ID.
func Verify(env Envelope, trustedKeys map[string]ed25519.PublicKey) ([]byte, string, error) {
	return VerifyTyped(env, PayloadTypePolicy, trustedKeys)
}

// VerifyTyped checks payload type, base64 encoding, and Ed25519 signature(s) against trustedKeys.
// At least one signature must verify with a trusted key; any signature naming a trusted key
// whose bytes fail verification causes immediate rejection.
func VerifyTyped(env Envelope, expectedType string, trustedKeys map[string]ed25519.PublicKey) ([]byte, string, error) {
	if expectedType == "" || env.PayloadType != expectedType {
		return nil, "", errors.Join(ErrSignatureInvalid,
			fmt.Errorf("payload type %q does not match expected %q", env.PayloadType, expectedType))
	}
	if len(trustedKeys) == 0 {
		return nil, "", errors.Join(ErrSignatureInvalid, errors.New("trusted keyring is empty"))
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, "", errors.Join(ErrSignatureInvalid, fmt.Errorf("decode DSSE payload: %w", err))
	}
	if len(env.Signatures) == 0 {
		return nil, "", errors.Join(ErrSignatureInvalid, errors.New("DSSE envelope has no signatures"))
	}

	pae := preAuthEncode(env.PayloadType, payload)
	var verifiedKeyID string
	for _, s := range env.Signatures {
		pub, ok := trustedKeys[s.KeyID]
		if !ok {
			continue
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, "", errors.Join(ErrSignatureInvalid, fmt.Errorf("trusted key %q has invalid length %d", s.KeyID, len(pub)))
		}
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			return nil, "", errors.Join(ErrSignatureInvalid, fmt.Errorf("decode DSSE signature for %q: %w", s.KeyID, err))
		}
		if len(sigBytes) != ed25519.SignatureSize || !ed25519.Verify(pub, pae, sigBytes) {
			return nil, "", errors.Join(ErrSignatureInvalid, fmt.Errorf("DSSE signature verification failed for %q", s.KeyID))
		}
		if verifiedKeyID == "" {
			verifiedKeyID = s.KeyID
		}
	}
	if verifiedKeyID == "" {
		return nil, "", errors.Join(ErrSignatureInvalid, errors.New("no signature matched a trusted key"))
	}
	return payload, verifiedKeyID, nil
}

// preAuthEncode implements DSSEv1 PAE: "DSSEv1 <len(type)> <type> <len(payload)> <payload>".
func preAuthEncode(payloadType string, payload []byte) []byte {
	var b strings.Builder
	b.Grow(len(payloadType) + len(payload) + 64)
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return []byte(b.String())
}

// GenerateKeypair generates a new Ed25519 signing keypair.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// ParseKeyring parses a JSON map {"<keyid>": "<base64-32B-ed25519-pubkey>"}.
func ParseKeyring(raw []byte) (map[string]ed25519.PublicKey, error) {
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse keyring JSON: %w", err)
	}
	if len(m) == 0 {
		return nil, errors.New("keyring contains no keys")
	}
	out := make(map[string]ed25519.PublicKey, len(m))
	for id, b64 := range m {
		if strings.TrimSpace(id) == "" {
			return nil, errors.New("keyring contains empty key id")
		}
		pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, fmt.Errorf("decode public key %q: %w", id, err)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key %q has length %d, want %d", id, len(pub), ed25519.PublicKeySize)
		}
		out[id] = ed25519.PublicKey(pub)
	}
	return out, nil
}

// MarshalKeyring encodes a keyring map as indented JSON.
func MarshalKeyring(keys map[string]ed25519.PublicKey) ([]byte, error) {
	m := make(map[string]string, len(keys))
	for id, pub := range keys {
		m[id] = base64.StdEncoding.EncodeToString(pub)
	}
	return json.MarshalIndent(m, "", "  ")
}

// ParsePrivateKey parses a base64-encoded 64-byte Ed25519 private key (or 32-byte seed).
func ParsePrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	switch len(dec) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(dec), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(dec), nil
	default:
		return nil, fmt.Errorf("private key has length %d, want %d or %d", len(dec), ed25519.PrivateKeySize, ed25519.SeedSize)
	}
}

// EncodePrivateKey encodes an Ed25519 private key as base64.
func EncodePrivateKey(priv ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(priv) + "\n")
}
