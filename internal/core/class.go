package core

import "fmt"

// Class is a resource classification (POLICY §2.2). Larger is more sensitive.
type Class uint8

// The four classifications of the Acme resource catalogue.
const (
	Public Class = iota
	Internal
	Confidential
	Restricted
)

var classNames = [...]string{"Public", "Internal", "Confidential", "Restricted"}

func (c Class) String() string {
	if int(c) < len(classNames) {
		return classNames[c]
	}
	return fmt.Sprintf("Class(%d)", uint8(c))
}

// ParseClass parses a classification name exactly as the policy writes it.
func ParseClass(s string) (Class, error) {
	for i, n := range classNames {
		if n == s {
			return Class(i), nil
		}
	}
	return Public, fmt.Errorf("unknown classification %q", s)
}

// MarshalText encodes the class by name.
func (c Class) MarshalText() ([]byte, error) {
	if int(c) >= len(classNames) {
		return nil, fmt.Errorf("invalid class %d", uint8(c))
	}
	return []byte(c.String()), nil
}

// UnmarshalText decodes a class name.
func (c *Class) UnmarshalText(b []byte) error {
	v, err := ParseClass(string(b))
	if err != nil {
		return err
	}
	*c = v
	return nil
}

// Effect is what a tool does to the world (POLICY §2.2, PROXY D14).
type Effect string

// Tool effects.
const (
	EffectRead     Effect = "read"
	EffectWrite    Effect = "write"
	EffectExternal Effect = "external"
	EffectAdmin    Effect = "admin"
)

// Valid reports whether e is one of the four effects.
func (e Effect) Valid() bool {
	switch e {
	case EffectRead, EffectWrite, EffectExternal, EffectAdmin:
		return true
	}
	return false
}

// TrustSource says whether a tool's results come from a trusted internal system or carry untrusted content.
type TrustSource string

// Trust sources (POLICY §2.2).
const (
	InternalTrusted TrustSource = "internal_trusted"
	Untrusted       TrustSource = "untrusted"
)

// Channel is where a scanned field came from (DETECT §3); it selects the calibration set.
type Channel string

// Channels.
const (
	ChannelArg    Channel = "arg"
	ChannelEmail  Channel = "email"
	ChannelWeb    Channel = "web"
	ChannelFile   Channel = "file"
	ChannelRecord Channel = "record"
	ChannelLog    Channel = "log"
	ChannelOther  Channel = "other"
)
