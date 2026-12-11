package transport

// Admission is the result of checking one envelope frame.
// Kind "frame" means the caller must send an error frame (no usable ack);
// Kind "ack" means the envelope id is usable and the caller must send a
// rejected ack with Code.
type Admission struct {
	OK          bool
	Kind        string
	Code        string
	Message     string
	MsgID       string
	OriginRealm string
	KeyID       string
	Nonce       string
}

func frameReject(code, message string) Admission {
	return Admission{Kind: "frame", Code: code, Message: message}
}

func ackReject(code, message string) Admission {
	return Admission{Kind: "ack", Code: code, Message: message}
}

// ValidRealm reports whether a configured realm satisfies protocol §3.
func ValidRealm(realm string) bool {
	return realmPattern.MatchString(realm)
}
