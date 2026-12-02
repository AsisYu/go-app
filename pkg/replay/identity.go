package replay

import (
	"encoding/binary"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
)

// Identity and nonce keys are encoded with length-prefixed components rather
// than delimiter-joined strings.  Delimiters such as ':' are ambiguous when
// the components themselves can contain ':' (both KeyKID and SessionID are
// attacker-influenced bytes), which would let two distinct identities share
// one replay slot.
//
// identityKey = len(key_kid) || key_kid || key_epoch(u64) || len(session_id) || session_id
// nonceKey    = identityKey || len(nonce) || nonce
func identityKey(id envelopev2.ReplayIdentity) []byte {
	buf := make([]byte, 0, len(id.KeyKID)+len(id.SessionID)+8+8)
	buf = appendLenPrefixed(buf, id.KeyKID)
	buf = binary.BigEndian.AppendUint64(buf, id.KeyEpoch)
	buf = appendLenPrefixed(buf, []byte(id.SessionID))
	return buf
}

func nonceKey(id envelopev2.ReplayIdentity, nonce []byte) []byte {
	buf := make([]byte, 0, len(id.KeyKID)+len(id.SessionID)+len(nonce)+8+12)
	buf = appendLenPrefixed(buf, id.KeyKID)
	buf = binary.BigEndian.AppendUint64(buf, id.KeyEpoch)
	buf = appendLenPrefixed(buf, []byte(id.SessionID))
	buf = appendLenPrefixed(buf, nonce)
	return buf
}

func appendLenPrefixed(dst, v []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(v)))
	dst = append(dst, v...)
	return dst
}
