package autoclaw

import (
	"crypto/rand"
	"encoding/hex"
)

func randomHex16() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
