package secret

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

var Iterations = 600000

const (
	period      = 30
	backupCount = 10
)

var plain32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func random(size int) []byte {
	buffer := make([]byte, size)
	rand.Read(buffer)
	return buffer
}

func Token(size int) string {
	return hex.EncodeToString(random(size))
}

func derive(password string, salt []byte, iterations int) []byte {
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		panic(err)
	}
	return key
}

func HashPassword(password string) (hash, salt []byte, iterations int) {
	salt = random(16)
	return derive(password, salt, Iterations), salt, Iterations
}

func CheckPassword(password string, hash, salt []byte, iterations int) bool {
	if iterations < 1 || len(hash) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(derive(password, salt, iterations), hash) == 1
}

func NewTOTP() []byte {
	return random(20)
}

func Base32(key []byte) string {
	return plain32.EncodeToString(key)
}

func URI(issuer, account string, key []byte) string {
	query := url.Values{"secret": {Base32(key)}, "issuer": {issuer}}
	label := url.PathEscape(issuer + ":" + account)
	return "otpauth://totp/" + label + "?" + query.Encode()
}

func Code(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000)
}

func compact(code string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(code)))
}

func CheckCode(key []byte, code string, now time.Time, last int64) (int64, bool) {
	code = compact(code)
	if len(code) != 6 {
		return 0, false
	}
	current := now.Unix() / period
	for _, step := range []int64{current - 1, current, current + 1} {
		if step > last && subtle.ConstantTimeCompare([]byte(Code(key, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func backupHash(code string) string {
	sum := sha256.Sum256([]byte("dnsea backup " + code))
	return hex.EncodeToString(sum[:])
}

func BackupCodes() (shown, hashes []string) {
	for range backupCount {
		code := strings.ToLower(Base32(random(7)))[:10]
		shown = append(shown, code[:5]+"-"+code[5:])
		hashes = append(hashes, backupHash(code))
	}
	return shown, hashes
}

func CheckBackup(code string, hashes []string) int {
	code = compact(code)
	if len(code) != 10 {
		return -1
	}
	given := backupHash(code)
	for index, hash := range hashes {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(given)) == 1 {
			return index
		}
	}
	return -1
}
