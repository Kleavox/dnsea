package secret

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

func init() { Iterations = 1000 }

func TestAPasswordChecksOnlyItself(t *testing.T) {
	hash, salt, iterations := HashPassword("correct horse battery")
	if iterations != 1000 || len(salt) != 16 || len(hash) != 32 {
		t.Fatalf("got %d, %d, %d", iterations, len(salt), len(hash))
	}
	if !CheckPassword("correct horse battery", hash, salt, iterations) {
		t.Fatal("the right password failed")
	}
	if CheckPassword("correct horse batterY", hash, salt, iterations) {
		t.Fatal("a wrong password passed")
	}
	if _, again, _ := HashPassword("correct horse battery"); string(again) == string(salt) {
		t.Fatal("two hashes share a salt")
	}
}

func TestPBKDF2IsSHA256(t *testing.T) {
	Iterations = 1
	defer func() { Iterations = 1000 }()
	hash := derive("password", []byte("salt"), 1)
	if got := fmt.Sprintf("%x", hash); got != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" {
		t.Fatalf("got %s", got)
	}
}

func TestRFC6238VectorsInSixDigits(t *testing.T) {
	key := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		if got := Code(key, at/30); got != want {
			t.Errorf("at %d: got %s, want %s", at, got, want)
		}
	}
}

func TestACodeIsAcceptedOneStepEitherSideAndOnlyOnce(t *testing.T) {
	key := NewTOTP()
	now := time.Unix(1_800_000_000, 0)
	step := now.Unix() / 30
	for _, offset := range []int64{-1, 0, 1} {
		got, ok := CheckCode(key, Code(key, step+offset), now, 0)
		if !ok || got != step+offset {
			t.Errorf("offset %d refused", offset)
		}
	}
	for _, offset := range []int64{-2, 2} {
		if _, ok := CheckCode(key, Code(key, step+offset), now, 0); ok {
			t.Errorf("offset %d accepted", offset)
		}
	}
	if _, ok := CheckCode(key, Code(key, step), now, step); ok {
		t.Error("a used step was accepted again")
	}
	if _, ok := CheckCode(key, Code(key, step-1), now, step); ok {
		t.Error("an older step was accepted after a newer one")
	}
	if _, ok := CheckCode(key, " "+Code(key, step)[:3]+" "+Code(key, step)[3:], now, 0); !ok {
		t.Error("spaces in a code were not ignored")
	}
	if _, ok := CheckCode(key, "", now, 0); ok {
		t.Error("an empty code was accepted")
	}
}

func TestTheAuthenticatorURINamesTheAccountAndKey(t *testing.T) {
	key := []byte("12345678901234567890")
	uri := URI("dnsea", "root.admin", key)
	want := "otpauth://totp/dnsea:root.admin?issuer=dnsea&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if uri != want {
		t.Fatalf("got %s", uri)
	}
	if Base32(key) != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || len(NewTOTP()) != 20 {
		t.Fatal("base32 or secret size")
	}
}

func TestTheAuthenticatorIsNamedDnsea(t *testing.T) {
	uri := URI("dnsea", "root", []byte("12345678901234567890"))
	if !strings.HasPrefix(uri, "otpauth://totp/dnsea:root?issuer=dnsea&secret=") {
		t.Fatalf("got %s", uri)
	}
}

func TestABackupHashCarriesTheProductName(t *testing.T) {
	sum := sha256.Sum256([]byte("dnsea backup abcde23456"))
	if got := backupHash("abcde23456"); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("got %s", got)
	}
}

func TestABackupCodeWorksOnceInAnyCase(t *testing.T) {
	shown, hashes := BackupCodes()
	if len(shown) != 10 || len(hashes) != 10 {
		t.Fatalf("got %d codes", len(shown))
	}
	for _, code := range shown {
		if len(code) != 11 || code[5] != '-' || strings.ToLower(code) != code {
			t.Fatalf("code %q", code)
		}
	}
	typed := " " + strings.ToUpper(strings.Replace(shown[3], "-", " ", 1)) + " "
	index := CheckBackup(typed, hashes)
	if index != 3 {
		t.Fatalf("got index %d", index)
	}
	hashes = append(hashes[:index], hashes[index+1:]...)
	if CheckBackup(shown[3], hashes) != -1 {
		t.Fatal("a removed code still works")
	}
	if CheckBackup("", hashes) != -1 || CheckBackup("aaaaa-aaaaa", hashes) != -1 {
		t.Fatal("a wrong code works")
	}
}

func TestTokensAreRandomHex(t *testing.T) {
	a, b := Token(12), Token(12)
	if len(a) != 24 || a == b || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("got %s, %s", a, b)
	}
}
