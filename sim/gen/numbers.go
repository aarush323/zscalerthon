package gen

import (
	"fmt"
	"math/rand"
)

// Verhoeff check-digit tables. Aadhaar-shaped values are generated with a
// valid Verhoeff check digit; they are still entirely synthetic.
var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 1, 0, 5, 4, 6},
		{7, 0, 4, 6, 9, 8, 3, 1, 2, 5},
	}
	verhoeffInv = [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
)

// ValidAadhaar reports whether s is 12 digits with a correct Verhoeff check
// digit. It is exported so generated data can be verified by tests.
func ValidAadhaar(s string) bool {
	if len(s) != 12 {
		return false
	}
	c := 0
	for i, ch := range s {
		digit := int(ch - '0')
		if digit < 0 || digit > 9 {
			return false
		}
		c = verhoeffD[c][verhoeffP[(len(s)-1-i)%8][digit]]
	}
	return verhoeffInv[c] == 0
}

func aadhaar(r *rand.Rand) string {
	body := make([]byte, 11)
	for i := range body {
		body[i] = byte('0' + r.Intn(10))
	}
	c := 0
	// The check digit occupies reversed position 0; body digits therefore
	// start at reversed position 1.
	for i, ch := range body {
		pos := (len(body) - i) % 8
		c = verhoeffD[c][verhoeffP[pos][int(ch-'0')]]
	}
	return string(body) + string(byte('0'+verhoeffInv[c]))
}

func pan(r *rand.Rand, surnameInitial byte) string {
	const letters = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	b := make([]byte, 0, 10)
	b = append(b, letters[r.Intn(len(letters))], letters[r.Intn(len(letters))], letters[r.Intn(len(letters))], 'P', surnameInitial)
	for i := 0; i < 4; i++ {
		b = append(b, byte('0'+r.Intn(10)))
	}
	b = append(b, letters[r.Intn(len(letters))])
	return string(b)
}

// ValidIBAN reports whether s has the IBAN mod-97 remainder of 1. The country
// "ZZ" is intentionally not a real country code: these details are synthetic.
func ValidIBAN(s string) bool {
	if len(s) < 8 {
		return false
	}
	var sb []byte
	for _, ch := range s[4:] + s[:4] {
		if ch >= '0' && ch <= '9' {
			sb = append(sb, byte(ch-'0'))
		} else if ch >= 'A' && ch <= 'Z' {
			n := int(ch - 'A' + 10)
			sb = append(sb, byte(n/10), byte(n%10))
		} else {
			return false
		}
	}
	rem := 0
	for _, d := range sb {
		rem = (rem*10 + int(d)) % 97
	}
	return rem == 1
}

func iban(r *rand.Rand) string {
	const bank = "ACME"
	sort := fmt.Sprintf("%06d", r.Intn(1_000_000))
	account := fmt.Sprintf("%010d", r.Int63n(10_000_000_000))
	base := "ZZ00" + bank + sort + account
	rem := 0
	for _, ch := range base[4:] + base[:4] {
		if ch >= '0' && ch <= '9' {
			rem = (rem*10 + int(ch-'0')) % 97
		} else {
			n := int(ch - 'A' + 10)
			rem = (rem*100 + n) % 97
		}
	}
	return fmt.Sprintf("ZZ%02d%s%s%s", 98-rem, bank, sort, account)
}
