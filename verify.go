package main

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
)

// p は16bit素数。JSでも積の総和が2^53未満で正確に扱える。
const (
	p      = 65521
	rounds = 2 // 誤受理確率 <= (1/p)^2
)

type Seed [4]uint32

// sfc32。static/client.js と完全に同じ列を生成する。
func stream(s Seed) func() uint32 {
	a, b, c, d := s[0], s[1], s[2], s[3]
	next := func() uint32 {
		t := a + b + d
		d++
		a = b ^ (b >> 9)
		b = c + (c << 3)
		c = bits.RotateLeft32(c, 21) + t
		return t
	}
	for i := 0; i < 12; i++ {
		next()
	}
	return next
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func randSeed() (s Seed) {
	b := randBytes(16)
	for i := range s {
		s[i] = binary.LittleEndian.Uint32(b[i*4:])
	}
	return
}

// decoy は見た目が正しい結果と同じ分布(全要素 < p)の偽の C を作る。
func decoy(n int) []byte {
	out := randBytes(2 * n * n)
	for i := 0; i < len(out); i += 2 {
		binary.LittleEndian.PutUint16(out[i:], binary.LittleEndian.Uint16(out[i:])%p)
	}
	return out
}

func inRange(c []byte, n int) bool {
	if len(c) != 2*n*n {
		return false
	}
	for i := 0; i < len(c); i += 2 {
		if binary.LittleEndian.Uint16(c[i:]) >= p {
			return false
		}
	}
	return true
}

// freivalds は C r == X (Y r) mod p を O(n^2) で検査する。X,Y は逐次生成し保持しない。
func freivalds(x, y Seed, n int, c []byte) bool {
	if !inRange(c, n) {
		return false
	}
	var r, v [rounds][]uint64
	for k := range r {
		r[k], v[k] = make([]uint64, n), make([]uint64, n)
		b := randBytes(8 * n)
		for i := range r[k] {
			r[k][i] = binary.LittleEndian.Uint64(b[8*i:]) % p
		}
	}
	gy := stream(y)
	for i := 0; i < n; i++ {
		var s [rounds]uint64
		for j := 0; j < n; j++ {
			e := uint64(gy() % p)
			for k := range s {
				s[k] += e * r[k][j]
			}
		}
		for k := range s {
			v[k][i] = s[k] % p
		}
	}
	gx := stream(x)
	for i := 0; i < n; i++ {
		var l, z [rounds]uint64
		for j := 0; j < n; j++ {
			e := uint64(gx() % p)
			ce := uint64(binary.LittleEndian.Uint16(c[2*(i*n+j):]))
			for k := range l {
				l[k] += e * v[k][j]
				z[k] += ce * r[k][j]
			}
		}
		for k := range l {
			if l[k]%p != z[k]%p {
				return false
			}
		}
	}
	return true
}

// multiply は比較用の全再計算(テストとベンチマークで使用)。
func multiply(x, y Seed, n int) []byte {
	gx, gy := stream(x), stream(y)
	a, b := make([]uint64, n*n), make([]uint64, n*n)
	for i := range a {
		a[i] = uint64(gx() % p)
	}
	for i := range b {
		b[i] = uint64(gy() % p)
	}
	out := make([]byte, 2*n*n)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			var s uint64
			for k := 0; k < n; k++ {
				s += a[i*n+k] * b[k*n+j]
			}
			binary.LittleEndian.PutUint16(out[2*(i*n+j):], uint16(s%p))
		}
	}
	return out
}
