package envelope

import (
	"crypto/rand"
	"testing"
	"time"
)

// 基准数据：模拟原产品 bundle 的量级（几十 KB 到几百 KB）
func benchPayload(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func BenchmarkSeal_1KB(b *testing.B)  { benchmarkSeal(b, 1<<10) }
func BenchmarkSeal_64KB(b *testing.B) { benchmarkSeal(b, 64<<10) }
func BenchmarkSeal_460KB(b *testing.B) { benchmarkSeal(b, 460<<10) }

func benchmarkSeal(b *testing.B, size int) {
	kek := make([]byte, KeyLen)
	rand.Read(kek)
	sealer, _ := NewSealer(kek)
	data := benchPayload(size)
	ts := time.Now().Unix()

	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sealer.Seal(data, ts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpen_1KB(b *testing.B)  { benchmarkOpen(b, 1<<10) }
func BenchmarkOpen_64KB(b *testing.B) { benchmarkOpen(b, 64<<10) }
func BenchmarkOpen_460KB(b *testing.B) { benchmarkOpen(b, 460<<10) }

func benchmarkOpen(b *testing.B, size int) {
	kek := make([]byte, KeyLen)
	rand.Read(kek)
	sealer, _ := NewSealer(kek)
	data := benchPayload(size)
	ts := time.Now().Unix()

	blob, err := sealer.Seal(data, ts)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// 每轮新建 Opener，绕开重放窗口（基准只测密码学开销）
		opener, _ := NewOpener(kek)
		if _, err := opener.Open(blob, ts); err != nil {
			b.Fatal(err)
		}
	}
}

// 只测 AEAD 本身的吞吐，排除 HKDF 与信封封装开销
func BenchmarkRawGCM_460KB(b *testing.B) { benchmarkRawGCM(b, 460<<10) }

func benchmarkRawGCM(b *testing.B, size int) {
	key := make([]byte, 32)
	rand.Read(key)
	nonce := make([]byte, 12)
	rand.Read(nonce)
	data := benchPayload(size)

	a, err := newAEAD(key)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Seal(nil, nonce, data, nil)
	}
}

func BenchmarkHKDFOnly(b *testing.B) {
	kek := make([]byte, KeyLen)
	rand.Read(kek)
	salt := make([]byte, SaltLen)
	rand.Read(salt)
	info := []byte(`["bld_20261029_f56b3a15","4399x64","general","general_tools.js"]`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := deriveKey(kek, salt, info); err != nil {
			b.Fatal(err)
		}
	}
}