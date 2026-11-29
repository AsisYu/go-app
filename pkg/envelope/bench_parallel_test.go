package envelope

import (
	"crypto/rand"
	"sync"
	"testing"
	"time"
)

func BenchmarkSeal_460KB_Parallel(b *testing.B) {
	kek := make([]byte, KeyLen)
	rand.Read(kek)
	data := benchPayload(460 << 10)
	ts := time.Now().Unix()

	workers := 8
	var wg sync.WaitGroup
	per := b.N / workers
	if per < 1 {
		per = 1
	}

	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, _ := NewSealer(kek)
			for i := 0; i < per; i++ {
				if _, err := s.Seal(data, ts); err != nil {
					b.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
