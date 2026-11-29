package main

import (
	"crypto/rand"
	"crypto/sha256"
)

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func randRead(b []byte) (int, error) { return rand.Read(b) }
