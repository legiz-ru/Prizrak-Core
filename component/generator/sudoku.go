//go:build !no_sudoku

package generator

import (
	"github.com/metacubex/mihomo/transport/sudoku"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"
)

func sudokuKeyPair() (privateKey string, publicKey string, err error) {
	return sudoku.GenKeyPair()
}

func sudokuV2KeyPair() (privateKey string, publicKey string, err error) {
	privateKey, publicKey = session.GenerateKey()
	return privateKey, publicKey, nil
}

// sudokuV2User is a user's private key and its credential for the server.
func sudokuV2User() (privateKey string, credential string, err error) {
	privateKey, _ = session.GenerateKey()
	credential, err = session.Credential(privateKey)
	return privateKey, credential, err
}
