//go:build no_sudoku

package generator

import "errors"

var errSudokuDisabled = errors.New("Sudoku support is disabled by \"no_sudoku\" build tag")

func sudokuKeyPair() (privateKey string, publicKey string, err error) {
	return "", "", errSudokuDisabled
}

func sudokuV2KeyPair() (privateKey string, publicKey string, err error) {
	return "", "", errSudokuDisabled
}

func sudokuV2User() (privateKey string, credential string, err error) {
	return "", "", errSudokuDisabled
}
