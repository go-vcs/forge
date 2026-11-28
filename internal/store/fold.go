// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package store

import (
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// FoldRef returns the form of a ref name or pattern under which two names that
// a case-insensitive or normalisation-insensitive file system (APFS, HFS+, NTFS,
// FAT) would store in the same file are equal: the canonical caseless form of
// Unicode (NFD of the case fold of the NFD). A guarantee about which ref a name
// designates must be taken on this form, never on the bytes, because git keeps
// loose refs as files and the file system decides which names are one.
func FoldRef(s string) string {
	return norm.NFD.String(cases.Fold().String(norm.NFD.String(s)))
}
