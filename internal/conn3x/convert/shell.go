// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"regexp"
	"strings"
)

var (
	shellWord = regexp.MustCompile(`^[A-Za-z0-9_./=:@%+-]+$`)
	// EnvName is a name a command step's environment takes.
	EnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Shq quotes s for sh when it needs it.
func Shq(s string) string {
	if shellWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShellWhole says whether s is shell text that stays whole inside ( ... ):
// quotes, backquotes and parentheses closed, no trailing backslash, and
// no ;, | or & at the start or a | or && at the end.
// shortcut: a case pattern's lone ) reads as unclosed and goes to review;
// use a real sh parser if guards like that turn up.
func ShellWhole(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			if i == len(s)-1 {
				return false
			}
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth < 0 {
				return false
			}
		}
	}
	t := strings.TrimSpace(s)
	return quote == 0 && depth == 0 && strings.IndexAny(t, ";|&") != 0 && !strings.HasSuffix(t, "|") && !strings.HasSuffix(t, "&&")
}
