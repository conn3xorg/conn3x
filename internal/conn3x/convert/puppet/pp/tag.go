// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package pp

// Expr reads src, the Puppet in an EPP tag, as one expression and nothing
// after it, or says why it can't.
func Expr(src string) (Value, string) {
	p, why := tagParser(src)
	if why != "" {
		return Value{}, why
	}
	v, r := p.expr()
	switch {
	case p.fatal:
		return Value{}, p.refused[0].Why
	case r != nil:
		return Value{}, r.why
	case p.peek(0).kind != tEOF:
		return Value{}, "has " + describe(p.peek(0)) + " after an expression"
	}
	return v, ""
}

// Params reads src, what's between the bars of an EPP parameter tag, as
// parameters the way a class takes them, or says why it can't.
func Params(src string) ([]Param, string) {
	p, why := tagParser(src)
	if why != "" {
		return nil, why
	}
	var out []Param
	seen := map[string]bool{}
	for p.peek(0).kind != tEOF {
		prm, r := p.param()
		switch {
		case p.fatal:
			return nil, p.refused[0].Why
		case r != nil:
			return nil, r.why
		case seen[prm.Name]:
			return nil, "has the parameter $" + prm.Name + " twice"
		}
		seen[prm.Name] = true
		out = append(out, prm)
		if !p.is(0, ",") {
			break
		}
		p.next()
	}
	if t := p.peek(0); t.kind != tEOF {
		return nil, "expects ',' after a parameter, not " + describe(t)
	}
	return out, ""
}

func tagParser(src string) (*parser, string) {
	if len(src) > maxSize {
		return nil, "is larger than the reader takes"
	}
	toks, r := lex(src)
	if r != nil {
		return nil, r.why
	}
	return &parser{toks: toks}, ""
}
