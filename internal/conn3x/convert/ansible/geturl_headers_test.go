// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

const sum0 = "0000000000000000000000000000000000000000000000000000000000000000"

// get_url's headers become the download step's headers, and a credential
// becomes a TODO for headers_wo, never copied (#1181).
func TestConvertGetURLHeaders(t *testing.T) {
	base := "- hosts: all\n  vars: {accept: application/octet-stream}\n  tasks:\n    - get_url: {url: 'https://example.com/a.tgz', dest: /opt/a.tgz, checksum: 'sha256:" + sum0 + "', "
	for args, want := range map[string][]string{
		"headers: {Accept: application/octet-stream}}":                                 {`headers = {`, `Accept = "application/octet-stream"`},
		"headers: {Authorization: 'Bearer {{ token }}'}}":                              {"TODO(convert): Set headers_wo = { Authorization = ... }"},
		"headers: {PRIVATE-TOKEN: glpat-literal-secret, Accept: x}}":                   {"headers_wo = { PRIVATE-TOKEN = ... }", `Accept = "x"`},
		"headers: {Authorization: 'Bearer x'}, unredirected_headers: [Authorization]}": {"unredirected_headers dropped"},
	} {
		res := convertString(t, base+args+"\n")
		hcl := string(res.HCL)
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %+v\n%s", args, res.Converted, res.Review, hcl)
			continue
		}
		for _, w := range want {
			if !strings.Contains(hcl, w) {
				t.Errorf("%s: missing %q:\n%s", args, w, hcl)
			}
		}
		for _, secret := range []string{"glpat-literal-secret", "Bearer"} {
			if strings.Contains(hcl, secret) {
				t.Errorf("%s: the secret %q is in the output:\n%s", args, secret, hcl)
			}
		}
	}
	// Headers are free text, so a play var in one is withheld (#2220, the
	// structural rule).
	if res := convertString(t, base+"headers: {Accept: '{{ accept }}'}}\n"); res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "a value the converter withholds") {
		t.Errorf("a play var in a header: converted %d, review %+v", res.Converted, res.Review)
	}
	res := convertString(t, base+"headers: '{{ my_headers }}'}\n")
	if !strings.Contains(reasons(res), "headers as an expression") {
		t.Errorf("headers as an expression: %q", reasons(res))
	}
}

// A get_url or uri url whose query or fragment names a secret, or carries
// a signed URL's signature, stays for review with its arguments left out
// of the echo, as a login in the URL does (#2051). A plain query converts.
func TestGetURLQuerySecret(t *testing.T) {
	for q, review := range map[string]bool{
		"X-Amz-Date=20261231T000000Z&X-Amz-Signature=S3NT1NEL1": true,
		"sv=2024-01-01&sig=S3NT1NEL2":                           true,
		"X-Goog-Signature=S3NT1NEL3":                            true,
		"hdnea=exp=1~hmac=S3NT1NEL4":                            true,
		// A token= key went to review before #2051 too.
		"token=S3NT1NEL5":        true,
		"version=1.2&arch=amd64": false,
	} {
		t.Run(q, func(t *testing.T) {
			res := convertString(t, "- hosts: all\n  tasks:\n    - get_url: {url: 'https://h.example/a?"+q+"', dest: /opt/a, checksum: 'sha256:"+strings.Repeat("a", 64)+"'}\n"+
				"    - uri: {url: 'https://h.example/a?"+q+"'}\n      register: r\n      until: r.status == 200\n      retries: 5\n      delay: 2\n")
			if got := len(res.Review) == 2; got != review || !review && len(res.Review) != 0 {
				t.Fatalf("review %+v, want review %v", res.Review, review)
			}
			if review {
				leaks(t, res, "S3NT1NEL")
			}
		})
	}
}
