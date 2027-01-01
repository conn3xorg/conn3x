// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

func TestSecretish(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "db_password": true, "ssh_key": true, "apiKey": true, "key": true, "keys": true,
		"private_key": true, "auth-token": true, "pass": true, "user_pass": true, "secrets": true,
		"APIKey": true, "SSHKey": true, "apikey": true, "APIKEY": true, "privkey": true, "hostkey": true, "authkey": true,
		"sshkey": true, "dbpass": true, "rootpw": true, "db_pw": true, "pw": true, "keyfile": true, "keypair": true,
		"passwort": true, "pswd": true, "auth": true, "basic_auth": true, "cert": true, "tls_certs": true, "pem": true,
		"dsn": true, "jwt": true, "bearer": true, "cookie": true, "session_id": true, "hash": true, "password_hashes": true,
		"otp": true, "priv": true, "pass word": true, "ｐassword": true, "mysql_root_pwd": true, "htpasswd": true,
		"monkey": false, "keyboard": false, "turkey": false, "Turkey": false, "base_set": false, "compass": false,
		"name": false, "turkey_count": false, "path": false, "hostname": false, "port": false, "author": false,
		"bypass": false, "monkeys": false, "certbot": false, "privileges": false, "user": false, "salt": false,
		"SSH_AUTH_SOCK": false, "AUTHOR": false, "OAUTH_CALLBACK_URL": false, "tls_cert_file": false, "session_dir": false,
		"sslCertPath": false, "auth_socket": false, "ssh_key_path": false,
		"GH_AUTH_TOKEN": true, "AUTH": true, "OAUTH_SECRET": true, "AUTH_SOCK_TOKEN": true, "password_file": true,
		"private_key_path": true, "auth_file_key": true,
	} {
		if Secretish(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
	for v, want := range map[string]bool{
		"-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n": true,
		"-----BEGIN OPENSSH PRIVATE KEY-----":                            true,
		"-----BEGIN RSA PRIVATE KEY-----":                                true,
		"-----BEGIN CERTIFICATE-----\nMIIE\n-----END CERTIFICATE-----\n": false,
		"postgres://app:hunter2@db/app":                                  true,
		"redis://:hunter2@cache:6379/0":                                  true,
		"https://example.com/a:b@c":                                      false,
		"https://user@example.com/":                                      false,
		// A parser splits user info at the last @.
		"url=postgres://app:@hunter2xyz@localhost/db":             true,
		"url=postgres://:@hunter2xyz@localhost/db":                true,
		"url=://app:hunter2xyz@localhost/db":                      true,
		"https://a@b:c@d/":                                        true,
		"ssh://git@example.com:22/repo":                           false,
		"https://example.com:8443/x@y":                            false,
		"postgres://app:@localhost/db":                            false,
		"$6$rounds=5000$salt$hash":                                true,
		"$2b$12$abc":                                              true,
		"$y$j9T$abc":                                              true,
		"$argon2id$v=19$m=65536":                                  true,
		"AKIAIOSFODNN7EXAMPLE":                                    true,
		"ghp_" + strings.Repeat("a", 36):                          true,
		"github_pat_" + strings.Repeat("a", 30):                   true,
		"xoxb-1234-5678-abcdef":                                   true,
		"sk-" + strings.Repeat("a", 40):                           true,
		"glpat-" + strings.Repeat("a", 20):                        true,
		"nginx":                                                   false,
		"/etc/ssl/private/key.pem":                                false,
		"disk-" + strings.Repeat("a", 40):                         false,
		"costs $5 a month":                                        false,
		"Authorization: Bearer hunter2hunter2":                    true,
		"curl -H 'authorization: bearer eyJhbGciOi.eyJzdWIi.sig'": true,
		"Bearer of bad news":                                      false,
		"the bearer token goes here":                              false,
		"password = hunter2":                                      true,
		"password: hunter2":                                       true,
		"passwd=hunter2":                                          true,
		"DB_PASSWORD='hunter2'":                                   true,
		"aws_secret_access_key = wJalrXUtnFEMI":                   true,
		"secret_key: abcdef123":                                   true,
		`"api_key": "abc123def"`:                                  true,
		"api-key=abc123def":                                       true,
		"token = abcdef":                                          true,
		":password => 'hunter2'":                                  true,
		"mysql --password=hunter2 -e 'select 1'":                  true,
		"client_secret: changeme":                                 true,
		"pa\u017f\u017fword = hunter2":                            true,
		"api_\u212aey = abc123def":                                true,
		"password_file = /etc/x":                                  false,
		"token_path: /run/token":                                  false,
		"password = /etc/x":                                       false,
		"password =":                                              false,
		"password = ''":                                           false,
		"password: true":                                          false,
		"password: false":                                         false,
		"password = None":                                         false,
		"token: null":                                             false,
		"password = abc":                                          false,
		"password = ${DB_PASS}":                                   false,
		"password: '{{ vault_db_password }}'":                     false,
		"password = <%= @password %>":                             false,
		"password = %(pw)s":                                       false,
		"password: !vault |":                                      false,
		"password: *pw":                                           false,
		"tokenizer = bert-base":                                   false,
		"keyword = something":                                     false,
		"X-Auth-Token: Bearer abcdefgh":                           true,
		"token=Bearer x":                                          true,
		"password1 = hunter2":                                     true,
		"pass = hunter2":                                          true,
		"pwd: hunter2":                                            true,
		"db_pass=hunter2":                                         true,
		`password: "hunter two"`:                                  true,
		"password: !Passw0rd":                                     true,
		"password = $ecret12":                                     true,
		"password: hunter#2[x]":                                   true,
		"password: &pw hunter2":                                   true,
		"password = /hunter2":                                     true,
		"password = .hunter2":                                     true,
		"password = ~hunter2":                                     true,
		"password: !!binary":                                      false,
		"password: *db_password":                                  false,
		"password = ./secret.txt":                                 false,
		"password = ../x/y":                                       false,
		"password = ~/x/y":                                        false,
		"password = $(cat /x)":                                    false,
		`password: "{{ x }}"`:                                     false,
		`password: "${X}"`:                                        false,
		"password = %{pw}":                                        false,
		"password = {% x %}":                                      false,
		// #2051: key names, := and space-separated config directives.
		"auth_key = abcdefgh":           true,
		"encryption_key: abcdefgh":      true,
		"signing_key=abcdefgh":          true,
		"master_key = abcdefgh":         true,
		"SECRET_KEY_BASE=abcdefgh":      true,
		"password := hunter2":           true,
		"requirepass hunter2":           true,
		"masterauth \"hunter two\"":     true,
		"  password\thunter2\r":         true,
		"machine h\npassword hunter2\n": true,
		"password_min_length = 8":       false,
		"password_min_length 12345678":  false,
		"# password hunter2":            false,
		"# password":                    false,
		"Password rotation":             false,
		"password reset for bob":        false,
		"requirepass ${REDIS_PASS}":     false,
		"requirepass abc":               false,
		"password {{ pw }}":             false,
		"author_key = abcdefgh":         false,
		// #2555: .netrc on one line, after machine or login.
		"machine h login bob password S3CRET":               true,
		"# Disable root login with password authentication": false,
		"After login change password immediately":           false,
		"login failed password incorrect":                   false,
		"the machine learning password manager":             false,
		// A line that opens with machine and a word is read as an entry, prose or not.
		"machine learning password manager":                    true,
		"default password policy x":                            false,
		"default login x password y":                           true,
		"machine h password p login u":                         true,
		"machine h login u account a password p":               true,
		`echo "machine h login u password hunter2" > ~/.netrc`: true,
		"the password is required":                             false,
		"login as root, then the password prompt shows":        false,
		"default password policy":                              false,
		"machine h login u password ${PW}":                     false,
		// #2555: .netrc over lines, or with other tokens before login.
		"machine h\nlogin bob password x":                              true,
		"machine h\n  login bob password x\n":                          true,
		"machine h\r\n\tlogin bob password x\r\n":                      true,
		"machine h\nlogin bob\npassword x\n":                           true,
		"machine h\r\n  login bob\r\n  password x\r\n":                 true,
		"default\n  login bob password x":                              true,
		"machine a login u machine b login v password x":               true,
		"machine h port 21 login bob password x":                       true,
		"machine h\n  port 21 login bob password x":                    true,
		"machine h\n# Disable root login with password authentication": false,
		"machine h\nAfter login change password immediately":           false,
		"login failed password incorrect\nmachine h":                   false,
		"login bob password x\nmachine h login bob":                    false,
		"machine h\nlogin bob password ${PW}":                          false,
		// #2555: directives in any case, and other directive forms.
		"REQUIREPASS hunter2":                        true,
		"Requirepass hunter2":                        true,
		"MasterAuth hunter2":                         true,
		"sentinel auth-pass mymaster hunter2":        true,
		"enable secret hunter2":                      true,
		"enable secret 0 hunter2":                    true,
		"enable password 7 0822455D0A16":             true,
		"username admin privilege 15 secret hunter2": true,
		"username admin password 0 hunter2":          true,
		"hmac_key = abcdefgh":                        true,
		"redis-cli config set requirepass hunter2":   true,
		"redis-cli CONFIG SET masterauth 'hunter 2'": true,
		// A crypt hash counts as its own form, as it did before.
		"enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0":                                        true,
		"enable secret 8 $8$dsYGNam3K1SIJO$7nv/35M/qr6t.dVc7UY9zrJDWRVqncHub1PE9UlMQFs":         true,
		"enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM":         true,
		"username admin secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM": true,
		"echo $8$9":                                                     false,
		"printf '%s' \"$8$HOME\"":                                       false,
		"Password hunter2":                                              false,
		"sentinel auth-pass mymaster ${PW}":                             false,
		"config set requirepass $PW":                                    false,
		"hmac_key_file = /etc/k":                                        false,
		"redis-server --requirepass hunter2":                            true,
		"command: redis-server --masterauth hunter2 --x":                true,
		"redis-cli sentinel set mymaster auth-pass hunter2":             true,
		"redis-server --requirepass \"$REDIS_PASSWORD\"":                false,
		"redis-server --requirepass ${PW}":                              false,
		"--requirepass-file /run/secrets/x":                             false,
		"sentinel set m down-after-milliseconds 1000 auth-pass hunter2": true,
		"redis-cli -h db -a hunter2 ping":                               true,
		"redis-cli --pass 'hunter 2' info":                              true,
		"valkey-cli -a hunter2":                                         true,
		"redis-cli -a \"$REDIS_PASSWORD\" ping":                         false,
		"redis-cli -a ${PW} ping":                                       false,
		"redis-cli -h db ping; tar -a archive.tar":                      false,
		"redis-cli --askpass ping":                                      false,
		"enable secret":                                                 false,
		// Prose and task names that open like Cisco's forms.
		"enable password authentication": false,
		"Enable password authentication": false,
		"Enable secret scanning":         false,
		"username and password required": false,
		"Username bob password changed":  false,
		"enable secret C1sco":            true,
		"enable secret 0 cisco12":        true,
	} {
		if SecretValue.MatchString(v) != want || LooksSecret(v) != want {
			t.Errorf("%q: %v", v, !want)
		}
	}
}

// LooksSecret gives what SecretValue does, on text built at random from
// the pieces of its forms, near misses and runes that fold.
func TestLooksSecret(t *testing.T) {
	parts := []string{"-----BEGIN ", "RSA ", "PRIVATE KEY", "-----BEGIN PRIVATE", "https", "://", "u", ":", "pw", "@", "/", "$", "6", "2b",
		"argon2id", "AKIA", "ASIA", "IOSFODNN7EXAMPL", "ghp_", "gho", "_", "github_pat_", "xoxb-", "xox", "sk-", "sk", "glpat-",
		"Bearer", "bEaReR", "bearer", "BEARER", "earer", " ", "\t", "\n", "=", "abcdefghij", "0123456789", "K", "\u212a", "ſ", "é", "\xff", ".",
		"password", "pa\u017f\u017f", "PASSWD", "pswd", "Secret", "token", "to\u212aen", "credential", "s", "api", "access", "private",
		"_key", "-\u212aey", "_file", ": ", " = ", "=>", "'", "\"", "{{", "${", "<%", "hunter2", "true", "/etc/x",
		"pass", "pwd", "PWD", "1", "Bearer ", "basic ", "auth", "encryption", "signing", "master", "requirepass", "masterauth", "REQUIREPASS", "sentinel auth-pass m ", "enable secret ", "username u ", " 0 ", "config set ", "hmac", "redis-cli ", "REDIS-CLI ", " -a ", "--pass ", "_base", ":=", "\r", "!v", "!vault", "!!", "&a ", "*a", "./", "../", "~/", "$(", "%{", "{%", "%(", "/x/", "#", "machine", "login", "account", " password ", "default ", "port "}
	r := rand.New(rand.NewPCG(1, 2))
	for range 200000 {
		var b strings.Builder
		for range r.IntN(12) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		if s := b.String(); LooksSecret(s) != SecretValue.MatchString(s) {
			t.Fatalf("%q: LooksSecret %v", s, LooksSecret(s))
		}
	}
}

// FuzzLooksSecret checks LooksSecret against SecretValue on any text.
func FuzzLooksSecret(f *testing.F) {
	for _, s := range []string{"password = hunter2", "pa\u017f\u017fword: hunter2", "api_\u212aey=abc123", "Authorization: Bearer abcdefgh", "password_file = /etc/x", "token: '{{ x }}'",
		"X-Auth-Token: Bearer abcdefgh", "pwd1: &a !vaultx", "db_pass = ../x/y", "p\u212awd"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if LooksSecret(s) != SecretValue.MatchString(s) {
			t.Fatalf("%q: LooksSecret %v", s, LooksSecret(s))
		}
	})
}

// secretValueV060 is SecretValue as v0.60.0 had it. Salt's hide and Chef's
// mask hide all of a text SecretValue matches, so a text it matched has to
// match still, or a secret it hid would show.
var secretValueV060 = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY` +
	`|(?i:[a-z][a-z0-9+.-]*://[^/?#@\s:]*:[^/?#@\s]+@)` +
	`|\$(?:1|5|6|2[abxy]|apr1|y|gy|7|argon2(?:id|i|d))\$` +
	`|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}` +
	`|\bxox[abpr]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\bglpat-[A-Za-z0-9_-]{20,}` +
	`|(?i:\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*)`)

func TestSecretValueHidesWhatItHid(t *testing.T) {
	seeds := []string{"X-Auth-Token: Bearer abcdefgh", "token=Bearer abcdefghij", "api_key: Bearer abcdefghij", "https://e.com/?token=Bearer abcdefghij",
		"curl -H 'X-Auth-Token: Bearer hunter2hunter2' https://e.com", "password: $6$salt$digest", "secret: https://u:p@h/", "token: ghp_" + strings.Repeat("a", 30)}
	for _, s := range seeds {
		if !secretValueV060.MatchString(s) || !SecretValue.MatchString(s) {
			t.Errorf("%q: v0.60.0 %v, now %v", s, secretValueV060.MatchString(s), SecretValue.MatchString(s))
		}
	}
	parts := []string{"password", "token", "X-Auth-Token", "api_key", "secret", ": ", "=", " = ", "Bearer ", "bearer", "basic ", "\"", "'", "&a ", "*",
		"https", "://", "u", ":", "@", "/", "$", "6", "y", "AKIA", "IOSFODNN7EXAMPL", "ghp_", "sk-", "glpat-", "xoxb-", "-----BEGIN ", "PRIVATE KEY",
		"abcdefghij", "0123456789", " ", "\t", "\n", ".", "{{", "${", "<%", "!vault", "~/", "\u212a", "ſ"}
	r := rand.New(rand.NewPCG(3, 4))
	for range 200000 {
		var b strings.Builder
		for range r.IntN(10) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		if s := b.String(); secretValueV060.MatchString(s) && !SecretValue.MatchString(s) {
			t.Fatalf("%q: v0.60.0 hid it, now it shows", s)
		}
	}
}

// TestSecretQuery holds the keys a URL's query or fragment names a
// secret by, signed URLs' signatures among them.
func TestSecretQuery(t *testing.T) {
	for raw, want := range map[string]bool{
		"sv=2020&sig=abc%3D": true, "X-Amz-Signature=a": true, "X-Goog-Signature=a": true, "code=a": true, "sid=a": true,
		"access_token=a": true, "Authorization=a": true, "st=a": true, "v=1&arch=x86_64": false, "page=2": false,
		"+sig=a": true, "%2Bsig=a": true, "%20sig=a": true, "sig[]=a": true, "X-Amz-Signature%5B%5D=a": true, "+page[]=2": false,
	} {
		if got := SecretQuery(raw, true); got != want {
			t.Errorf("%s: %v", raw, got)
		}
	}
	for raw, want := range map[string]bool{
		"https://b.s3.amazonaws.com/a?X-Amz-Signature=x": true, "https://h/a?sv=1&sig=x": true, "https://h/a#access_token=x": true,
		"http:/h/a?token=x": true, "https://h/a?page=2": false, "https://h/a#md5=x": false, "https://h/token=x": false,
	} {
		if SecretURL(raw) != want {
			t.Errorf("SecretURL(%s): %v", raw, !want)
		}
	}
	for s, want := range map[string]bool{
		"curl -fsSL 'https://h/a?X-Amz-Signature=x' -o a": true, "git clone https://h/r.git?sig=x": true, `wget "https://h/a#access_token=x"`: true,
		"curl https://example.com/file.tgz": false, "git clone https://github.com/o/r.git": false, "echo a?sig=x": false,
	} {
		if CommandURLSecret(s) != want {
			t.Errorf("CommandURLSecret(%s): %v", s, !want)
		}
	}
	if SecretQuery("md5=a", false) || !SecretQuery("sid=a", false) {
		t.Error("a fragment's md5 is a digest, its sid a session")
	}
}
