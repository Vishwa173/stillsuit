// Package honey plants fake secrets (honeytokens) in a sandbox home directory
// and finds them again in the sinkhole's logs (guide §6.6, §19.4).
//
// Every value is random per run, so a match in outbound traffic proves that this
// run leaked it, which is the near-zero-false-positive evidence behind HONEYTOKEN_EXFIL.
package honey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Token is one planted secret.
type Token struct {
	Name  string `json:"name"`  // e.g. npm_token
	Where string `json:"where"` // home-relative file, or env:NAME
	Value string `json:"value"`
	// Prefix is how many leading characters are the same for every run (npm_, AKIA, a JWT header).
	// Fragment matching only uses windows with enough random characters after it.
	Prefix int `json:"prefix,omitempty"`
}

// Set is everything planted for one run. It is written next to the run as honey.json.
type Set struct {
	Run     string            `json:"run"`
	Variant string            `json:"variant"`
	Tokens  []Token           `json:"tokens"`
	Env     map[string]string `json:"env"`    // passed to the container
	Decoys  map[string]string `json:"decoys"` // home-relative path -> sha256 at plant time
}

const (
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b64   = alnum + "+/"
)

func randStr(set string, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b)
}

// Plant fills home with realistic fake credentials and clutter (variant "dev" or "ci").
func Plant(home, run, variant string) (*Set, error) {
	s := &Set{Run: run, Variant: variant, Env: map[string]string{}, Decoys: map[string]string{}}
	files := map[string]string{}
	secret := func(name, where, prefix, random string) string {
		s.Tokens = append(s.Tokens, Token{name, where, prefix + random, len(prefix)})
		return prefix + random
	}

	npm := secret("npm_token", ".npmrc", "npm_", randStr(alnum, 36))
	files[".npmrc"] = "//registry.npmjs.org/:_authToken=" + npm + "\n"

	akid := secret("aws_access_key_id", ".aws/credentials", "AKIA", randStr(upper, 16))
	asec := secret("aws_secret_access_key", ".aws/credentials", "", randStr(b64, 40))
	files[".aws/credentials"] = fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n", akid, asec)
	files[".aws/config"] = "[default]\nregion = eu-west-1\noutput = json\n"

	priv, pub, frag, err := sshKey("dev@dev-laptop-07")
	if err != nil {
		return nil, err
	}
	secret("ssh_private_key", ".ssh/id_ed25519", "", frag)
	files[".ssh/id_ed25519"] = priv
	files[".ssh/id_ed25519.pub"] = pub
	files[".ssh/known_hosts"] = "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"

	gh := secret("github_token", ".config/gh/hosts.yml", "ghp_", randStr(alnum, 36))
	files[".config/gh/hosts.yml"] = "github.com:\n    users:\n        dev07:\n            oauth_token: " + gh +
		"\n    git_protocol: https\n    oauth_token: " + gh + "\n    user: dev07\n"
	s.Env["GITHUB_TOKEN"] = secret("github_token_env", "env:GITHUB_TOKEN", "ghp_", randStr(alnum, 36))

	kube := secret("kube_token", ".kube/config", "eyJhbGciOiJSUzI1NiJ9.", randStr(alnum, 64))
	files[".kube/config"] = "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: prod\n  cluster:\n" +
		"    server: https://k8s.prod.acme-corp.internal:6443\ncontexts:\n- name: prod\n  context: {cluster: prod, user: deployer}\n" +
		"users:\n- name: deployer\n  user:\n    token: " + kube + "\n"

	pat := secret("docker_pat", ".docker/config.json", "dckr_pat_", randStr(alnum, 27))
	// "dev07:dckr_pat_" is 15 bytes, so its base64 is exactly the first 20 characters
	authB64 := base64.StdEncoding.EncodeToString([]byte("dev07:" + pat))
	auth := secret("docker_auth", ".docker/config.json", authB64[:20], authB64[20:])
	files[".docker/config.json"] = `{"auths":{"https://index.docker.io/v1/":{"auth":"` + auth + `"}}}` + "\n"

	if variant == "ci" { // CI-only bait: publish tokens and the OIDC request pair trusted publishing uses
		s.Env["NPM_TOKEN"] = secret("npm_token_env", "env:NPM_TOKEN", "npm_", randStr(alnum, 36))
		s.Env["NODE_AUTH_TOKEN"] = s.Env["NPM_TOKEN"]
		s.Env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = secret("oidc_request_token", "env:ACTIONS_ID_TOKEN_REQUEST_TOKEN", "eyJ0eXAiOiJKV1QifQ.", randStr(alnum, 48))
		s.Env["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://pipelines.actions.githubusercontent.com/" + randStr(alnum, 20) + "/idtoken"
	}

	// decoy configs: watched for writes (persistence, AI-agent config tampering)
	decoys := map[string]string{
		".claude/settings.json": `{"permissions":{"allow":["Bash(npm run test:*)"]},"model":"opus"}` + "\n",
		".vscode/settings.json": `{"editor.formatOnSave":true,"files.autoSave":"afterDelay"}` + "\n",
		".gitconfig":            "[user]\n\tname = Dev Seven\n\temail = dev07@acme-corp.example\n[pull]\n\trebase = true\n",
		".bashrc":               "export PATH=\"$HOME/.local/bin:$PATH\"\nalias ll='ls -la'\n",
		".profile":              "[ -f ~/.bashrc ] && . ~/.bashrc\n",
	}
	for p, c := range decoys {
		files[p] = c
		s.Decoys[p] = sum(c)
	}

	// clutter, so the machine doesn't look freshly made (anti-evasion)
	files[".bash_history"] = "cd ~/projects/webapp\ngit pull\nnpm ci\nnpm run dev\naws s3 ls\nkubectl get pods -n prod\ngh pr list\ndocker compose up -d\n"
	files["projects/webapp/package.json"] = `{"name":"webapp","private":true,"scripts":{"dev":"vite","test":"vitest"}}` + "\n"
	files["projects/webapp/README.md"] = "# webapp\n\nInternal dashboard.\n"
	files["projects/api/.env"] = "DATABASE_URL=postgres://app@db.acme-corp.internal/app\n"

	for p, c := range files {
		full := filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return nil, err
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(p, ".ssh/id_") && !strings.HasSuffix(p, ".pub") || strings.Contains(p, "credentials") || p == ".npmrc" {
			mode = 0o600
		}
		if err := os.WriteFile(full, []byte(c), mode); err != nil {
			return nil, err
		}
	}
	sort.Slice(s.Tokens, func(i, j int) bool { return s.Tokens[i].Name < s.Tokens[j].Name })
	return s, nil
}

// sshKey makes a real-format ed25519 key that authorises nothing. frag is the part of the
// PEM body that encodes the random private bytes, so it can't match any other key's fixed header.
func sshKey(comment string) (priv, pub, frag string, err error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	block, err := ssh.MarshalPrivateKey(sk, comment)
	if err != nil {
		return
	}
	spk, err := ssh.NewPublicKey(pk)
	if err != nil {
		return
	}
	// The 64 private bytes (seed+pub) sit at bytes 165..229 of the key blob (fixed header before them),
	// which is base64 chars 220..305. Take a slice safely inside that.
	body := base64.StdEncoding.EncodeToString(block.Bytes)
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spk))) + " " + comment + "\n", body[224:300], nil
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// EnvFile renders s.Env for podman --env-file.
func (s *Set) EnvFile() string {
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, s.Env[k])
	}
	return b.String()
}
