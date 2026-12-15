// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package detect

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// MaxScriptBytes bounds script analysis to keep worst-case latency and memory O(1)-capped.
	MaxScriptBytes = 256 * 1024
	// MaxScriptLines bounds line-by-line scanning for pathological single-file inputs.
	MaxScriptLines = 10000
)

// ScriptAnalysis summarizes the behavioral labels and dependencies inferred from a script.
type ScriptAnalysis struct {
	Language      string
	Truncated     bool
	Labels        map[string]bool
	Imports       []string
	RelativeDeps  []string
	SelfContained bool
}

// SortedLabels returns the sorted list of active feature labels on the script.
func (s ScriptAnalysis) SortedLabels() []string {
	out := make([]string, 0, len(s.Labels))
	for k, v := range s.Labels {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

type scriptPattern struct {
	label string
	re    *regexp.Regexp
}

var (
	ioReadPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bopen\s*\([^)]*['"]r[bt]?['"]`),
		regexp.MustCompile(`(?i)\bopen\s*\([^,)]+\)`), // Python open(path) defaults to read-only
		regexp.MustCompile(`(?i)\b(readFile|readFileSync|readlines|read_text|read_bytes|os\.ReadFile|io\.ReadAll)\b`),
		regexp.MustCompile(`(?i)(?:^|[;&|\s])(cat|head|tail|less|grep|awk|sed\s+-n)\b`),
	}
	ioWritePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bopen\s*\([^)]*['"][wax+][bt+]*['"]`),
		regexp.MustCompile(`(?i)\b(writeFile|writeFileSync|appendFile|write_text|write_bytes|os\.WriteFile|os\.Remove|os\.Unlink|os\.Rename|os\.Mkdir|shutil\.rmtree|shutil\.copy|shutil\.move)\b`),
		regexp.MustCompile(`(?i)(?:^|[;&|\s])(rm|mv|cp|mkdir|rmdir|touch|chmod|chown|truncate|tee|dd)\b`),
		regexp.MustCompile(`(?:^|[^-])>>?\s*[^\s&|]+`),
	}

	netProtocolPatterns = []scriptPattern{
		{label: "net:https", re: regexp.MustCompile(`(?i)https://`)},
		{label: "net:http", re: regexp.MustCompile(`(?i)(http://|\b(requests|urllib|urllib3|httpx|aiohttp|http\.client|fetch|axios|curl|wget)\b)`)},
		{label: "net:ws", re: regexp.MustCompile(`(?i)(wss?://|\b(websockets?|WebSocket)\b)`)},
		{label: "net:ssh", re: regexp.MustCompile(`(?i)(\b(paramiko|fabric|ssh|scp|sftp)\b|ssh://)`)},
		{label: "net:ftp", re: regexp.MustCompile(`(?i)(\b(ftplib|ftp|lftp)\b|ftp://)`)},
		{label: "net:smtp", re: regexp.MustCompile(`(?i)(\b(smtplib|nodemailer|sendmail)\b|smtp://)`)},
		{label: "net:dns", re: regexp.MustCompile(`(?i)(\b(dnspython|dns\.resolver|socket\.getaddrinfo|dig|nslookup|host)\b)`)},
		{label: "net:tcp", re: regexp.MustCompile(`(?i)(/dev/tcp/|\b(SOCK_STREAM|net\.createConnection|net\.connect|nc|ncat|telnet)\b)`)},
		{label: "net:udp", re: regexp.MustCompile(`(?i)(/dev/udp/|\b(SOCK_DGRAM|dgram)\b)`)},
		{label: "net:socket", re: regexp.MustCompile(`(?i)\b(socket\.socket|socket\.create_connection)\b`)},
	}

	osExecPatterns = []scriptPattern{
		{label: "os:env", re: regexp.MustCompile(`(?i)\b(os\.environ|os\.getenv|process\.env|printenv|getenv)\b`)},
		{label: "os:fs", re: regexp.MustCompile(`(?i)\b(os\.walk|os\.listdir|os\.scandir|pathlib|glob\.glob|fs\.readdir|find\s+)\b`)},
		{label: "exec:process", re: regexp.MustCompile(`(?i)\b(subprocess\.(run|Popen|call|check_output|check_call)|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|child_process|execFile|execSync|spawnSync)\b`)},
		{label: "exec:shell", re: regexp.MustCompile(`(?i)(shell\s*=\s*True|/bin/(ba|z)?sh\b|\bbash\s+-c\b|\bsh\s+-c\b)`)},
		{label: "exec:eval", re: regexp.MustCompile(`(?i)\b(eval|exec|__import__|importlib\.import_module|vm\.runInNewContext|new\s+Function)\s*\(`)},
	}

	cryptoKeyPatterns = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		regexp.MustCompile(`(?i)\b(id_rsa|id_ed25519|id_ecdsa|authorized_keys|\.pem|\.p12|\.pfx|private_key|signing_key|ssh-keygen|openssl|cryptography\.hazmat|crypto\.createSign|crypto\.privateDecrypt|keyring|keytar)\b`),
	}

	pyImportRe       = regexp.MustCompile(`^\s*(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.,\s]+))`)
	jsImportRe       = regexp.MustCompile(`^\s*(?:import\s+.*?\s+from\s+['"]([^'"]+)['"]|import\s+['"]([^'"]+)['"]|(?:const|let|var)\s+.*?\brequire\s*\(\s*['"]([^'"]+)['"]\s*\))`)
	shSourceRe       = regexp.MustCompile(`^\s*(?:source|\.)\s+([^\s;|&]+)`)
	relativeScriptRe = regexp.MustCompile(`(?i)(?:^|\s)(\./|\.\./)[^\s;|&'"]+\.(?:py|sh|bash|js|ts|rb)`)
)

// pythonStdlib is a compact set of common Python standard library top-level modules used to
// distinguish self-contained stdlib scripts from scripts depending on external packages.
var pythonStdlib = map[string]bool{
	"abc": true, "argparse": true, "ast": true, "asyncio": true, "base64": true,
	"collections": true, "contextlib": true, "copy": true, "csv": true, "dataclasses": true,
	"datetime": true, "decimal": true, "enum": true, "errno": true, "functools": true,
	"glob": true, "hashlib": true, "hmac": true, "http": true, "io": true, "itertools": true,
	"json": true, "logging": true, "math": true, "os": true, "pathlib": true, "re": true,
	"shutil": true, "signal": true, "socket": true, "sqlite3": true, "ssl": true,
	"stat": true, "string": true, "subprocess": true, "sys": true, "tempfile": true,
	"textwrap": true, "threading": true, "time": true, "typing": true, "unittest": true,
	"urllib": true, "uuid": true, "xml": true, "zipfile": true, "zlib": true,
}

var nodeBuiltins = map[string]bool{
	"assert": true, "buffer": true, "child_process": true, "crypto": true, "dns": true,
	"events": true, "fs": true, "http": true, "https": true, "net": true, "os": true,
	"path": true, "process": true, "querystring": true, "readline": true, "stream": true,
	"string_decoder": true, "timers": true, "tls": true, "url": true, "util": true, "zlib": true,
}

// IsScriptExt reports whether ext (with leading dot) is an interpretable script extension.
func IsScriptExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1":
		return true
	default:
		return false
	}
}

func IsScriptCodeLang(lang string) bool {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "py", "python", "python3", "sh", "bash", "zsh", "shell",
		"js", "javascript", "ts", "typescript", "rb", "ruby", "pl", "perl", "ps1", "powershell":
		return true
	default:
		return false
	}
}

func ScriptLanguage(filename string) string {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".py":
		return "python"
	case ".sh", ".bash", ".zsh":
		return "shell"
	case ".js", ".mjs", ".cjs":
		return "javascript"
	case ".ts":
		return "typescript"
	case ".rb":
		return "ruby"
	case ".pl":
		return "perl"
	case ".ps1":
		return "powershell"
	default:
		return "script"
	}
}

// AnalyzeScript performs bounded, comment-aware analysis of an interpretable script and returns
// behavioral labels (io:*, net:*, os:*, exec:*, crypto:*, deps:*).
func AnalyzeScript(filename, src string) ScriptAnalysis {
	truncated := false
	if len(src) > MaxScriptBytes {
		src = src[:MaxScriptBytes]
		truncated = true
	}

	lang := ScriptLanguage(filename)
	sa := ScriptAnalysis{
		Language:      lang,
		Truncated:     truncated,
		Labels:        make(map[string]bool),
		SelfContained: true,
	}

	// Filter out pure comment lines in a single linear pass so comments/docstrings don't trigger
	// false-positive behavioral labels, while preserving lines for pattern matching.
	var codeLines []string
	lines := strings.Split(src, "\n")
	if len(lines) > MaxScriptLines {
		lines = lines[:MaxScriptLines]
		sa.Truncated = true
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#!") {
			continue
		}
		if (lang == "javascript" || lang == "typescript") && strings.HasPrefix(trimmed, "//") {
			continue
		}
		codeLines = append(codeLines, line)
		sa.inspectDependencies(lang, trimmed)
	}

	code := strings.Join(codeLines, "\n")

	var hasRead, hasWrite bool
	for _, re := range ioReadPatterns {
		if re.MatchString(code) {
			hasRead = true
			break
		}
	}
	for _, re := range ioWritePatterns {
		if re.MatchString(code) {
			hasWrite = true
			break
		}
	}
	if hasWrite {
		sa.Labels["io:read-write"] = true
	} else if hasRead {
		sa.Labels["io:read-only"] = true
	}

	for _, p := range netProtocolPatterns {
		if p.re.MatchString(code) {
			sa.Labels[p.label] = true
		}
	}
	for _, p := range osExecPatterns {
		if p.re.MatchString(code) {
			sa.Labels[p.label] = true
		}
	}
	for _, re := range cryptoKeyPatterns {
		if re.MatchString(code) {
			sa.Labels["crypto:key-material"] = true
			break
		}
	}

	if sa.SelfContained {
		sa.Labels["deps:self-contained"] = true
	}
	return sa
}

func (sa *ScriptAnalysis) inspectDependencies(lang, trimmed string) {
	switch lang {
	case "python":
		if m := pyImportRe.FindStringSubmatch(trimmed); m != nil {
			if m[1] != "" {
				mod := m[1]
				sa.Imports = append(sa.Imports, mod)
				if strings.HasPrefix(mod, ".") {
					sa.SelfContained = false
					sa.RelativeDeps = append(sa.RelativeDeps, mod)
					sa.Labels["deps:relative"] = true
				} else {
					top, _, _ := strings.Cut(mod, ".")
					if !pythonStdlib[top] {
						sa.SelfContained = false
						sa.Labels["deps:external"] = true
					}
				}
			} else if m[2] != "" {
				for part := range strings.SplitSeq(m[2], ",") {
					fields := strings.Fields(part)
					if len(fields) == 0 {
						continue
					}
					mod := fields[0]
					sa.Imports = append(sa.Imports, mod)
					top, _, _ := strings.Cut(mod, ".")
					if !pythonStdlib[top] {
						sa.SelfContained = false
						sa.Labels["deps:external"] = true
					}
				}
			}
		}
	case "javascript", "typescript":
		if m := jsImportRe.FindStringSubmatch(trimmed); m != nil {
			mod := m[1]
			if mod == "" {
				mod = m[2]
			}
			if mod == "" {
				mod = m[3]
			}
			if mod != "" {
				sa.Imports = append(sa.Imports, mod)
				if strings.HasPrefix(mod, "./") || strings.HasPrefix(mod, "../") {
					sa.SelfContained = false
					sa.RelativeDeps = append(sa.RelativeDeps, mod)
					sa.Labels["deps:relative"] = true
				} else if !strings.HasPrefix(mod, "node:") && !nodeBuiltins[mod] {
					sa.SelfContained = false
					sa.Labels["deps:external"] = true
				}
			}
		}
	case "shell":
		if m := shSourceRe.FindStringSubmatch(trimmed); m != nil {
			target := strings.Trim(m[1], `"'`)
			sa.Imports = append(sa.Imports, target)
			sa.SelfContained = false
			if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") || !strings.HasPrefix(target, "/") {
				sa.RelativeDeps = append(sa.RelativeDeps, target)
				sa.Labels["deps:relative"] = true
			} else {
				sa.Labels["deps:external"] = true
			}
		}
	}
	if m := relativeScriptRe.FindString(trimmed); m != "" {
		dep := strings.TrimSpace(m)
		sa.SelfContained = false
		sa.RelativeDeps = append(sa.RelativeDeps, dep)
		sa.Labels["deps:relative"] = true
	}
}
