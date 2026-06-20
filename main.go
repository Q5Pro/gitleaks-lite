// gitleaks-lite: Bir kod tabanında yaygın API key, token ve secret
// desenlerini tarayan hafif bir araç. Commit etmeden önce yanlışlıkla
// sızdırılmış kimlik bilgilerini yakalamak için pre-commit hook olarak
// veya manuel tarama için kullanılabilir.
//
// Kullanım:
//
//	gitleaks-lite .
//	gitleaks-lite ./proje --exclude node_modules,vendor,.git
//	gitleaks-lite ./proje --json
//
// Not: Bu araç desen eşleştirmeye dayanır, bu yüzden hem yanlış pozitif
// (gerçek olmayan ama desene uyan string) hem yanlış negatif (desene
// uymayan gerçek secret) verebilir. Kapsamlı bir güvenlik taraması için
// gitleaks, trufflehog gibi olgun araçlar kullanılmalıdır.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type rule struct {
	name    string
	pattern *regexp.Regexp
}

type finding struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Rule    string `json:"rule"`
	Match   string `json:"match"`
}

var rules = []rule{
	{"AWS Access Key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"AWS Secret Key (olası)", regexp.MustCompile(`(?i)aws_secret_access_key\s*[=:]\s*['"]?[A-Za-z0-9/+=]{40}['"]?`)},
	{"GitHub Personal Access Token", regexp.MustCompile(`\bghp_[A-Za-z0-9]{36}\b`)},
	{"GitHub OAuth Token", regexp.MustCompile(`\bgho_[A-Za-z0-9]{36}\b`)},
	{"GitHub App Token", regexp.MustCompile(`\b(ghu|ghs)_[A-Za-z0-9]{36}\b`)},
	{"Slack Token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,72}\b`)},
	{"Slack Webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}`)},
	{"Anthropic API Key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{"OpenAI API Key", regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`)},
	{"Google API Key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{35}\b`)},
	{"Generic Private Key Header", regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----`)},
	{"JWT Token (olası)", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"Generic Secret Assignment", regexp.MustCompile(`(?i)(password|passwd|pwd|secret|api_?key|access_?token)\s*[=:]\s*['"][^'"\s]{8,}['"]`)},
	{"Hardcoded Connection String", regexp.MustCompile(`(?i)(mongodb|postgres|mysql|redis)://[^:]+:[^@\s]+@`)},
}

var defaultExcludes = []string{".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}

// Bu desenlerden herhangi biri eşleşmenin içinde geçiyorsa, muhtemelen
// gerçek bir secret değil placeholder/örnek değerdir.
var placeholderHints = []string{
	"your_", "example", "placeholder", "xxxxx", "00000", "changeme",
	"<", ">", "dummy", "fake", "test_key", "sample",
}

func isLikelyPlaceholder(match string) bool {
	lower := strings.ToLower(match)
	for _, hint := range placeholderHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

func main() {
	var excludeStr string
	var jsonOutput bool

	flagsWithValue := map[string]bool{"exclude": true}
	flagsBoolean := map[string]bool{"json": true}

	var flagArgs []string
	var positional []string
	rawArgs := os.Args[1:]

	for i := 0; i < len(rawArgs); i++ {
		name := strings.TrimLeft(rawArgs[i], "-")
		switch {
		case flagsWithValue[name]:
			flagArgs = append(flagArgs, "-"+name)
			if i+1 < len(rawArgs) {
				flagArgs = append(flagArgs, rawArgs[i+1])
				i++
			}
		case flagsBoolean[name]:
			flagArgs = append(flagArgs, "-"+name)
		default:
			positional = append(positional, rawArgs[i])
		}
	}

	flag.StringVar(&excludeStr, "exclude", "", "Hariç tutulacak ek klasör/dosya adları (virgülle ayrılmış)")
	flag.BoolVar(&jsonOutput, "json", false, "JSON formatında çıktı ver")
	flag.CommandLine.Parse(flagArgs)

	rootPath := "."
	if len(positional) > 0 {
		rootPath = positional[0]
	}

	excludes := make(map[string]bool)
	for _, e := range defaultExcludes {
		excludes[e] = true
	}
	if excludeStr != "" {
		for _, e := range strings.Split(excludeStr, ",") {
			excludes[strings.TrimSpace(e)] = true
		}
	}

	findings, scannedFiles, err := scan(rootPath, excludes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Tarama hatası: %v\n", err)
		os.Exit(1)
	}

	if jsonOutput {
		printJSON(findings, scannedFiles)
	} else {
		printReport(findings, scannedFiles)
	}

	if len(findings) > 0 {
		os.Exit(1) // pre-commit hook olarak kullanılabilmesi için non-zero exit
	}
}

func scan(root string, excludes map[string]bool) ([]finding, int, error) {
	var findings []finding
	scannedFiles := 0

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // İzin hatalarını atla, taramayı durdurma
		}

		if info.IsDir() {
			if excludes[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		if isBinaryLikely(path) {
			return nil
		}

		fileFindings, err := scanFile(path)
		if err == nil {
			scannedFiles++
			findings = append(findings, fileFindings...)
		}

		return nil
	})

	return findings, scannedFiles, err
}

func isBinaryLikely(path string) bool {
	binaryExts := map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".ico": true,
		".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".exe": true,
		".bin": true, ".so": true, ".dll": true, ".woff": true, ".woff2": true,
		".ttf": true, ".eot": true, ".mp4": true, ".mp3": true, ".db": true,
	}
	return binaryExts[strings.ToLower(filepath.Ext(path))]
}

func scanFile(path string) ([]finding, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var findings []finding
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024) // Uzun satırları destekle

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		// Bu aracın kendi kural tanımları (regex desenleri) yanlışlıkla
		// kendi kendini "secret" olarak işaretlememesi için, kural
		// tanımlarının olduğu satırları atla. Bu basit bir önlemdir.
		if strings.Contains(line, "regexp.MustCompile") {
			continue
		}

		for _, r := range rules {
			match := r.pattern.FindString(line)
			if match != "" && !isLikelyPlaceholder(match) {
				findings = append(findings, finding{
					File:  path,
					Line:  lineNum,
					Rule:  r.name,
					Match: redact(match),
				})
			}
		}
	}

	return findings, scanner.Err()
}

// redact, bulunan secret'in tamamını terminale yazdırmak yerine
// kısmen gizler — bu, tarama sonucu ekrana yazdırıldığında ya da
// CI loglarına kaydedildiğinde gerçek secret'in sızmasını önler.
func redact(s string) string {
	if len(s) <= 10 {
		return strings.Repeat("*", len(s))
	}
	return s[:6] + strings.Repeat("*", len(s)-10) + s[len(s)-4:]
}

func printReport(findings []finding, scannedFiles int) {
	fmt.Printf("🔍 gitleaks-lite\n")
	fmt.Printf("Taranan dosya sayısı: %d\n\n", scannedFiles)

	if len(findings) == 0 {
		fmt.Println("✓ Hiçbir potansiyel secret/key bulunamadı.")
		return
	}

	fmt.Printf("⚠ %d potansiyel sızıntı bulundu:\n\n", len(findings))
	for _, f := range findings {
		fmt.Printf("  [%s]\n", f.Rule)
		fmt.Printf("    Dosya: %s:%d\n", f.File, f.Line)
		fmt.Printf("    Eşleşme: %s\n\n", f.Match)
	}

	fmt.Println("Not: Bu desen tabanlı bir taramadır, yanlış pozitif/negatif verebilir.")
	fmt.Println("Gerçek bir secret bulduysanız, hemen iptal edip (revoke) yenisini oluşturun.")
}

func printJSON(findings []finding, scannedFiles int) {
	output := map[string]interface{}{
		"scanned_files": scannedFiles,
		"findings_count": len(findings),
		"findings":       findings,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	encoder.Encode(output)
}
