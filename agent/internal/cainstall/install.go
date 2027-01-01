package cainstall

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// InstallRootCA writes pemBytes to disk and installs it into the host OS trust store
// (Linux ca-certificates + Firefox enterprise policy + Chrome/NSS user DBs,
// macOS System.keychain, or Windows LocalMachine Root).
func InstallRootCA(dataDir string, pemBytes []byte) error {
	if len(pemBytes) == 0 {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	localPath := filepath.Join(dataDir, "moderator-ca.crt")
	if err := os.WriteFile(localPath, pemBytes, 0o644); err != nil {
		return err
	}

	switch runtime.GOOS {
	case "linux":
		certPath := localPath
		// 1. System OpenSSL trust store (Ubuntu / Debian / Pop!_OS / Fedora / RHEL)
		if _, err := exec.LookPath("update-ca-certificates"); err == nil {
			dst := "/usr/local/share/ca-certificates/moderator-ca.crt"
			if err := os.WriteFile(dst, pemBytes, 0o644); err == nil {
				certPath = dst
				_ = exec.Command("update-ca-certificates").Run()
			}
		} else if _, err := exec.LookPath("update-ca-trust"); err == nil {
			dst := "/etc/pki/ca-trust/source/anchors/moderator-ca.crt"
			if err := os.WriteFile(dst, pemBytes, 0o644); err == nil {
				certPath = dst
				_ = exec.Command("update-ca-trust", "extract").Run()
			}
		}

		// 2. Firefox enterprise policy (so Firefox automatically trusts system + Moderator Root CA)
		installLinuxFirefoxPolicy(certPath)

		// 3. Chrome / Chromium / Edge / Brave / Electron NSS user databases (~/.pki/nssdb)
		installLinuxNSSCerts(certPath)
		return nil

	case "darwin":
		out, err := exec.Command("security", "add-trusted-cert", "-d", "-r", "trustRoot",
			"-k", "/Library/Keychains/System.keychain", localPath).CombinedOutput()
		if err != nil {
			return fmt.Errorf("macOS keychain CA install: %w (%s)", err, string(out))
		}
		return nil

	case "windows":
		out, err := exec.Command("certutil", "-addstore", "-f", "Root", localPath).CombinedOutput()
		if err != nil {
			return fmt.Errorf("Windows certutil CA install: %w (%s)", err, string(out))
		}
		return nil
	}
	return nil
}

func installLinuxFirefoxPolicy(certPath string) {
	policyDirs := []string{
		"/etc/firefox/policies",
		"/usr/lib/firefox/distribution",
	}
	for _, dir := range policyDirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			continue
		}
		policyFile := filepath.Join(dir, "policies.json")
		doc := map[string]any{}
		if raw, err := os.ReadFile(policyFile); err == nil {
			_ = json.Unmarshal(raw, &doc)
		}
		policies, _ := doc["policies"].(map[string]any)
		if policies == nil {
			policies = map[string]any{}
		}
		certs, _ := policies["Certificates"].(map[string]any)
		if certs == nil {
			certs = map[string]any{}
		}
		certs["ImportEnterpriseRoots"] = true
		existing, _ := certs["Install"].([]any)
		found := false
		for _, v := range existing {
			if s, ok := v.(string); ok && s == certPath {
				found = true
				break
			}
		}
		if !found {
			existing = append(existing, certPath)
		}
		certs["Install"] = existing
		policies["Certificates"] = certs
		doc["policies"] = policies
		if out, err := json.MarshalIndent(doc, "", "  "); err == nil {
			_ = os.WriteFile(policyFile, out, 0o644)
		}
	}
}

func installLinuxNSSCerts(certPath string) {
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		return
	}
	// Check every desktop user's Chrome/Chromium/Electron NSS database (~/.pki/nssdb)
	// and Firefox profile databases (~/.mozilla/firefox/*).
	patterns := []string{
		"/home/*/.pki/nssdb",
		"/home/*/.mozilla/firefox/*",
		"/home/*/snap/firefox/common/.mozilla/firefox/*",
	}
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, dbDir := range matches {
			if _, err := os.Stat(filepath.Join(dbDir, "cert9.db")); err != nil {
				continue
			}
			_ = exec.Command(certutil, "-d", "sql:"+dbDir, "-A", "-t", "C,,", "-n", "Moderator School Root CA", "-i", certPath).Run()
		}
	}
}
