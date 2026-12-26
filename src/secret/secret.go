// Package secret holds server-managed credentials in the private secrets.yml file.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	secretsFileName = "secrets.yml"
	legacyKeyName   = "master.key"
	keyLen          = 32
	base62Alphabet  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// Vault wraps an AES-256-GCM cipher backed by a long-lived key.
type Vault struct {
	gcm      cipher.AEAD
	previous *Vault
}

// LoadOrCreate resolves the encryption key and operator credential from secrets.yml.
func LoadOrCreate(configDir string) (*Vault, error) {
	vault, _, _, err := LoadOrCreateWithOperator(configDir)
	return vault, err
}

// LoadOrCreateWithOperator resolves both generated credentials and reports
// which values were generated for first-start handling and audit records.
func LoadOrCreateWithOperator(configDir string) (*Vault, string, []string, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, "", nil, errors.New("configuration directory is required")
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, "", nil, fmt.Errorf("creating configuration directory: %w", err)
	}
	secretsPath := filepath.Join(configDir, secretsFileName)
	if info, err := os.Lstat(secretsPath); err == nil && !info.Mode().IsRegular() {
		return nil, "", nil, errors.New("secrets path is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "", nil, fmt.Errorf("checking secrets file: %w", err)
	}
	secrets := map[string]any{}
	if data, err := os.ReadFile(secretsPath); err == nil {
		if err := yaml.Unmarshal(data, &secrets); err != nil {
			return nil, "", nil, fmt.Errorf("parsing secrets file: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", nil, fmt.Errorf("reading secrets file: %w", err)
	}
	if secrets == nil {
		secrets = map[string]any{}
	}
	serverValues, _ := secrets["server"].(map[string]any)
	if serverValues == nil {
		serverValues = map[string]any{}
		secrets["server"] = serverValues
	}
	securityValues, _ := secrets["security"].(map[string]any)
	if securityValues == nil {
		securityValues = map[string]any{}
		secrets["security"] = securityValues
	}
	changed := false
	var generated []string
	keyHex, _ := securityValues["encryption_key"].(string)
	key, decodeErr := hex.DecodeString(keyHex)
	legacyPath := filepath.Join(configDir, "security", legacyKeyName)
	if keyHex == "" {
		if legacy, err := os.ReadFile(legacyPath); err == nil {
			key = legacy
			keyHex = hex.EncodeToString(key)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", nil, fmt.Errorf("reading legacy encryption key: %w", err)
		} else {
			key = make([]byte, keyLen)
			if _, err := rand.Read(key); err != nil {
				return nil, "", nil, fmt.Errorf("generating encryption key: %w", err)
			}
			keyHex = hex.EncodeToString(key)
			generated = append(generated, "security.encryption_key")
		}
		securityValues["encryption_key"] = keyHex
		securityValues["encryption_key_version"] = 1
		changed = true
	} else if decodeErr != nil || len(key) != keyLen {
		return nil, "", nil, errors.New("secrets file encryption key is invalid")
	}
	if version, ok := securityValues["encryption_key_version"]; !ok {
		securityValues["encryption_key_version"] = 1
		changed = true
	} else if version != 1 && version != 1.0 {
		return nil, "", nil, errors.New("secrets file encryption key version is unsupported")
	}
	operatorTokenValue, tokenExists := serverValues["token"]
	operatorToken, tokenIsString := operatorTokenValue.(string)
	if tokenExists && operatorTokenValue != nil && (!tokenIsString || operatorToken != "") && !validOperatorToken(operatorToken) {
		return nil, "", nil, errors.New("secrets file operator token is invalid")
	}
	if !tokenExists || operatorTokenValue == nil || operatorToken == "" {
		newToken, err := newOperatorToken()
		if err != nil {
			return nil, "", nil, fmt.Errorf("generating operator token: %w", err)
		}
		operatorToken = newToken
		serverValues["token"] = operatorToken
		changed = true
		generated = append(generated, "server.token")
	}
	info, statErr := os.Stat(secretsPath)
	if statErr == nil && info.Mode().Perm() != 0o600 {
		if err := os.Chmod(secretsPath, 0o600); err != nil {
			return nil, "", nil, fmt.Errorf("setting secrets file permissions: %w", err)
		}
	}
	if changed || errors.Is(statErr, os.ErrNotExist) {
		if err := writeSecrets(secretsPath, secrets); err != nil {
			return nil, "", nil, err
		}
	}
	if _, err := os.Stat(legacyPath); err == nil {
		if err := os.Remove(legacyPath); err != nil {
			return nil, "", nil, fmt.Errorf("removing migrated legacy key: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", nil, fmt.Errorf("checking legacy encryption key: %w", err)
	}
	vault, err := newVault(key)
	if err != nil {
		return nil, "", nil, err
	}
	return vault, operatorToken, generated, nil
}

// ReadOperatorToken reads the configured operator token without creating or
// modifying any secret files.
func ReadOperatorToken(configDir string) (string, error) {
	token, present, err := ReadOperatorTokenState(configDir)
	if err != nil {
		return "", err
	}
	if !present {
		return "", errors.New("operator token is unavailable")
	}
	return token, nil
}

// ReadOperatorTokenState reads a valid operator token without creating secrets.
func ReadOperatorTokenState(configDir string) (string, bool, error) {
	if strings.TrimSpace(configDir) == "" {
		return "", false, errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, secretsFileName)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("checking secrets file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", false, errors.New("secrets path is not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return "", false, errors.New("secrets file permissions are not 0600")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false, fmt.Errorf("reading secrets file: %w", err)
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return "", false, fmt.Errorf("parsing secrets file: %w", err)
	}
	serverValues, _ := secrets["server"].(map[string]any)
	token, _ := serverValues["token"].(string)
	if token == "" {
		return "", false, nil
	}
	if !validOperatorToken(token) {
		return "", false, errors.New("operator token is invalid")
	}
	return token, true, nil
}

// SetOperatorToken replaces the operator token while preserving other secrets.
func SetOperatorToken(configDir, token string) error {
	if strings.TrimSpace(configDir) == "" || !validOperatorToken(token) {
		return errors.New("valid configuration directory and operator token are required")
	}
	path := filepath.Join(configDir, secretsFileName)
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reading secrets file: %w", err)
	}
	secrets := map[string]any{}
	if len(data) != 0 {
		if err := yaml.Unmarshal(data, &secrets); err != nil {
			return fmt.Errorf("parsing secrets file: %w", err)
		}
	}
	serverValues, _ := secrets["server"].(map[string]any)
	if serverValues == nil {
		serverValues = map[string]any{}
		secrets["server"] = serverValues
	}
	serverValues["token"] = token
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return fmt.Errorf("creating configuration directory: %w", err)
	}
	return writeSecrets(path, secrets)
}

// LoadOrCreateMetricsTokens stores independent metrics service credentials in
// the private secrets file and returns only the generated values to the caller.
func LoadOrCreateMetricsTokens(configDir string) (map[string]string, []string, error) {
	path := filepath.Join(configDir, secretsFileName)
	data, err := os.ReadFile(path)
	missingFile := errors.Is(err, os.ErrNotExist)
	secrets := map[string]any{}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("reading secrets file: %w", err)
	}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &secrets); err != nil {
			return nil, nil, fmt.Errorf("parsing secrets file: %w", err)
		}
	}
	metricsValues, _ := secrets["metrics"].(map[string]any)
	if metricsValues == nil {
		metricsValues = map[string]any{}
		secrets["metrics"] = metricsValues
	}
	prometheus, _ := metricsValues["prometheus"].(map[string]any)
	if prometheus == nil {
		prometheus = map[string]any{}
		metricsValues["prometheus"] = prometheus
	}
	grafana, _ := metricsValues["grafana"].(map[string]any)
	if grafana == nil {
		grafana = map[string]any{}
		metricsValues["grafana"] = grafana
	}
	loki, _ := metricsValues["loki"].(map[string]any)
	if loki == nil {
		loki = map[string]any{}
		metricsValues["loki"] = loki
	}
	tokens, _ := loki["token"].(map[string]any)
	if tokens == nil {
		tokens = map[string]any{}
		loki["token"] = tokens
	}
	values := make(map[string]string, 3)
	var generated []string
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		var value string
		switch service {
		case "prometheus":
			value, _ = prometheus["token"].(string)
		case "grafana":
			value, _ = grafana["token"].(string)
		case "loki":
			value, _ = tokens["pull"].(string)
		}
		if value == "" {
			value, err = newServiceToken()
			if err != nil {
				return nil, nil, fmt.Errorf("generating %s metrics token: %w", service, err)
			}
			switch service {
			case "prometheus":
				prometheus["token"] = value
			case "grafana":
				grafana["token"] = value
			case "loki":
				tokens["pull"] = value
			}
			key := "metrics." + service + ".token"
			if service == "loki" {
				key = "metrics.loki.token.pull"
			}
			generated = append(generated, key)
		}
		values[service] = value
	}
	if len(generated) > 0 || missingFile {
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("creating config directory: %w", err)
		}
		if err := writeSecrets(path, secrets); err != nil {
			return nil, nil, err
		}
	}
	return values, generated, nil
}

func newServiceToken() (string, error) {
	value := make([]byte, 32)
	for index := range value {
		for {
			var sample [1]byte
			if _, err := rand.Read(sample[:]); err != nil {
				return "", err
			}
			if sample[0] >= byte(len(base62Alphabet)*(256/len(base62Alphabet))) {
				continue
			}
			value[index] = base62Alphabet[int(sample[0])%len(base62Alphabet)]
			break
		}
	}
	return "mtr_" + string(value), nil
}

func validOperatorToken(value string) bool {
	if len(value) != 36 || !strings.HasPrefix(value, "adm_") {
		return false
	}
	for _, char := range value[4:] {
		if !strings.ContainsRune(base62Alphabet, char) {
			return false
		}
	}
	return true
}

func newOperatorToken() (string, error) {
	value := make([]byte, 32)
	for index := range value {
		for {
			var sample [1]byte
			if _, err := rand.Read(sample[:]); err != nil {
				return "", err
			}
			if sample[0] >= byte(len(base62Alphabet)*(256/len(base62Alphabet))) {
				continue
			}
			value[index] = base62Alphabet[int(sample[0])%len(base62Alphabet)]
			break
		}
	}
	return "adm_" + string(value), nil
}

func writeSecrets(path string, secrets map[string]any) error {
	data, err := yaml.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("encoding secrets file: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secrets-*.tmp")
	if err != nil {
		return fmt.Errorf("creating secrets file temporary: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("setting secrets file permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing secrets file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("syncing secrets file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing secrets file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("installing secrets file: %w", err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("opening secrets directory for sync: %w", err)
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return fmt.Errorf("syncing secrets directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("closing secrets directory: %w", err)
	}
	return nil
}

func newVault(key []byte) (*Vault, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}
	return &Vault{gcm: gcm}, nil
}

// NewVault constructs an AES-256-GCM vault for a validated 32-byte key.
func NewVault(key []byte) (*Vault, error) {
	if len(key) != keyLen {
		return nil, errors.New("encryption key must be 32 bytes")
	}
	return newVault(key)
}

// ReadEncryptionKey reads and validates the active encryption key.
func ReadEncryptionKey(configDir string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(configDir, secretsFileName))
	if err != nil {
		return nil, err
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return nil, err
	}
	securityValues, _ := secrets["security"].(map[string]any)
	encoded, _ := securityValues["encryption_key"].(string)
	key, err := hex.DecodeString(encoded)
	if err != nil || len(key) != keyLen {
		return nil, errors.New("secrets file encryption key is invalid")
	}
	return key, nil
}

// ReadStagedEncryptionKey reads and validates the key in secrets.yml.new.
func ReadStagedEncryptionKey(configDir string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(configDir, secretsFileName+".new"))
	if err != nil {
		return nil, err
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return nil, err
	}
	securityValues, _ := secrets["security"].(map[string]any)
	encoded, _ := securityValues["encryption_key"].(string)
	key, err := hex.DecodeString(encoded)
	if err != nil || len(key) != keyLen {
		return nil, errors.New("staged encryption key is invalid")
	}
	return key, nil
}

// Encrypt seals plaintext with a fresh nonce; the nonce is prepended to the
// returned ciphertext.
func (v *Vault) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, v.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+v.gcm.Overhead())
	out = append(out, nonce...)
	return v.gcm.Seal(out, nonce, plaintext, nil), nil
}

// Decrypt reverses Encrypt; it returns an error if the ciphertext is too short
// or the authentication tag fails.
func (v *Vault) Decrypt(ciphertext []byte) ([]byte, error) {
	ns := v.gcm.NonceSize()
	if len(ciphertext) < ns+v.gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, sealed := ciphertext[:ns], ciphertext[ns:]
	plaintext, err := v.gcm.Open(nil, nonce, sealed, nil)
	if err == nil || v.previous == nil {
		return plaintext, err
	}
	return v.previous.Decrypt(ciphertext)
}

// DecryptPrevious reports whether decryption required the grace-period key.
func (v *Vault) DecryptPrevious(ciphertext []byte) ([]byte, bool, error) {
	if v == nil {
		return nil, false, errors.New("secret: nil vault")
	}
	plaintext, err := v.decryptCurrent(ciphertext)
	if err == nil {
		return plaintext, false, nil
	}
	if v.previous == nil {
		return nil, false, err
	}
	plaintext, err = v.previous.decryptCurrent(ciphertext)
	return plaintext, err == nil, err
}

func (v *Vault) decryptCurrent(ciphertext []byte) ([]byte, error) {
	ns := v.gcm.NonceSize()
	if len(ciphertext) < ns+v.gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	return v.gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
}

// WithPrevious returns a current-key vault that can also decrypt ciphertext
// protected by the previous key during its grace period.
func (v *Vault) WithPrevious(previous *Vault) *Vault {
	if v == nil {
		return nil
	}
	copy := *v
	copy.previous = previous
	return &copy
}

// StageEncryptionKey writes a generated key into the recoverable staged secrets
// file without making it active.
func StageEncryptionKey(configDir string) ([]byte, error) {
	path := filepath.Join(configDir, secretsFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read secrets file for rotation: %w", err)
	}
	secrets := map[string]any{}
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return nil, fmt.Errorf("parse secrets file for rotation: %w", err)
	}
	if secrets == nil {
		secrets = make(map[string]any)
	}
	securityValues := nestedValues(secrets, "security")
	currentHex, _ := securityValues["encryption_key"].(string)
	current, err := hex.DecodeString(currentHex)
	if err != nil || len(current) != keyLen {
		return nil, errors.New("secrets file encryption key is invalid")
	}
	if _, err := os.Lstat(path + ".new"); err == nil {
		return nil, errors.New("an encryption-key rotation is already staged")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	next := make([]byte, keyLen)
	if _, err := rand.Read(next); err != nil {
		return nil, fmt.Errorf("generate encryption key: %w", err)
	}
	oldVault, err := newVault(current)
	if err != nil {
		return nil, err
	}
	newVault, err := newVault(next)
	if err != nil {
		return nil, err
	}
	if sslValues, ok := secrets["ssl"].(map[string]any); ok {
		if letsencryptValues, ok := sslValues["letsencrypt"].(map[string]any); ok {
			if credentials, ok := letsencryptValues["dns_credentials"].(map[string]any); ok {
				for name, raw := range credentials {
					value, ok := raw.(string)
					if !ok || !strings.HasPrefix(value, "enc:v1:") {
						continue
					}
					ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
					if err != nil {
						return nil, fmt.Errorf("DNS credential %s cannot be decoded for key rotation", name)
					}
					plaintext, err := oldVault.Decrypt(ciphertext)
					if err != nil {
						return nil, fmt.Errorf("DNS credential %s cannot be opened for key rotation", name)
					}
					reencrypted, err := newVault.Encrypt(plaintext)
					if err != nil {
						return nil, err
					}
					credentials[name] = "enc:v1:" + base64.StdEncoding.EncodeToString(reencrypted)
				}
			}
		}
	}
	securityValues["encryption_key"] = hex.EncodeToString(next)
	securityValues["encryption_key_version"] = 1
	if err := writeSecrets(path+".new", secrets); err != nil {
		return nil, err
	}
	return next, nil
}

// ActivateStagedEncryptionKey atomically makes secrets.yml.new active.
func ActivateStagedEncryptionKey(configDir string) error {
	path := filepath.Join(configDir, secretsFileName)
	if err := os.Rename(path+".new", path); err != nil {
		return fmt.Errorf("activate staged encryption key: %w", err)
	}
	dir, err := os.Open(configDir)
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return err
	}
	return dir.Close()
}

// ProtectDNSCredentials encrypts plaintext DNS credentials in secrets.yml and
// returns the in-memory plaintext values for the provider constructor.
func ProtectDNSCredentials(configDir string, vault *Vault, values map[string]string) (map[string]string, error) {
	if vault == nil {
		return nil, errors.New("secret: nil vault")
	}
	if len(values) == 0 {
		return map[string]string{}, nil
	}
	path := filepath.Join(configDir, secretsFileName)
	secrets := map[string]any{}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading secrets file: %w", err)
	}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &secrets); err != nil {
			return nil, fmt.Errorf("parsing secrets file: %w", err)
		}
	}
	sslValues := nestedValues(secrets, "ssl")
	letsencryptValues := nestedValues(sslValues, "letsencrypt")
	stored := nestedValues(letsencryptValues, "dns_credentials")
	plain := make(map[string]string, len(values))
	changed := false
	for name, value := range values {
		if strings.HasPrefix(value, "enc:v1:") {
			encoded := strings.TrimPrefix(value, "enc:v1:")
			ciphertext, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("decoding DNS credential %s: invalid ciphertext", name)
			}
			decrypted, err := vault.Decrypt(ciphertext)
			if err != nil {
				return nil, fmt.Errorf("decrypting DNS credential %s: invalid ciphertext", name)
			}
			plain[name] = string(decrypted)
			stored[name] = value
			continue
		}
		ciphertext, err := vault.Encrypt([]byte(value))
		if err != nil {
			return nil, fmt.Errorf("encrypting DNS credential %s: %w", name, err)
		}
		sealed := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
		stored[name] = sealed
		plain[name] = value
		changed = true
	}
	if changed {
		if err := writeSecrets(path, secrets); err != nil {
			return nil, err
		}
	}
	return plain, nil
}

func nestedValues(parent map[string]any, key string) map[string]any {
	child, _ := parent[key].(map[string]any)
	if child == nil {
		child = map[string]any{}
		parent[key] = child
	}
	return child
}
