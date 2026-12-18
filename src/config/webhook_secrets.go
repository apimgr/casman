package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var webhookSecretFileMu sync.Mutex

// EnsureWebhookSecrets generates and persists missing signing secrets for
// configured webhook URLs. It updates cfg so this server can use the values
// immediately, while secrets.yml keeps the secrets private across restarts.
func EnsureWebhookSecrets(cfg *Config) ([]string, error) {
	if cfg == nil || strings.TrimSpace(cfg.Paths.ConfigDir) == "" {
		return nil, errors.New("webhook secret config directory is unavailable")
	}
	webhookSecretFileMu.Lock()
	defer webhookSecretFileMu.Unlock()
	type roleConfig struct {
		name string
		role *ContactRoleConfig
	}
	roles := []roleConfig{
		{name: "admin", role: &cfg.Server.Contact.Admin},
		{name: "security", role: &cfg.Server.Contact.Security},
		{name: "abuse", role: &cfg.Server.Contact.Abuse},
		{name: "general", role: &cfg.Server.Contact.General},
	}
	generated := make(map[string]string)
	type pendingSecret struct {
		webhooks map[string]string
		key      string
		value    string
	}
	pending := make([]pendingSecret, 0)
	for _, item := range roles {
		if item.role == nil {
			continue
		}
		for transport, target := range item.role.Webhooks {
			if strings.HasSuffix(transport, "_secret") || strings.TrimSpace(target) == "" {
				continue
			}
			secretKey := transport + "_secret"
			if strings.TrimSpace(item.role.Webhooks[secretKey]) != "" {
				continue
			}
			secretBytes := make([]byte, 32)
			if _, err := rand.Read(secretBytes); err != nil {
				return nil, fmt.Errorf("generate %s webhook secret: %w", item.name, err)
			}
			value := base64.RawURLEncoding.EncodeToString(secretBytes)
			generated["server.contact."+item.name+".webhooks_"+secretKey] = value
			pending = append(pending, pendingSecret{webhooks: item.role.Webhooks, key: secretKey, value: value})
		}
	}
	if len(generated) == 0 {
		return nil, nil
	}
	secretsPath := filepath.Join(cfg.Paths.ConfigDir, "secrets.yml")
	values := make(map[string]interface{})
	if data, err := os.ReadFile(secretsPath); err == nil {
		decoded, _, decodeErr := decodeConfigYAML(data)
		if decodeErr != nil {
			return nil, fmt.Errorf("decode webhook secrets file: %w", decodeErr)
		}
		values = decoded
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read webhook secrets file: %w", err)
	}
	for key, value := range generated {
		setConfigPath(values, key, value)
	}
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("encode webhook secrets: %w", err)
	}
	if err := writeConfigAtomically(secretsPath, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("persist webhook secrets: %w", err)
	}
	for _, item := range pending {
		item.webhooks[item.key] = item.value
	}
	keys := make([]string, 0, len(generated))
	for key := range generated {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys, nil
}
