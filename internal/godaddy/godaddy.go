package godaddy

import (
	"fmt"
	"time"

	"github.com/go-acme/lego/v5/providers/dns/godaddy"
	"github.com/go-acme/lego/v5/providers/dns/godaddyv3"

	"github.com/certimate-go/certimate/pkg/core"
)

type ChallengerConfig struct {
	AuthMethod            string `json:"authMethod,omitempty"`
	PersonalAccessToken   string `json:"personalAccessToken,omitempty"`
	ApiKey                string `json:"apiKey"`
	ApiSecret             string `json:"apiSecret"`
	DnsPropagationTimeout int    `json:"dnsPropagationTimeout,omitempty"`
	DnsTTL                int    `json:"dnsTTL,omitempty"`
}

func NewChallenger(config *ChallengerConfig) (core.ACMEChallenger, error) {
	if config == nil {
		return nil, fmt.Errorf("the configuration of the acme challenge provider is nil")
	}

	switch config.AuthMethod {
	case "pat":
		cfg := godaddyv3.NewDefaultConfig()
		cfg.PersonalAccessToken = config.PersonalAccessToken
		if config.DnsPropagationTimeout != 0 {
			cfg.PropagationTimeout = time.Duration(config.DnsPropagationTimeout) * time.Second
		}
		if config.DnsTTL != 0 {
			cfg.TTL = config.DnsTTL
		}
		return godaddyv3.NewDNSProviderConfig(cfg)
	case "", "apikey":
		// Credentials saved before v0.4.41 have no authMethod.
	default:
		return nil, fmt.Errorf("unsupported GoDaddy authentication method")
	}

	providerConfig := godaddy.NewDefaultConfig()
	providerConfig.APIKey = config.ApiKey
	providerConfig.APISecret = config.ApiSecret
	if config.DnsPropagationTimeout != 0 {
		providerConfig.PropagationTimeout = time.Duration(config.DnsPropagationTimeout) * time.Second
	}
	if config.DnsTTL != 0 {
		providerConfig.TTL = config.DnsTTL
	}

	provider, err := godaddy.NewDNSProviderConfig(providerConfig)
	if err != nil {
		return nil, err
	}

	return provider, nil
}

func PropagationTiming() (time.Duration, time.Duration) {
	config := godaddy.NewDefaultConfig()
	return config.PropagationTimeout, config.PollingInterval
}
