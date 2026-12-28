package portal

import (
	"azugo.io/auth"

	"azugo.io/azugo/config"
	"azugo.io/core/validation"
	"github.com/spf13/viper"
)

// Configuration is the example portal configuration.
type Configuration struct {
	*config.Configuration `mapstructure:",squash"`

	Auth *auth.Configuration `mapstructure:"auth"`
	// PushCallbackSecret authenticates the push MFA webhook.
	PushCallbackSecret string `mapstructure:"push_callback_secret"`
	// PasskeyRPID is the domain passkeys are bound to; passkeys are off when empty.
	PasskeyRPID string `mapstructure:"passkey_rp_id"`
	// PasskeyOrigins are the comma-separated page origins passkeys are accepted from.
	PasskeyOrigins string `mapstructure:"passkey_origins"`
}

// NewConfiguration creates the portal configuration.
func NewConfiguration() *Configuration {
	return &Configuration{
		Configuration: config.New(),
	}
}

// Bind registers defaults and environment variable bindings with viper.
func (c *Configuration) Bind(_ string, v *viper.Viper) {
	c.Configuration.Bind("", v)

	c.Auth = config.Bind(c.Auth, "auth", v)

	_ = v.BindEnv("push_callback_secret", "PUSH_CALLBACK_SECRET")
	_ = v.BindEnv("passkey_rp_id", "PASSKEY_RP_ID")
	_ = v.BindEnv("passkey_origins", "PASSKEY_ORIGINS")
}

// Validate validates the full configuration.
func (c *Configuration) Validate(validate *validation.Validate) error {
	if err := c.Auth.Validate(validate); err != nil {
		return err
	}

	return validate.Struct(c)
}
